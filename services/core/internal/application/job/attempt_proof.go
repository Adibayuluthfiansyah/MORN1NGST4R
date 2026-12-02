package job

import (
	"context"
	"errors"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

var (
	errProofMissing            = errors.New("job: attempt proof is missing")
	errProofInvalid            = errors.New("job: attempt proof failed validation")
	errStartContradicted       = errors.New("job: runner returned contradictory start result")
	errStartUnconfirmed        = errors.New("job: attempt launch outcome is unconfirmed")
	errDispatchWithheld        = errors.New("job: attempt dispatch was withheld under stale or cancelled authority")
	errProcessRefPersistFailed = errors.New("job: attempt process reference could not be persisted; stop unconfirmed")
	errUnconfirmedStop         = errors.New("job: the process of the attempt could not be confirmed gone")
)

type attemptAuthority struct {
	jobID              string
	attemptID          string
	claimEpoch         int
	worker             string
	recoveryGeneration uint64
	operationDigest    [32]byte
	backend            outbound.BackendIdentity
	instanceID         string
}

func (w *Worker) proofStore() (outbound.AttemptProofStore, error) {
	ps, ok := w.Store.(outbound.AttemptProofStore)
	if !ok || ps == nil {
		return nil, errProofMissing
	}
	return ps, nil
}

func (w *Worker) currentBackend() (outbound.BackendIdentity, error) {
	p, ok := w.Runner.(outbound.BackendIdentityProvider)
	if !ok {
		return outbound.BackendIdentity{}, errProofMissing
	}
	id, valid := p.BackendIdentity()
	if !valid || strings.TrimSpace(id.ID) == "" || id.Generation == 0 {
		return outbound.BackendIdentity{}, errProofInvalid
	}
	return id, nil
}

func authorityFromRecord(rec outbound.AttemptAuthorityRecord) (attemptAuthority, error) {
	if rec.JobID == "" || rec.AttemptID == "" || rec.ClaimEpoch < 1 || rec.Worker == "" || rec.RecoveryGeneration == 0 {
		return attemptAuthority{}, errProofInvalid
	}
	if rec.OperationDigest == [32]byte{} || strings.TrimSpace(rec.BackendID) == "" || rec.BackendGeneration == 0 {
		return attemptAuthority{}, errProofInvalid
	}
	return attemptAuthority{
		jobID:              rec.JobID,
		attemptID:          rec.AttemptID,
		claimEpoch:         rec.ClaimEpoch,
		worker:             rec.Worker,
		recoveryGeneration: rec.RecoveryGeneration,
		operationDigest:    rec.OperationDigest,
		backend:            outbound.BackendIdentity{ID: rec.BackendID, Generation: rec.BackendGeneration},
		instanceID:         rec.InstanceID,
	}, nil
}

func (a attemptAuthority) toRecord() outbound.AttemptAuthorityRecord {
	return outbound.AttemptAuthorityRecord{
		JobID:              a.jobID,
		AttemptID:          a.attemptID,
		ClaimEpoch:         a.claimEpoch,
		Worker:             a.worker,
		RecoveryGeneration: a.recoveryGeneration,
		OperationDigest:    a.operationDigest,
		BackendID:          a.backend.ID,
		BackendGeneration:  a.backend.Generation,
		InstanceID:         a.instanceID,
	}
}

func (w *Worker) authorityForActive(a *Active) (attemptAuthority, error) {
	if a == nil || a.Claim == nil {
		return attemptAuthority{}, errProofInvalid
	}
	if !a.HasBackend || strings.TrimSpace(a.Backend.ID) == "" || a.Backend.Generation == 0 || a.OperationDigest == [32]byte{} {
		return attemptAuthority{}, errProofInvalid
	}
	curBackend, err := w.currentBackend()
	if err != nil {
		return attemptAuthority{}, err
	}
	if a.Backend.ID != curBackend.ID || a.Backend.Generation != curBackend.Generation {
		return attemptAuthority{}, errProofInvalid
	}
	return attemptAuthority{
		jobID:              a.Claim.Job.ID,
		attemptID:          a.Attempt.ID,
		claimEpoch:         a.Claim.Fence.Epoch,
		worker:             a.Claim.Fence.Worker,
		recoveryGeneration: a.Claim.Generation,
		operationDigest:    a.OperationDigest,
		backend:            a.Backend,
		instanceID:         a.Attempt.ProcessRef,
	}, nil
}

func validateAuthorityBase(auth attemptAuthority) error {
	if auth.jobID == "" || auth.attemptID == "" || auth.claimEpoch < 1 || auth.worker == "" || auth.recoveryGeneration == 0 {
		return errProofInvalid
	}
	if auth.operationDigest == [32]byte{} || strings.TrimSpace(auth.backend.ID) == "" || auth.backend.Generation == 0 {
		return errProofInvalid
	}
	return nil
}

func validateOwnedInstance(owned outbound.AttemptOwnedInstance, auth attemptAuthority) error {
	if err := validateAuthorityBase(auth); err != nil {
		return err
	}
	if owned.JobID != auth.jobID || owned.AttemptID != auth.attemptID || owned.ClaimEpoch != auth.claimEpoch || owned.Worker != auth.worker {
		return errProofInvalid
	}
	if owned.RecoveryGeneration != auth.recoveryGeneration || owned.OperationDigest != auth.operationDigest {
		return errProofInvalid
	}
	if owned.BackendID != auth.backend.ID || owned.BackendGeneration != auth.backend.Generation {
		return errProofInvalid
	}
	if owned.NoLaunch {
		if owned.InstanceID != "" || owned.InstanceBindingRef != "" || !owned.NoEarlierSideEffect {
			return errProofInvalid
		}
		return nil
	}
	if strings.TrimSpace(owned.InstanceID) == "" || strings.TrimSpace(owned.InstanceBindingRef) == "" {
		return errProofInvalid
	}
	if auth.instanceID != "" && owned.InstanceID != auth.instanceID {
		return errProofInvalid
	}
	return nil
}

func (w *Worker) verifyPositiveOwnership(ctx context.Context, auth attemptAuthority, operationID, candidateRef string) bool {
	if strings.TrimSpace(candidateRef) == "" {
		return false
	}
	pr, ok := w.Runner.(outbound.ProofAttemptRunner)
	if !ok {
		return false
	}
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
	defer cancel()
	owned, err := pr.LookupOwnedInstance(lctx, outbound.AttemptRecoveryRequest{
		JobID:              auth.jobID,
		AttemptID:          auth.attemptID,
		ClaimEpoch:         auth.claimEpoch,
		Worker:             auth.worker,
		RecoveryGeneration: auth.recoveryGeneration,
		OperationID:        operationID,
		OperationDigest:    auth.operationDigest,
		BackendID:          auth.backend.ID,
		BackendGeneration:  auth.backend.Generation,
		ProcessRef:         candidateRef,
	})
	if err != nil {
		return false
	}
	expected := auth
	expected.instanceID = candidateRef
	if validateOwnedInstance(owned, expected) != nil || owned.NoLaunch {
		return false
	}
	return owned.InstanceID == candidateRef
}

func validateNoLaunchProof(proof outbound.AttemptNoLaunchProof, auth attemptAuthority) error {
	if err := validateAuthorityBase(auth); err != nil {
		return err
	}
	if proof.JobID != auth.jobID || proof.AttemptID != auth.attemptID || proof.ClaimEpoch != auth.claimEpoch || proof.Worker != auth.worker {
		return errProofInvalid
	}
	if proof.RecoveryGeneration != auth.recoveryGeneration || proof.OperationDigest != auth.operationDigest {
		return errProofInvalid
	}
	if proof.BackendID != auth.backend.ID || proof.BackendGeneration != auth.backend.Generation {
		return errProofInvalid
	}
	if strings.TrimSpace(proof.OperationID) == "" || strings.TrimSpace(proof.ProofRef) == "" || !proof.NoEarlierSideEffect {
		return errProofInvalid
	}
	return nil
}

func validateTerminalReceipt(r outbound.TerminalCleanupReceipt, auth attemptAuthority, requireExitCode bool) error {
	if err := validateAuthorityBase(auth); err != nil {
		return err
	}
	if r.JobID != auth.jobID || r.AttemptID != auth.attemptID || r.ClaimEpoch != auth.claimEpoch || r.Worker != auth.worker {
		return errProofInvalid
	}
	if r.RecoveryGeneration != auth.recoveryGeneration || r.OperationDigest != auth.operationDigest {
		return errProofInvalid
	}
	if r.BackendID != auth.backend.ID || r.BackendGeneration != auth.backend.Generation {
		return errProofInvalid
	}
	if !r.TerminationConfirmed || !r.CleanupVerified {
		return errProofInvalid
	}
	if !r.RetryBlockReason.Valid() || (r.NoLaunch && r.RetryBlockReason != "") {
		return errProofInvalid
	}
	if strings.TrimSpace(r.OperationID) == "" || strings.TrimSpace(r.ReceiptRef) == "" {
		return errProofInvalid
	}
	if auth.instanceID != "" {
		if r.NoLaunch || r.InstanceID != auth.instanceID || strings.TrimSpace(r.InstanceBindingRef) == "" {
			return errProofInvalid
		}
	} else if r.NoLaunch {
		if r.InstanceID != "" || !r.NoEarlierSideEffect {
			return errProofInvalid
		}
	} else {
		// Without a resolved exact instance ID on auth, a non-no-launch receipt cannot validate.
		return errProofInvalid
	}
	if !r.NoLaunch && strings.TrimSpace(r.EvidenceRef) == "" {
		return errProofInvalid
	}
	if requireExitCode && r.ExitCode == nil {
		return errProofInvalid
	}
	return nil
}

func noLaunchProofToReceipt(p outbound.AttemptNoLaunchProof) outbound.TerminalCleanupReceipt {
	return outbound.TerminalCleanupReceipt{
		JobID:                p.JobID,
		AttemptID:            p.AttemptID,
		ClaimEpoch:           p.ClaimEpoch,
		Worker:               p.Worker,
		RecoveryGeneration:   p.RecoveryGeneration,
		OperationDigest:      p.OperationDigest,
		BackendID:            p.BackendID,
		BackendGeneration:    p.BackendGeneration,
		NoLaunch:             true,
		NoEarlierSideEffect:  p.NoEarlierSideEffect,
		OperationID:          p.OperationID,
		TerminationConfirmed: true,
		CleanupVerified:      true,
		ReceiptRef:           p.ProofRef,
	}
}

func allowedNoLaunchErrorClass(raw string) string {
	switch raw {
	case job.FailureSandboxRefused, job.FailurePolicyDenial:
		return raw
	default:
		return job.FailureSandboxRefused
	}
}

func extractNoLaunchProof(err error, auth attemptAuthority) (outbound.AttemptNoLaunchProof, bool) {
	if err == nil {
		return outbound.AttemptNoLaunchProof{}, false
	}
	var prover outbound.NoLaunchProver
	if !errors.As(err, &prover) {
		return outbound.AttemptNoLaunchProof{}, false
	}
	proof, ok := prover.NoLaunchProof()
	if !ok {
		return outbound.AttemptNoLaunchProof{}, false
	}
	if validateNoLaunchProof(proof, auth) != nil {
		return outbound.AttemptNoLaunchProof{}, false
	}
	return proof, true
}

func (w *Worker) stopWithProof(ctx context.Context, a *Active) (outbound.TerminalCleanupReceipt, attemptAuthority, error) {
	if a == nil || a.Process == nil {
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, errProofMissing
	}
	auth, err := w.authorityForActive(a)
	if err != nil {
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, err
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
	defer cancel()
	pp, ok := a.Process.(outbound.ProofProcess)
	if !ok {
		if serr := a.Process.Stop(sctx); serr != nil {
			return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, errUnconfirmedStop
		}
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, errProofMissing
	}
	receipt, err := pp.StopWithReceipt(sctx)
	if err != nil {
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, errUnconfirmedStop
	}
	if err := validateTerminalReceipt(receipt, auth, false); err != nil {
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, err
	}
	return receipt, auth, nil
}

func (w *Worker) receiptForExit(ctx context.Context, a *Active, exit outbound.ProcessExit) (outbound.TerminalCleanupReceipt, attemptAuthority, error) {
	auth, err := w.authorityForActive(a)
	if err != nil {
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, err
	}
	var receipt outbound.TerminalCleanupReceipt
	switch {
	case exit.Receipt != nil:
		receipt = *exit.Receipt
	default:
		provider, ok := a.Process.(outbound.TerminalReceiptProvider)
		if !ok {
			return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, errProofMissing
		}
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
		defer cancel()
		r, rerr := provider.TerminalReceipt(rctx)
		if rerr != nil {
			return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, errProofMissing
		}
		receipt = r
	}
	if err := validateTerminalReceipt(receipt, auth, true); err != nil {
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, err
	}
	if exit.Code != 0 && *receipt.ExitCode != exit.Code {
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, errProofInvalid
	}
	if exit.TimedOut && !receipt.TimedOut {
		return outbound.TerminalCleanupReceipt{}, attemptAuthority{}, errProofInvalid
	}
	return receipt, auth, nil
}

func (w *Worker) loadRecordedAuthority(ctx context.Context, att outbound.Attempt) (attemptAuthority, error) {
	ps, err := w.proofStore()
	if err != nil {
		return attemptAuthority{}, err
	}
	rec, found, err := ps.AttemptAuthority(ctx, att.ID)
	if err != nil || !found {
		return attemptAuthority{}, errProofMissing
	}
	auth, err := authorityFromRecord(rec)
	if err != nil {
		return attemptAuthority{}, err
	}
	if auth.jobID != att.JobID || auth.attemptID != att.ID || auth.claimEpoch != att.ClaimEpoch || auth.worker != att.Worker {
		return attemptAuthority{}, errProofInvalid
	}
	if att.ProcessRef != "" {
		if auth.instanceID != att.ProcessRef {
			return attemptAuthority{}, errProofInvalid
		}
	}
	return auth, nil
}

func (w *Worker) hasValidatedPriorProof(ctx context.Context, att outbound.Attempt) (bool, error) {
	if !att.TerminationConfirmed {
		return false, nil
	}
	ps, err := w.proofStore()
	if err != nil {
		return false, nil
	}
	auth, err := w.loadRecordedAuthority(ctx, att)
	if err != nil {
		return false, nil
	}
	receipt, found, err := ps.AttemptProof(ctx, att.ID)
	if err != nil || !found {
		return false, err
	}
	if err := validateTerminalReceipt(receipt, auth, false); err != nil {
		return false, nil
	}
	return receipt.RetryBlockReason == "", nil
}

func (w *Worker) unresolvedAttempt(ctx context.Context, c *Claim, attempt outbound.Attempt, reason string) error {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
	defer cancel()
	err := w.Tx.InTx(rctx, func(ctx context.Context) error {
		if err := w.Store.SetControl(ctx, c.Fence, job.ControlStopFailed); err != nil {
			return err
		}
		return w.Alerts.Raise(ctx, "sandbox_unavailable", map[string]any{
			"jobId":     c.Job.ID,
			"attemptId": attempt.ID,
			"reason":    reason,
		})
	})
	w.record(ctx, "job.stop_failed", audit.Failure, reason, c.Job, "", map[string]any{"attempt": attempt.No})
	if err != nil {
		return err
	}
	return errUnconfirmedStop
}

func isStopRequested(cur outbound.JobRecord) bool {
	return cur.Control == job.ControlStopRequested || (cur.Control == job.ControlStopFailed && cur.ControlReason != "")
}

func (w *Worker) checkLiveFence(cur outbound.JobRecord, c *Claim) error {
	if cur.State != job.Running || cur.ClaimEpoch != c.Fence.Epoch || cur.LeaseOwner != c.Fence.Worker {
		return ErrFenced
	}
	if cur.LeaseExpiresAt.IsZero() || cur.LeaseExpiresAt.Before(w.Now()) {
		return ErrFenced
	}
	curGen, ok := w.Recovery.Generation()
	if !ok || c.Generation == 0 || curGen != c.Generation {
		return ErrFenced
	}
	return nil
}

func isTerminalAttemptState(s job.AttemptState) bool {
	return s != "" && s != job.AttemptLaunching && s != job.AttemptRunning && s != job.AttemptLost
}
