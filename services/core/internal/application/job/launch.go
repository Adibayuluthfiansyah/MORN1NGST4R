package job

import (
	"context"
	"errors"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	domscope "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// Active is a launched attempt that this worker supervises.
type Active struct {
	Claim           *Claim
	Attempt         outbound.Attempt
	Process         outbound.Process
	OperationDigest [32]byte
	Backend         outbound.BackendIdentity
	HasBackend      bool
}

// Launch decides at E3, refuses before an attempt exists when the sandbox
// refuses, and then counts the attempt and starts the process (D-55, section 4.3
// of domain-model.md). It returns a nil Active with a nil error when the job
// ended during the launch (a denial, a refused preflight or a failed spawn), and
// ErrFenced when the claim is no longer current.
func (w *Worker) Launch(ctx context.Context, c *Claim) (*Active, error) {
	if c == nil || c.Generation == 0 || c.Fence.JobID == "" || c.Fence.JobID != c.Job.ID || c.Fence.Epoch < 1 || c.Fence.Worker == "" {
		return nil, ErrFenced
	}
	if err := w.Audit.Gate(ctx); err != nil {
		w.release(ctx, c, "audit_degraded")
		return nil, err
	}

	// E3 and its decision commit before the attempt exists. A denial fails the job
	// in the same transaction, so a refused launch is never an attempt.
	req, err := w.launchRequest(ctx, c)
	if err != nil {
		return nil, err
	}
	var (
		res    inbound.ScopeResult
		denied bool
	)
	err = w.Tx.InTx(ctx, func(ctx context.Context) error {
		var err error
		if res, err = w.Evaluator.Evaluate(ctx, req); err != nil {
			return err
		}
		if res.Allowed() && req.PreviousTreeConfirmed {
			return nil
		}
		denied = true
		return w.Store.Move(ctx, outbound.MoveJob{
			JobID: c.Job.ID, From: job.Running, To: job.Failed, Epoch: c.Fence.Epoch, Worker: c.Fence.Worker,
			FailureClass: job.FailurePolicyDenial, Reason: job.FailurePolicyDenial, Actor: workerActor,
		})
	})
	if err != nil {
		return nil, err
	}
	if denied {
		w.Evaluator.AuditDenial(ctx, w.actor, req, res, "")
		w.record(ctx, "job.failed", audit.Failure, job.FailurePolicyDenial, c.Job, res.DecisionID, map[string]any{"point": "E3"})
		return nil, nil
	}

	gen := c.Generation
	opDigest := c.Input.Operation.Hash()
	spec := outbound.LaunchSpec{
		AttemptID: w.NewID(), JobID: c.Job.ID, OperationID: c.Job.OperationID, Epoch: c.Fence.Epoch,
		Worker: c.Fence.Worker, RecoveryGeneration: gen, OperationDigest: opDigest,
		MaxDuration: c.Input.Operation.Limits().MaxDuration, Operation: c.Input.Operation, Authorized: res.Verdict.Authorized,
	}
	if err := w.Runner.Preflight(ctx, spec); err != nil {
		return nil, w.failClaimed(ctx, c, res.DecisionID, job.FailureSandboxRefused)
	}
	ps, perr := w.proofStore()
	if perr != nil {
		return nil, w.failClaimed(ctx, c, res.DecisionID, job.FailureSandboxRefused)
	}
	backend, berr := w.currentBackend()
	if berr != nil {
		return nil, w.failClaimed(ctx, c, res.DecisionID, job.FailureSandboxRefused)
	}

	var (
		attempt outbound.Attempt
		authRec outbound.AttemptAuthorityRecord
	)
	err = w.Tx.InTx(ctx, func(ctx context.Context) error {
		cur, lerr := w.Store.Lock(ctx, c.Job.ID)
		if lerr != nil {
			return lerr
		}
		if ferr := w.checkLiveFence(cur, c); ferr != nil {
			return ferr
		}
		if cur.Control != job.ControlNone {
			return ErrFenced
		}
		if c.Job.Risk.NeedsApproval() {
			if err := w.Uses.CheckLaunch(ctx, outbound.LaunchCheck{
				ApprovalID: c.Job.ApprovalID, JobID: c.Job.ID, Generation: gen, ClaimEpoch: c.Fence.Epoch,
				Binding: bindingOf(c.Input), Operation: opDigest,
			}); err != nil {
				return err
			}
		}
		var err error
		attempt, err = w.Store.AddAttempt(ctx, outbound.NewAttempt{ID: spec.AttemptID, Fence: c.Fence, DecisionID: res.DecisionID, UseID: c.UseID})
		if err != nil {
			return err
		}
		authRec = outbound.AttemptAuthorityRecord{
			JobID: c.Job.ID, AttemptID: attempt.ID, ClaimEpoch: c.Fence.Epoch, Worker: c.Fence.Worker,
			RecoveryGeneration: gen, OperationDigest: opDigest, BackendID: backend.ID, BackendGeneration: backend.Generation,
		}
		if err := ps.RecordAttemptAuthority(ctx, authRec); err != nil {
			return err
		}
		launched := c.Job
		launched.Attempts = attempt.No
		return w.require(ctx, "job.launched", launched, res.DecisionID, map[string]any{"attempt": attempt.No, "epoch": c.Fence.Epoch})
	})
	if err != nil {
		// Verify under the job lock whether the intent transaction actually
		// committed (e.g. lost commit acknowledgement) before any rollback
		// release or stop confirmation.
		var (
			intentCommitted bool
			committedAtt    outbound.Attempt
		)
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
		checkErr := w.Tx.InTx(rctx, func(ctx context.Context) error {
			cur, lerr := w.Store.Lock(ctx, c.Job.ID)
			if lerr != nil {
				return lerr
			}
			if cur.State != job.Running || cur.ClaimEpoch != c.Fence.Epoch || cur.LeaseOwner != c.Fence.Worker {
				return ErrFenced
			}
			atts, aerr := w.Store.Attempts(ctx, c.Job.ID)
			if aerr != nil {
				return aerr
			}
			for i := range atts {
				if atts[i].ID == spec.AttemptID || atts[i].ClaimEpoch == c.Fence.Epoch {
					intentCommitted = true
					committedAtt = atts[i]
					return nil
				}
			}
			return nil
		})
		rcancel()
		if checkErr != nil {
			if errors.Is(checkErr, ErrFenced) {
				return nil, ErrFenced
			}
			return nil, errStartUnconfirmed
		}
		if intentCommitted {
			// Intent committed before acknowledgement was lost: preserve
			// recoverability with zero Start, zero release, and zero false stop confirmation.
			_ = w.unresolvedAttempt(ctx, c, committedAtt, "intent_commit_unacknowledged")
			return nil, errStartUnconfirmed
		}

		switch {
		case errors.Is(err, ErrFenced):
			stopped, serr := w.cancelStopped(ctx, c)
			if serr != nil {
				return nil, serr
			}
			if stopped {
				return nil, nil
			}
			return nil, ErrFenced
		case errors.Is(err, outbound.ErrAttemptsExhausted):
			return nil, w.failClaimed(ctx, c, res.DecisionID, job.FailureAttemptsExhausted)
		default:
			if stopped, _ := w.cancelStopped(ctx, c); stopped {
				return nil, nil
			}
			if reason, isDenial := approvalReason(err); isDenial {
				return nil, w.failClaimed(ctx, c, res.DecisionID, job.FailurePolicyDenial, reason)
			}
			w.release(ctx, c, "launch_refused")
			return nil, err
		}
	}

	// Revalidate committed authority, live fence, stop control, backend identity,
	// and context at the dispatch boundary without holding a DB tx across Start.
	if ctx.Err() != nil {
		_ = w.unresolvedAttempt(ctx, c, attempt, "dispatch_withheld")
		return nil, errDispatchWithheld
	}
	var (
		dispatchStopRequested bool
		lockedLeaseUntil      time.Time
	)
	err = w.Tx.InTx(ctx, func(ctx context.Context) error {
		cur, lerr := w.Store.Lock(ctx, c.Job.ID)
		if lerr != nil {
			return lerr
		}
		if ferr := w.checkLiveFence(cur, c); ferr != nil {
			return ferr
		}
		committedAuth, found, aerr := ps.AttemptAuthority(ctx, attempt.ID)
		if aerr != nil || !found || committedAuth != authRec {
			return errProofMissing
		}
		lockedLeaseUntil = cur.LeaseExpiresAt
		if cur.Control != job.ControlNone {
			dispatchStopRequested = true
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, ErrFenced) {
			_ = w.unresolvedAttempt(ctx, c, attempt, "dispatch_withheld")
		}
		return nil, err
	}
	if dispatchStopRequested {
		w.record(ctx, "job.stop_failed", audit.Failure, "dispatch_withheld", c.Job, "", map[string]any{"attempt": attempt.No})
		return nil, errDispatchWithheld
	}
	if curBackend, cerr := w.currentBackend(); cerr != nil || curBackend.ID != backend.ID || curBackend.Generation != backend.Generation {
		_ = w.unresolvedAttempt(ctx, c, attempt, "dispatch_withheld")
		return nil, errDispatchWithheld
	}
	if curGen, ok := w.Recovery.Generation(); !ok || curGen != gen {
		return nil, ErrFenced
	}
	if lockedLeaseUntil.IsZero() || lockedLeaseUntil.Before(w.Now()) {
		return nil, ErrFenced
	}
	if ctx.Err() != nil {
		_ = w.unresolvedAttempt(ctx, c, attempt, "dispatch_withheld")
		return nil, errDispatchWithheld
	}

	baseAuth := attemptAuthority{
		jobID: c.Job.ID, attemptID: attempt.ID, claimEpoch: c.Fence.Epoch, worker: c.Fence.Worker,
		recoveryGeneration: gen, operationDigest: opDigest, backend: backend,
	}
	proc, err := w.Runner.Start(ctx, spec)
	switch {
	case proc != nil && err != nil:
		// Contradictory Start result: stop only if proc.Ref() is positively owned.
		if w.verifyPositiveOwnership(ctx, baseAuth, c.Job.OperationID, proc.Ref()) {
			stopAttempt := attempt
			stopAttempt.ProcessRef = proc.Ref()
			a := &Active{Claim: c, Attempt: stopAttempt, Process: proc, OperationDigest: opDigest, Backend: backend, HasBackend: true}
			_, _, _ = w.stopWithProof(ctx, a)
		}
		if uerr := w.unresolvedAttempt(ctx, c, attempt, "start_contradictory"); uerr != nil && !errors.Is(uerr, errUnconfirmedStop) {
			return nil, uerr
		}
		return nil, errStartContradicted
	case proc == nil && err == nil:
		if uerr := w.unresolvedAttempt(ctx, c, attempt, "start_contradictory"); uerr != nil && !errors.Is(uerr, errUnconfirmedStop) {
			return nil, uerr
		}
		return nil, errStartContradicted
	case err != nil:
		proof, ok := extractNoLaunchProof(err, baseAuth)
		if !ok {
			if uerr := w.unresolvedAttempt(ctx, c, attempt, "start_unconfirmed"); uerr != nil && !errors.Is(uerr, errUnconfirmedStop) {
				return nil, uerr
			}
			return nil, errStartUnconfirmed
		}
		errClass := allowedNoLaunchErrorClass(proof.ErrorClass)
		receipt := noLaunchProofToReceipt(proof)
		a := &Active{Claim: c, Attempt: attempt, OperationDigest: opDigest, Backend: backend, HasBackend: true}
		if eerr := w.endAttempt(ctx, a, ended{
			state: job.AttemptFailed, errorClass: errClass, confirmed: true, cause: job.CauseExecution,
			receipt: &receipt, auth: baseAuth,
		}); eerr != nil {
			if !errors.Is(eerr, ErrFenced) {
				_ = w.unresolvedAttempt(ctx, c, attempt, "start_unconfirmed")
			}
			return nil, eerr
		}
		return nil, nil
	case proc.Ref() == "":
		if uerr := w.unresolvedAttempt(ctx, c, attempt, "start_missing_ref"); uerr != nil && !errors.Is(uerr, errUnconfirmedStop) {
			return nil, uerr
		}
		return nil, errStartContradicted
	}

	// Before adopting a successful Start reference, prove positive exact
	// ownership under the recorded attempt and backend generation. Once Start
	// has returned a live process, bind under a bounded detached context so a
	// concurrent shutdown cancellation does not abandon the started process.
	bindCtx, bindCancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
	defer bindCancel()
	if !w.verifyPositiveOwnership(bindCtx, baseAuth, c.Job.OperationID, proc.Ref()) {
		if uerr := w.unresolvedAttempt(ctx, c, attempt, "start_ownership_unverified"); uerr != nil && !errors.Is(uerr, errUnconfirmedStop) {
			return nil, uerr
		}
		return nil, errStartUnconfirmed
	}

	// Atomically revalidate the live fence and committed intent under the job
	// lock before persisting ProcessRef and the bound InstanceID.
	bindErr := w.Tx.InTx(bindCtx, func(ctx context.Context) error {
		cur, lerr := w.Store.Lock(ctx, c.Job.ID)
		if lerr != nil {
			return lerr
		}
		if ferr := w.checkLiveFence(cur, c); ferr != nil {
			return ferr
		}
		atts, aerr := w.Store.Attempts(ctx, c.Job.ID)
		if aerr != nil {
			return aerr
		}
		var curAttempt *outbound.Attempt
		for i := range atts {
			if atts[i].ID == attempt.ID {
				curAttempt = &atts[i]
				break
			}
		}
		if curAttempt == nil || curAttempt.State != job.AttemptLaunching || curAttempt.TerminationConfirmed || curAttempt.ProcessRef != "" ||
			curAttempt.JobID != cur.ID || curAttempt.ClaimEpoch != cur.ClaimEpoch || curAttempt.Worker != cur.LeaseOwner {
			return ErrFenced
		}
		committedAuth, found, aerr := ps.AttemptAuthority(ctx, attempt.ID)
		if aerr != nil || !found || committedAuth != authRec {
			return ErrFenced
		}
		if err := w.Store.UpdateAttempt(ctx, outbound.AttemptUpdate{
			ID: attempt.ID, JobID: cur.ID, ClaimEpoch: cur.ClaimEpoch, Worker: cur.LeaseOwner,
			State: job.AttemptRunning, ProcessRef: proc.Ref(),
		}); err != nil {
			return err
		}
		boundRec := authRec
		boundRec.InstanceID = proc.Ref()
		return ps.RecordAttemptAuthority(ctx, boundRec)
	})
	if bindErr != nil {
		// Permit protective cleanup only when backend identity still matches
		// and proc.Ref() is positively owned by this attempt.
		if curBackend, cerr := w.currentBackend(); cerr == nil && curBackend.ID == backend.ID && curBackend.Generation == backend.Generation &&
			w.verifyPositiveOwnership(ctx, baseAuth, c.Job.OperationID, proc.Ref()) {
			stopAttempt := attempt
			stopAttempt.ProcessRef = proc.Ref()
			a := &Active{Claim: c, Attempt: stopAttempt, Process: proc, OperationDigest: opDigest, Backend: backend, HasBackend: true}
			_, _, _ = w.stopWithProof(ctx, a)
		}
		if errors.Is(bindErr, ErrFenced) {
			return nil, ErrFenced
		}
		_ = w.unresolvedAttempt(ctx, c, attempt, "process_ref_write_failed")
		return nil, errProcessRefPersistFailed
	}
	attempt.State, attempt.ProcessRef = job.AttemptRunning, proc.Ref()
	return &Active{Claim: c, Attempt: attempt, Process: proc, OperationDigest: opDigest, Backend: backend, HasBackend: true}, nil
}

func (w *Worker) launchRequest(ctx context.Context, c *Claim) (inbound.ScopeRequest, error) {
	req := inbound.ScopeRequest{Point: domscope.PointE3, Job: c.Job, PreviousTreeConfirmed: true}
	if c.Job.ApprovalID != "" {
		n, err := w.Store.RunningCount(ctx, c.Job.ApprovalID)
		if err != nil {
			return req, err
		}
		req.RunningJobs = max(n-1, 0)
	}
	attempts, err := w.Store.Attempts(ctx, c.Job.ID)
	if err != nil {
		return req, err
	}
	if len(attempts) > 0 {
		ok, perr := w.hasValidatedPriorProof(ctx, attempts[len(attempts)-1])
		if perr != nil {
			return req, perr
		}
		req.PreviousTreeConfirmed = ok
	}
	return req, nil
}

func (w *Worker) cancelStopped(ctx context.Context, c *Claim) (bool, error) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
	defer cancel()
	var cancelled bool
	err := w.Tx.InTx(rctx, func(ctx context.Context) error {
		cancelled = false
		cur, err := w.Store.Lock(ctx, c.Job.ID)
		if err != nil {
			return err
		}
		asked := cur.Control == job.ControlStopRequested || (cur.Control == job.ControlStopFailed && cur.ControlReason != "")
		if cur.State != job.Running || cur.ClaimEpoch != c.Fence.Epoch || cur.LeaseOwner != c.Fence.Worker || !asked {
			return nil
		}
		atts, aerr := w.Store.Attempts(ctx, c.Job.ID)
		if aerr != nil {
			return aerr
		}
		for i := range atts {
			if atts[i].ClaimEpoch == c.Fence.Epoch {
				return nil
			}
		}
		cancelled = true
		return w.Store.Move(ctx, outbound.MoveJob{
			JobID: cur.ID, From: job.Running, To: job.Cancelled, Epoch: c.Fence.Epoch, Worker: c.Fence.Worker,
			Control: job.ControlStopConfirmed, FailureClass: job.FailureStopped, Reason: job.FailureStopped, Actor: workerActor,
		})
	})
	if err != nil {
		return false, err
	}
	if cancelled {
		w.record(ctx, "job.stop_confirmed", audit.Success, "", c.Job, "", map[string]any{"attempt": 0})
	}
	return cancelled, nil
}

func (w *Worker) failClaimed(ctx context.Context, c *Claim, decision, class string, why ...string) error {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
	defer cancel()
	err := w.Tx.InTx(rctx, func(ctx context.Context) error {
		return w.Store.Move(ctx, outbound.MoveJob{
			JobID: c.Job.ID, From: job.Running, To: job.Failed, Epoch: c.Fence.Epoch, Worker: c.Fence.Worker,
			FailureClass: class, Reason: class, Actor: workerActor,
		})
	})
	if err != nil {
		return err
	}
	reason := class
	if len(why) > 0 {
		reason = why[0]
	}
	w.record(ctx, "job.failed", audit.Failure, reason, c.Job, decision, map[string]any{"failureClass": class})
	return nil
}

type ended struct {
	state      job.AttemptState
	errorClass string
	exit       *int
	confirmed  bool
	cause      job.Cause
	success    bool
	stopped    bool
	receipt    *outbound.TerminalCleanupReceipt
	auth       attemptAuthority
}

func (w *Worker) endAttempt(ctx context.Context, a *Active, e ended) error {
	if isTerminalAttemptState(e.state) && !e.confirmed {
		return errUnconfirmedStop
	}
	if e.confirmed && e.receipt == nil {
		return errProofMissing
	}
	ps, perr := w.proofStore()
	if perr != nil {
		return perr
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
	defer cancel()
	var outcome job.Outcome
	var to job.State
	err := w.Tx.InTx(rctx, func(ctx context.Context) error {
		outcome = job.Outcome{}
		to = ""
		cur, err := w.Store.Lock(ctx, a.Claim.Job.ID)
		if err != nil {
			return err
		}
		if err := w.checkLiveFence(cur, a.Claim); err != nil {
			return err
		}
		attempts, err := w.Store.Attempts(ctx, a.Claim.Job.ID)
		if err != nil {
			return err
		}
		var curAttempt *outbound.Attempt
		for i := range attempts {
			if attempts[i].ID == a.Attempt.ID {
				curAttempt = &attempts[i]
				break
			}
		}
		if curAttempt == nil || !curAttempt.State.Live() || curAttempt.TerminationConfirmed {
			return ErrFenced
		}
		if curAttempt.JobID != cur.ID || curAttempt.ClaimEpoch != cur.ClaimEpoch || curAttempt.Worker != cur.LeaseOwner || curAttempt.ProcessRef != a.Attempt.ProcessRef {
			return ErrFenced
		}
		// Reload independent AttemptAuthorityRecord under the lock and verify
		// it matches both the active attempt and the validated receipt.
		recAuth, lerr := w.loadRecordedAuthority(ctx, *curAttempt)
		if lerr != nil || recAuth != e.auth {
			return ErrFenced
		}
		if a.Attempt.ProcessRef != "" && recAuth.instanceID != a.Attempt.ProcessRef {
			return ErrFenced
		}
		if e.confirmed {
			if err := validateTerminalReceipt(*e.receipt, recAuth, false); err != nil {
				return ErrFenced
			}
			if err := ps.RecordAttemptProof(ctx, *e.receipt); err != nil {
				return err
			}
		}

		attemptState := e.state
		errClass := e.errorClass
		var retryBlock job.RetryBlockReason
		if e.receipt != nil {
			retryBlock = e.receipt.RetryBlockReason
		}
		mv := outbound.MoveJob{JobID: cur.ID, From: job.Running, Epoch: a.Claim.Fence.Epoch, Worker: a.Claim.Fence.Worker, Actor: workerActor}
		switch {
		case e.stopped || isStopRequested(cur):
			attemptState = job.AttemptCancelled
			errClass = job.FailureStopped
			mv.To, mv.Control, mv.FailureClass, mv.Reason = job.Cancelled, job.ControlStopConfirmed, job.FailureStopped, job.FailureStopped
		case e.success && retryBlock == "":
			mv.To = job.Succeeded
		default:
			if retryBlock != "" && attemptState != job.AttemptTimedOut {
				attemptState, errClass = job.AttemptFailed, job.FailureNotRetryable
			}
			outcome = job.DecideRetry(job.RetryInput{
				Policy: cur.RetryPolicy, Risk: cur.Risk, Cause: e.cause, Attempts: cur.Attempts, MaxAttempts: cur.MaxAttempts,
				Control: cur.Control, TerminationConfirmed: e.confirmed, RetryBlockReason: retryBlock,
			})
			switch outcome.Action {
			case job.ActionRequeue:
				mv.To, mv.AvailableAt, mv.Reason = job.Queued, w.Now(), string(e.cause)
			case job.ActionFail:
				mv.To, mv.FailureClass, mv.Reason = job.Failed, outcome.FailureClass, outcome.FailureClass
			default:
				return errUnconfirmedStop
			}
		}
		if err := w.Store.UpdateAttempt(ctx, outbound.AttemptUpdate{
			ID: a.Attempt.ID, JobID: cur.ID, ClaimEpoch: cur.ClaimEpoch, Worker: cur.LeaseOwner,
			State: attemptState, ErrorClass: errClass, ExitCode: e.exit, End: true, ConfirmTermination: e.confirmed,
		}); err != nil {
			return err
		}
		to = mv.To
		return w.Store.Move(ctx, mv)
	})
	if err != nil {
		return err
	}
	j := a.Claim.Job
	switch {
	case to == job.Succeeded:
		w.record(ctx, "job.succeeded", audit.Success, "", j, "", map[string]any{"attempt": a.Attempt.No})
	case to == job.Cancelled:
		w.record(ctx, "job.stop_confirmed", audit.Success, "", j, "", map[string]any{"attempt": a.Attempt.No})
	case to == job.Failed:
		w.record(ctx, "job.failed", audit.Failure, outcome.FailureClass, j, "", map[string]any{"attempt": a.Attempt.No})
	}
	return nil
}

func (w *Worker) Supervise(ctx context.Context, a *Active) error {
	beat := time.NewTicker(w.Timing.Heartbeat)
	poll := time.NewTicker(w.Timing.ControlPoll)
	defer beat.Stop()
	defer poll.Stop()
	for {
		select {
		case exit, ok := <-a.Process.Done():
			if !ok {
				return w.stopFailedWithReason(ctx, a, "done_channel_closed")
			}
			return w.onExit(ctx, a, exit)
		case <-beat.C:
			bctx, cancel := context.WithTimeout(ctx, w.Timing.LeaseTTL)
			ctl, err := w.Store.Heartbeat(bctx, a.Claim.Fence, w.Now().Add(w.Timing.LeaseTTL))
			cancel()
			if errors.Is(err, ErrFenced) {
				return w.abandon(ctx, a)
			}
			if err == nil && ctl != job.ControlNone {
				return w.stop(ctx, a)
			}
		case <-poll.C:
			pctx, cancel := context.WithTimeout(ctx, w.Timing.LeaseTTL)
			ctl, err := w.Store.Control(pctx, a.Claim.Fence)
			cancel()
			if errors.Is(err, ErrFenced) {
				return w.abandon(ctx, a)
			}
			if err == nil && ctl != job.ControlNone {
				return w.stop(ctx, a)
			}
		case <-ctx.Done():
			return w.shutdown(ctx, a)
		}
	}
}

func (w *Worker) finishOrFailClosed(ctx context.Context, a *Active, e ended, reason string) error {
	err := w.endAttempt(ctx, a, e)
	if err != nil && !errors.Is(err, ErrFenced) {
		return w.stopFailedWithReason(ctx, a, reason)
	}
	return err
}

func (w *Worker) onExit(ctx context.Context, a *Active, exit outbound.ProcessExit) error {
	if exit.Err != nil {
		receipt, auth, err := w.stopWithProof(ctx, a)
		if err != nil {
			return w.stopFailedWithReason(ctx, a, "wait_stop_unconfirmed")
		}
		end := ended{
			state: job.AttemptFailed, errorClass: "wait_failed", exit: receipt.ExitCode, confirmed: true,
			receipt: &receipt, auth: auth,
		}
		if receipt.TimedOut {
			end.state, end.errorClass, end.cause = job.AttemptTimedOut, job.FailureTimedOut, job.CauseTimeout
		}
		return w.finishOrFailClosed(ctx, a, end, "wait_stop_unconfirmed")
	}
	receipt, auth, err := w.receiptForExit(ctx, a, exit)
	if err != nil {
		return w.stopFailedWithReason(ctx, a, "invalid_terminal_receipt")
	}
	code := *receipt.ExitCode
	switch {
	case receipt.TimedOut:
		return w.finishOrFailClosed(ctx, a, ended{
			state: job.AttemptTimedOut, errorClass: job.FailureTimedOut, exit: &code, confirmed: true,
			cause: job.CauseTimeout, receipt: &receipt, auth: auth,
		}, "invalid_terminal_receipt")
	case code == 0:
		return w.finishOrFailClosed(ctx, a, ended{
			state: job.AttemptSucceeded, exit: &code, confirmed: true, success: true,
			receipt: &receipt, auth: auth,
		}, "invalid_terminal_receipt")
	}
	return w.finishOrFailClosed(ctx, a, ended{
		state: job.AttemptFailed, errorClass: "exit_code", exit: &code, confirmed: true,
		cause: job.CauseExecution, receipt: &receipt, auth: auth,
	}, "invalid_terminal_receipt")
}

func (w *Worker) stopProcess(ctx context.Context, a *Active) error {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.Timing.StopTimeout)
	defer cancel()
	return a.Process.Stop(sctx)
}

func (w *Worker) stop(ctx context.Context, a *Active) error {
	receipt, auth, err := w.stopWithProof(ctx, a)
	if err != nil {
		return w.stopFailedWithReason(ctx, a, "stop_failed")
	}
	return w.finishOrFailClosed(ctx, a, ended{
		state: job.AttemptCancelled, errorClass: job.FailureStopped, exit: receipt.ExitCode, confirmed: true,
		stopped: true, receipt: &receipt, auth: auth,
	}, "stop_failed")
}

func (w *Worker) stopFailedWithReason(ctx context.Context, a *Active, reason string) error {
	return w.unresolvedAttempt(ctx, a.Claim, a.Attempt, reason)
}

func (w *Worker) abandon(ctx context.Context, a *Active) error {
	if a != nil && a.Claim != nil && a.Attempt.ProcessRef != "" {
		if auth, err := w.authorityForActive(a); err == nil && w.verifyPositiveOwnership(ctx, auth, a.Claim.Job.OperationID, a.Attempt.ProcessRef) {
			_, _, _ = w.stopWithProof(ctx, a)
		}
	}
	return ErrFenced
}

func (w *Worker) shutdown(ctx context.Context, a *Active) error {
	receipt, auth, err := w.stopWithProof(ctx, a)
	if err != nil {
		return w.stopFailedWithReason(ctx, a, "shutdown_stop_unconfirmed")
	}
	return w.finishOrFailClosed(ctx, a, ended{
		state: job.AttemptKilled, errorClass: "worker_shutdown", exit: receipt.ExitCode, confirmed: true,
		cause: job.CauseExecution, receipt: &receipt, auth: auth,
	}, "shutdown_stop_unconfirmed")
}
