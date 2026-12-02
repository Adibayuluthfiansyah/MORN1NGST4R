package job

import (
	"context"
	"errors"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func bindingOf(in outbound.ScopeInput) approval.Binding {
	return approval.Binding{ValidationID: in.Validation.ID, ScopeVersionID: in.Policy.ScopeVersionID, PolicySnapshot: in.Policy.PolicySnapshot}
}

func approvalReason(err error) (string, bool) {
	r, ok := approval.ReasonOf(err)
	return string(r), ok
}

// reapBatch bounds the jobs that one pass handles.
const reapBatch = 20

// Reap handles the jobs that no worker looks after: a job whose lease ended, and
// a job that waits (queued or awaiting approval) with a stop request. Any worker
// may run it, and the row locks keep two workers off one job. It returns the
// first error after it has tried every job.
func (w *Worker) Reap(ctx context.Context) error {
	var first error
	note := func(err error) {
		if err != nil && first == nil && !errors.Is(err, ErrFenced) {
			first = err
		}
	}
	var expired, waiting []outbound.JobRecord
	err := w.Tx.InTx(ctx, func(ctx context.Context) error {
		var err error
		if expired, err = w.Store.ExpiredLeases(ctx, w.Now(), reapBatch); err != nil {
			return err
		}
		if waiting, err = w.Store.StopRequestedWaiting(ctx, reapBatch); err != nil {
			return err
		}
		// A job that waits with a stop request is cancelled where it stands.
		for _, j := range waiting {
			if err := w.Store.Cancel(ctx, outbound.CancelJob{
				JobID: j.ID, From: j.State, Control: job.ControlStopConfirmed, Reason: job.FailureStopped, Actor: outbound.TransitionActor{Kind: "system"},
			}); err != nil {
				return err
			}
		}
		// The attempts of expired leases are marked lost in the same pass.
		for _, j := range expired {
			if err := w.markLost(ctx, j); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, j := range waiting {
		w.record(ctx, "job.stop_confirmed", audit.Success, "", j, "", map[string]any{"state": string(j.State)})
	}
	for _, j := range expired {
		w.record(ctx, "job.lease_lost", audit.Failure, "lease_expired", j, "", map[string]any{"epoch": j.ClaimEpoch, "worker": j.LeaseOwner})
		note(w.settleLost(ctx, j))
	}
	return first
}

// markLost marks the live attempt of the expired claim as lost. A job that was
// claimed and never launched has no attempt to mark.
func (w *Worker) markLost(ctx context.Context, j outbound.JobRecord) error {
	attempts, err := w.Store.Attempts(ctx, j.ID)
	if err != nil {
		return err
	}
	for _, a := range attempts {
		if a.ClaimEpoch == j.ClaimEpoch && a.State.Live() {
			if err := w.Store.UpdateAttempt(ctx, outbound.AttemptUpdate{
				ID: a.ID, JobID: j.ID, ClaimEpoch: j.ClaimEpoch, Worker: j.LeaseOwner,
				State: job.AttemptLost, End: true,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// settleLost decides the job of an expired lease (D-49, D-80). A claim without
// an attempt is queued again at once, and its approval use stays consumed. A
// claim with an attempt waits for the confirmed end of the process tree, and then
// the retry rules decide: an intrusive job fails, a retryable one is requeued.
// The decision is made on the locked row, so a stop request that arrives while
// the reaper works is never overwritten: it ends in a cancellation.
func (w *Worker) settleLost(ctx context.Context, j outbound.JobRecord) error {
	gen, ok := w.Recovery.Generation()
	if !ok || gen == 0 {
		return ErrFenced
	}
	attempts, err := w.Store.Attempts(ctx, j.ID)
	if err != nil {
		return err
	}
	var last *outbound.Attempt
	for i := range attempts {
		if attempts[i].ClaimEpoch == j.ClaimEpoch {
			last = &attempts[i]
		}
	}

	var (
		validatedReceipt *outbound.TerminalCleanupReceipt
		recordedAuth     attemptAuthority
		targetAuth       attemptAuthority
	)
	if last != nil {
		if last.Worker == "" || last.Worker != j.LeaseOwner {
			return w.terminationFailed(ctx, j, w.fence(j), *last)
		}
		ps, perr := w.proofStore()
		if perr != nil {
			return w.terminationFailed(ctx, j, w.fence(j), *last)
		}
		auth, aerr := w.loadRecordedAuthority(ctx, *last)
		if aerr != nil {
			return w.terminationFailed(ctx, j, w.fence(j), *last)
		}
		recordedAuth = auth
		targetAuth = auth

		if existing, found, err := ps.AttemptProof(ctx, last.ID); err == nil && found {
			if validateTerminalReceipt(existing, targetAuth, false) == nil {
				validatedReceipt = &existing
			}
		}

		if validatedReceipt == nil {
			if last.TerminationConfirmed {
				return w.terminationFailed(ctx, j, w.fence(j), *last)
			}
			if gen != recordedAuth.recoveryGeneration {
				return w.terminationFailed(ctx, j, w.fence(j), *last)
			}
			curBackend, berr := w.currentBackend()
			if berr != nil || curBackend.ID != recordedAuth.backend.ID || curBackend.Generation != recordedAuth.backend.Generation {
				return w.terminationFailed(ctx, j, w.fence(j), *last)
			}
			proofRunner, ok := w.Runner.(outbound.ProofAttemptRunner)
			if !ok {
				return w.terminationFailed(ctx, j, w.fence(j), *last)
			}
			baseReq := outbound.AttemptRecoveryRequest{
				JobID:              recordedAuth.jobID,
				AttemptID:          recordedAuth.attemptID,
				ClaimEpoch:         recordedAuth.claimEpoch,
				Worker:             recordedAuth.worker,
				RecoveryGeneration: recordedAuth.recoveryGeneration,
				OperationID:        j.OperationID,
				OperationDigest:    recordedAuth.operationDigest,
				BackendID:          recordedAuth.backend.ID,
				BackendGeneration:  recordedAuth.backend.Generation,
				ProcessRef:         recordedAuth.instanceID,
			}
			var expectedBindingRef string
			var expectedNoLaunch bool
			if recordedAuth.instanceID == "" {
				// Empty ProcessRef requires a scoped authoritative lookup under the
				// recorded backend and attempt BEFORE issuing any cleanup mutation.
				lctx, lcancel := context.WithTimeout(ctx, w.Timing.StopTimeout)
				owned, lerr := proofRunner.LookupOwnedInstance(lctx, baseReq)
				lcancel()
				if lerr != nil || validateOwnedInstance(owned, recordedAuth) != nil {
					return w.terminationFailed(ctx, j, w.fence(j), *last)
				}
				expectedNoLaunch = owned.NoLaunch
				expectedBindingRef = owned.InstanceBindingRef
				if !owned.NoLaunch {
					targetAuth.instanceID = owned.InstanceID
					baseReq.ProcessRef = owned.InstanceID
				}
			}

			// Unified local pre-dispatch fence for both empty-reference and
			// known-reference recovery paths. Hold the DB lock only long enough
			// to revalidate the expired claim and recorded attempt authority;
			// release the lock before any backend call.
			var (
				stillExpired     bool
				lockedLeaseUntil time.Time
			)
			fenceErr := w.Tx.InTx(ctx, func(ctx context.Context) error {
				cur, lerr := w.Store.Lock(ctx, j.ID)
				if lerr != nil {
					return lerr
				}
				if cur.State != job.Running || cur.ClaimEpoch != j.ClaimEpoch || cur.LeaseOwner != j.LeaseOwner {
					return nil
				}
				if !cur.LeaseExpiresAt.IsZero() && !cur.LeaseExpiresAt.Before(w.Now()) {
					return nil
				}
				curAttempts, aerr := w.Store.Attempts(ctx, cur.ID)
				if aerr != nil {
					return aerr
				}
				var curLast *outbound.Attempt
				for i := range curAttempts {
					if curAttempts[i].ClaimEpoch == cur.ClaimEpoch {
						curLast = &curAttempts[i]
					}
				}
				if curLast == nil || curLast.ID != last.ID || curLast.JobID != cur.ID ||
					curLast.ClaimEpoch != cur.ClaimEpoch || curLast.Worker != cur.LeaseOwner ||
					curLast.ProcessRef != last.ProcessRef || curLast.TerminationConfirmed {
					return ErrFenced
				}
				curAuth, cerr := w.loadRecordedAuthority(ctx, *curLast)
				if cerr != nil || curAuth != recordedAuth {
					return ErrFenced
				}
				lockedLeaseUntil = cur.LeaseExpiresAt
				stillExpired = true
				return nil
			})
			if fenceErr != nil {
				return fenceErr
			}
			if !stillExpired {
				return nil
			}
			// Recheck recovery generation, backend identity, lease expiry, and
			// context AFTER the lock transaction returns and immediately before
			// dispatching ReconcileAttempt.
			curGen, gok := w.Recovery.Generation()
			if !gok || curGen != gen || curGen != recordedAuth.recoveryGeneration {
				return ErrFenced
			}
			curBackendAfter, berrAfter := w.currentBackend()
			if berrAfter != nil || curBackendAfter.ID != recordedAuth.backend.ID || curBackendAfter.Generation != recordedAuth.backend.Generation {
				return w.terminationFailed(ctx, j, w.fence(j), *last)
			}
			if !lockedLeaseUntil.IsZero() && !lockedLeaseUntil.Before(w.Now()) {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			tctx, cancel := context.WithTimeout(ctx, w.Timing.StopTimeout)
			receipt, terr := proofRunner.ReconcileAttempt(tctx, baseReq)
			cancel()
			if terr != nil {
				return w.terminationFailed(ctx, j, w.fence(j), *last)
			}
			if err := validateTerminalReceipt(receipt, targetAuth, false); err != nil {
				return w.terminationFailed(ctx, j, w.fence(j), *last)
			}
			if recordedAuth.instanceID == "" {
				if receipt.NoLaunch != expectedNoLaunch {
					return w.terminationFailed(ctx, j, w.fence(j), *last)
				}
				if !expectedNoLaunch && receipt.InstanceBindingRef != expectedBindingRef {
					return w.terminationFailed(ctx, j, w.fence(j), *last)
				}
			}
			validatedReceipt = &receipt
		}
	}

	var after func()
	octx := ctx
	err = w.Tx.InTx(ctx, func(ctx context.Context) error {
		after = nil
		cur, err := w.Store.Lock(ctx, j.ID)
		if err != nil {
			return err
		}
		if cur.State != job.Running || cur.ClaimEpoch != j.ClaimEpoch || cur.LeaseOwner != j.LeaseOwner {
			return nil
		}
		if !cur.LeaseExpiresAt.IsZero() && !cur.LeaseExpiresAt.Before(w.Now()) {
			return nil
		}
		curGen, genOK := w.Recovery.Generation()
		if !genOK || curGen != gen {
			return ErrFenced
		}
		curAttempts, aerr := w.Store.Attempts(ctx, cur.ID)
		if aerr != nil {
			return aerr
		}
		var curLast *outbound.Attempt
		for i := range curAttempts {
			if curAttempts[i].ClaimEpoch == cur.ClaimEpoch {
				curLast = &curAttempts[i]
			}
		}
		if last == nil {
			if curLast != nil {
				return ErrFenced
			}
		} else {
			if curLast == nil || curLast.ID != last.ID || curLast.JobID != cur.ID ||
				curLast.ClaimEpoch != cur.ClaimEpoch || curLast.Worker != cur.LeaseOwner ||
				curLast.ProcessRef != last.ProcessRef {
				return ErrFenced
			}
			if validatedReceipt == nil {
				return ErrFenced
			}
			ps, perr := w.proofStore()
			if perr != nil {
				return perr
			}
			curAuth, cerr := w.loadRecordedAuthority(ctx, *curLast)
			if cerr != nil || curAuth != recordedAuth {
				return ErrFenced
			}
			if err := validateTerminalReceipt(*validatedReceipt, targetAuth, false); err != nil {
				return ErrFenced
			}
			if recordedAuth.instanceID == "" && targetAuth.instanceID != "" {
				if err := ps.RecordAttemptAuthority(ctx, targetAuth.toRecord()); err != nil {
					return err
				}
			}
			if err := ps.RecordAttemptProof(ctx, *validatedReceipt); err != nil {
				return err
			}
			if !curLast.TerminationConfirmed {
				if err := w.Store.UpdateAttempt(ctx, outbound.AttemptUpdate{
					ID: last.ID, JobID: cur.ID, ClaimEpoch: cur.ClaimEpoch, Worker: cur.LeaseOwner,
					ConfirmTermination: true,
				}); err != nil {
					return err
				}
			}
		}
		fenced := func(m outbound.MoveJob) error {
			m.JobID, m.From, m.Epoch, m.Worker, m.Actor = cur.ID, job.Running, cur.ClaimEpoch, cur.LeaseOwner, outbound.TransitionActor{Kind: "system"}
			return w.Store.Move(ctx, m)
		}
		control := cur.Control
		if control == job.ControlStopFailed && cur.ControlReason == "" {
			control = job.ControlNone
		}
		if control != job.ControlNone {
			if err := fenced(outbound.MoveJob{To: job.Cancelled, Control: job.ControlStopConfirmed, FailureClass: job.FailureStopped, Reason: job.FailureStopped}); err != nil {
				return err
			}
			after = func() {
				w.record(octx, "job.stop_confirmed", audit.Success, "", cur, "", map[string]any{"attempts": cur.Attempts})
			}
			return nil
		}
		if last == nil {
			return fenced(outbound.MoveJob{To: job.Queued, Control: job.ControlNone, Reason: "claim_not_launched", AvailableAt: w.Now()})
		}
		cause := job.CauseLeaseLost
		var retryBlock job.RetryBlockReason
		if validatedReceipt != nil {
			retryBlock = validatedReceipt.RetryBlockReason
			if validatedReceipt.TimedOut {
				cause = job.CauseTimeout
			}
		}
		out := job.DecideRetry(job.RetryInput{
			Policy: cur.RetryPolicy, Risk: cur.Risk, Cause: cause, Attempts: cur.Attempts, MaxAttempts: cur.MaxAttempts,
			Control: control, TerminationConfirmed: true, RetryBlockReason: retryBlock,
		})
		switch out.Action {
		case job.ActionRequeue:
			return fenced(outbound.MoveJob{To: job.Queued, Control: job.ControlNone, Reason: string(job.CauseLeaseLost), AvailableAt: w.Now()})
		case job.ActionFail:
			if err := fenced(outbound.MoveJob{To: job.Failed, FailureClass: out.FailureClass, Reason: out.FailureClass}); err != nil {
				return err
			}
			after = func() {
				w.record(octx, "job.failed", audit.Failure, out.FailureClass, cur, "", map[string]any{"cause": string(cause)})
			}
		}
		return nil
	})
	if err != nil {
		if last != nil && !errors.Is(err, ErrFenced) {
			_ = w.terminationFailed(ctx, j, w.fence(j), *last)
		}
		return err
	}
	if after != nil {
		after()
	}
	return nil
}

// terminationFailed says, once, that a lost process tree could not be confirmed
// gone. The job stays where it is: nothing is requeued while a process may run.
func (w *Worker) terminationFailed(ctx context.Context, j outbound.JobRecord, f outbound.Fence, a outbound.Attempt) error {
	if j.Control == job.ControlStopFailed {
		return nil
	}
	err := w.Tx.InTx(ctx, func(ctx context.Context) error {
		if err := w.Store.SetControl(ctx, f, job.ControlStopFailed); err != nil {
			return err
		}
		return w.Alerts.Raise(ctx, "sandbox_unavailable", map[string]any{"jobId": j.ID, "attemptId": a.ID, "reason": "termination_unconfirmed"})
	})
	w.record(ctx, "job.stop_failed", audit.Failure, "termination_unconfirmed", j, "", map[string]any{"attempt": a.No})
	return err
}
