package worker_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	appjob "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/job"
	appscope "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// TestAttemptProofTransactionRollback verifies that rolling back either the
// launch-intent transaction or the terminal proof+confirmation+move transaction
// leaves zero partial state in PostgreSQL.
func TestAttemptProofTransactionRollback(t *testing.T) {
	r := newRig(t)
	f := r.seedJob(jobSpec{Risk: job.Passive, Retry: job.RetryBounded, MaxAttempts: 2})
	store := persistence.NewJobs(r.pool)
	tx := persistence.NewTransactor(r.pool)

	// Claim the job so we have a valid running fence.
	if err := tx.InTx(t.Context(), func(ctx context.Context) error {
		return store.Claim(ctx, outbound.ClaimJob{
			Fence:      outbound.Fence{JobID: f.JobID, Epoch: 1, Worker: "w-tx"},
			LeaseUntil: r.clock.Now().Add(time.Minute),
			Generation: 1,
		})
	}); err != nil {
		t.Fatalf("claim: %v", err)
	}

	var decisionID string
	if err := r.c.Owner(t).QueryRow(t.Context(), `
		INSERT INTO morningstar.policy_decisions (id, program_id, assessment_id, point, job_id, outcome, scope_version_id, validation_id, policy_snapshot_hash)
		VALUES (uuidv7(), $1, $2, 'E3', $3, 'allow', $4, $5, $6) RETURNING id`,
		r.b.ProgramID, r.b.AssessmentID, f.JobID, r.b.ScopeID, r.b.ValidationID, r.b.PolicyHash).Scan(&decisionID); err != nil {
		t.Fatal(err)
	}

	rollbackErr := errors.New("intentional rollback")
	attemptID := ids.New()
	digest := f.Op.Hash()

	// 1. Roll back AddAttempt + RecordAttemptAuthority.
	err := tx.InTx(t.Context(), func(ctx context.Context) error {
		if _, err := store.AddAttempt(ctx, outbound.NewAttempt{
			ID:         attemptID,
			Fence:      outbound.Fence{JobID: f.JobID, Epoch: 1, Worker: "w-tx"},
			DecisionID: decisionID,
		}); err != nil {
			return err
		}
		if err := store.RecordAttemptAuthority(ctx, outbound.AttemptAuthorityRecord{
			JobID:              f.JobID,
			AttemptID:          attemptID,
			ClaimEpoch:         1,
			Worker:             "w-tx",
			RecoveryGeneration: 1,
			OperationDigest:    digest,
			BackendID:          "fake-integration-backend",
			BackendGeneration:  1,
		}); err != nil {
			return err
		}
		return rollbackErr
	})
	if !errors.Is(err, rollbackErr) {
		t.Fatalf("intent rollback err = %v, want %v", err, rollbackErr)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempts WHERE job_id = $1`, f.JobID); got != "0" {
		t.Fatalf("attempts after rollback = %s, want 0", got)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempt_authorities WHERE job_id = $1`, f.JobID); got != "0" {
		t.Fatalf("authorities after rollback = %s, want 0", got)
	}

	// Commit the attempt + authority so we can test rollback of proof + confirm + move.
	if err := tx.InTx(t.Context(), func(ctx context.Context) error {
		if _, err := store.AddAttempt(ctx, outbound.NewAttempt{
			ID:         attemptID,
			Fence:      outbound.Fence{JobID: f.JobID, Epoch: 1, Worker: "w-tx"},
			DecisionID: decisionID,
		}); err != nil {
			return err
		}
		return store.RecordAttemptAuthority(ctx, outbound.AttemptAuthorityRecord{
			JobID:              f.JobID,
			AttemptID:          attemptID,
			ClaimEpoch:         1,
			Worker:             "w-tx",
			RecoveryGeneration: 1,
			OperationDigest:    digest,
			BackendID:          "fake-integration-backend",
			BackendGeneration:  1,
		})
	}); err != nil {
		t.Fatalf("commit intent: %v", err)
	}

	// 2. Roll back RecordAttemptProof + UpdateAttempt(ConfirmTermination) + Move.
	err = tx.InTx(t.Context(), func(ctx context.Context) error {
		if err := store.RecordAttemptProof(ctx, outbound.TerminalCleanupReceipt{
			JobID:                f.JobID,
			AttemptID:            attemptID,
			ClaimEpoch:           1,
			Worker:               "w-tx",
			RecoveryGeneration:   1,
			OperationDigest:      digest,
			BackendID:            "fake-integration-backend",
			BackendGeneration:    1,
			NoLaunch:             true,
			NoEarlierSideEffect:  true,
			OperationID:          "op-rb",
			TerminationConfirmed: true,
			CleanupVerified:      true,
			ReceiptRef:           "rcpt-rb",
		}); err != nil {
			return err
		}
		if err := store.UpdateAttempt(ctx, outbound.AttemptUpdate{
			ID:                 attemptID,
			JobID:              f.JobID,
			ClaimEpoch:         1,
			Worker:             "w-tx",
			State:              job.AttemptFailed,
			ErrorClass:         "sandbox_unavailable",
			End:                true,
			ConfirmTermination: true,
		}); err != nil {
			return err
		}
		if err := store.Move(ctx, outbound.MoveJob{
			JobID:  f.JobID,
			From:   job.Running,
			To:     job.Failed,
			Epoch:  1,
			Worker: "w-tx",
			Actor:  outbound.TransitionActor{Kind: "worker"},
			Reason: "test_rollback",
		}); err != nil {
			return err
		}
		return rollbackErr
	})
	if !errors.Is(err, rollbackErr) {
		t.Fatalf("end rollback err = %v, want %v", err, rollbackErr)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempt_proofs WHERE attempt_id = $1`, attemptID); got != "0" {
		t.Fatalf("proofs after rollback = %s, want 0", got)
	}
	if got := r.scalar(`SELECT termination_confirmed_at IS NOT NULL FROM morningstar.job_attempts WHERE id = $1`, attemptID); got != "false" {
		t.Fatalf("termination_confirmed_at after rollback = %s, want false", got)
	}
	if got := r.jobState(f.JobID); got != "running/none/1/1" {
		t.Fatalf("job state after rollback = %s, want running/none/1/1", got)
	}
}

// TestAttemptProofIdempotentReplayAndConflictRejection verifies that identical
// receipt replay succeeds idempotently with a single row, while a conflicting
// receipt is rejected and leaves the stored proof untouched, and stale fences
// cannot confirm termination.
func TestAttemptProofIdempotentReplayAndConflictRejection(t *testing.T) {
	r := newRig(t)
	f := r.seedJob(jobSpec{Risk: job.Passive, Retry: job.RetryNone, MaxAttempts: 1})
	store := persistence.NewJobs(r.pool)
	tx := persistence.NewTransactor(r.pool)

	if err := tx.InTx(t.Context(), func(ctx context.Context) error {
		return store.Claim(ctx, outbound.ClaimJob{
			Fence:      outbound.Fence{JobID: f.JobID, Epoch: 1, Worker: "w-idem"},
			LeaseUntil: r.clock.Now().Add(time.Minute),
			Generation: 1,
		})
	}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	var decisionID string
	if err := r.c.Owner(t).QueryRow(t.Context(), `
		INSERT INTO morningstar.policy_decisions (id, program_id, assessment_id, point, job_id, outcome, scope_version_id, validation_id, policy_snapshot_hash)
		VALUES (uuidv7(), $1, $2, 'E3', $3, 'allow', $4, $5, $6) RETURNING id`,
		r.b.ProgramID, r.b.AssessmentID, f.JobID, r.b.ScopeID, r.b.ValidationID, r.b.PolicyHash).Scan(&decisionID); err != nil {
		t.Fatal(err)
	}

	attemptID := ids.New()
	digest := f.Op.Hash()
	if err := tx.InTx(t.Context(), func(ctx context.Context) error {
		if _, err := store.AddAttempt(ctx, outbound.NewAttempt{
			ID:         attemptID,
			Fence:      outbound.Fence{JobID: f.JobID, Epoch: 1, Worker: "w-idem"},
			DecisionID: decisionID,
		}); err != nil {
			return err
		}
		if err := store.RecordAttemptAuthority(ctx, outbound.AttemptAuthorityRecord{
			JobID:              f.JobID,
			AttemptID:          attemptID,
			ClaimEpoch:         1,
			Worker:             "w-idem",
			RecoveryGeneration: 1,
			OperationDigest:    digest,
			BackendID:          "fake-integration-backend",
			BackendGeneration:  1,
		}); err != nil {
			return err
		}
		return store.RecordAttemptAuthority(ctx, outbound.AttemptAuthorityRecord{
			JobID:              f.JobID,
			AttemptID:          attemptID,
			ClaimEpoch:         1,
			Worker:             "w-idem",
			RecoveryGeneration: 1,
			OperationDigest:    digest,
			BackendID:          "fake-integration-backend",
			BackendGeneration:  1,
			InstanceID:         "inst-1",
		})
	}); err != nil {
		t.Fatalf("setup attempt authority: %v", err)
	}

	// Rebinding authority to a different instance must be rejected.
	if err := store.RecordAttemptAuthority(t.Context(), outbound.AttemptAuthorityRecord{
		JobID:              f.JobID,
		AttemptID:          attemptID,
		ClaimEpoch:         1,
		Worker:             "w-idem",
		RecoveryGeneration: 1,
		OperationDigest:    digest,
		BackendID:          "fake-integration-backend",
		BackendGeneration:  1,
		InstanceID:         "inst-other",
	}); err == nil {
		t.Fatal("rebinding attempt authority to another instance succeeded")
	}

	// Confirming termination without a proof must fail closed.
	if err := store.UpdateAttempt(t.Context(), outbound.AttemptUpdate{
		ID:                 attemptID,
		JobID:              f.JobID,
		ClaimEpoch:         1,
		Worker:             "w-idem",
		State:              job.AttemptSucceeded,
		ProcessRef:         "inst-1",
		End:                true,
		ConfirmTermination: true,
	}); !errors.Is(err, outbound.ErrStaleClaim) {
		t.Fatalf("confirm without proof err = %v, want ErrStaleClaim", err)
	}

	exitCode := 0
	receipt := outbound.TerminalCleanupReceipt{
		JobID:                f.JobID,
		AttemptID:            attemptID,
		ClaimEpoch:           1,
		Worker:               "w-idem",
		RecoveryGeneration:   1,
		OperationDigest:      digest,
		BackendID:            "fake-integration-backend",
		BackendGeneration:    1,
		InstanceID:           "inst-1",
		InstanceBindingRef:   "bind-1",
		OperationID:          "op-1",
		TerminationConfirmed: true,
		CleanupVerified:      true,
		EvidenceRef:          "ev-1",
		ReceiptRef:           "rcpt-1",
		ExitCode:             &exitCode,
	}

	// First insert succeeds.
	if err := store.RecordAttemptProof(t.Context(), receipt); err != nil {
		t.Fatalf("first RecordAttemptProof: %v", err)
	}
	// Identical replay succeeds idempotently.
	if err := store.RecordAttemptProof(t.Context(), receipt); err != nil {
		t.Fatalf("idempotent replay RecordAttemptProof: %v", err)
	}
	// Conflicting receipt is rejected.
	conflict := receipt
	conflict.ReceiptRef = "rcpt-different"
	if err := store.RecordAttemptProof(t.Context(), conflict); err == nil {
		t.Fatal("conflicting RecordAttemptProof succeeded")
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempt_proofs WHERE attempt_id = $1`, attemptID); got != "1" {
		t.Fatalf("proof count = %s, want 1", got)
	}
	stored, ok, err := store.AttemptProof(t.Context(), attemptID)
	if err != nil || !ok || stored.ReceiptRef != "rcpt-1" {
		t.Fatalf("stored proof = %+v, ok=%v, err=%v", stored, ok, err)
	}

	// Stale fence (wrong worker or wrong epoch) is rejected even when proof exists.
	if err := store.UpdateAttempt(t.Context(), outbound.AttemptUpdate{
		ID:                 attemptID,
		JobID:              f.JobID,
		ClaimEpoch:         1,
		Worker:             "w-other",
		State:              job.AttemptSucceeded,
		ProcessRef:         "inst-1",
		End:                true,
		ConfirmTermination: true,
	}); !errors.Is(err, outbound.ErrStaleClaim) {
		t.Fatalf("stale worker confirm err = %v, want ErrStaleClaim", err)
	}
	if err := store.UpdateAttempt(t.Context(), outbound.AttemptUpdate{
		ID:                 attemptID,
		JobID:              f.JobID,
		ClaimEpoch:         2,
		Worker:             "w-idem",
		State:              job.AttemptSucceeded,
		ProcessRef:         "inst-1",
		End:                true,
		ConfirmTermination: true,
	}); !errors.Is(err, outbound.ErrStaleClaim) {
		t.Fatalf("stale epoch confirm err = %v, want ErrStaleClaim", err)
	}

	// Valid fence confirms termination.
	if err := store.UpdateAttempt(t.Context(), outbound.AttemptUpdate{
		ID:                 attemptID,
		JobID:              f.JobID,
		ClaimEpoch:         1,
		Worker:             "w-idem",
		State:              job.AttemptSucceeded,
		ProcessRef:         "inst-1",
		End:                true,
		ConfirmTermination: true,
	}); err != nil {
		t.Fatalf("valid confirm: %v", err)
	}
}

// lostCommitTx commits the underlying PostgreSQL transaction and returns a
// synthetic commit-acknowledgement error once shouldDrop reports true after a
// successful commit.
type lostCommitTx struct {
	inner      outbound.Transactor
	shouldDrop func() bool
	dropCount  atomic.Int32
}

func (l *lostCommitTx) InTx(ctx context.Context, fn func(ctx context.Context) error) error {
	err := l.inner.InTx(ctx, fn)
	if err == nil && l.dropCount.Load() == 0 && l.shouldDrop != nil && l.shouldDrop() {
		l.dropCount.Add(1)
		return errors.New("synthetic lost commit acknowledgement")
	}
	return err
}

// TestLostCommitAckAfterIntentCommitPreservesRecoverability verifies that if
// PostgreSQL commits the launch-intent transaction (AddAttempt +
// RecordAttemptAuthority) but the commit acknowledgement is lost, the worker
// does NOT call Start, does NOT requeue or falsely confirm stop, and the
// committed attempt + authority remain recoverable by a later reaper.
func TestLostCommitAckAfterIntentCommitPreservesRecoverability(t *testing.T) {
	r := newRig(t)
	f := r.seedJob(jobSpec{Risk: job.Passive, Retry: job.RetryBounded, MaxAttempts: 2})

	jobs := persistence.NewJobs(r.pool)
	ev := appscope.New(appscope.Deps{Inputs: r.inputs, Decisions: jobs, Audit: r.sink, NewID: ids.New, Now: r.clock.Now})
	dropTx := &lostCommitTx{
		inner: persistence.NewTransactor(r.pool),
		shouldDrop: func() bool {
			return r.scalar(`SELECT count(*) FROM morningstar.job_attempt_authorities WHERE job_id = $1`, f.JobID) == "1"
		},
	}
	w, err := appjob.New(appjob.Deps{
		Store: jobs, Uses: persistence.NewApprovalUses(r.pool), Tx: dropTx, Evaluator: ev, Runner: r.runner,
		Alerts: persistence.NewAlerts(r.pool), Audit: r.sink, Recovery: r.rec, Timing: r.timing, WorkerID: "w-lostack",
		ClaimPoll: 10 * time.Millisecond, NewID: ids.New, Now: r.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	c := mustClaim(t, w)
	active, err := w.Launch(t.Context(), c)
	if active != nil || err == nil {
		t.Fatalf("Launch after lost commit ack = (%v, %v), want (nil, non-nil)", active, err)
	}
	if dropTx.dropCount.Load() != 1 {
		t.Fatalf("dropCount = %d, want 1", dropTx.dropCount.Load())
	}
	if r.runner.count() != 0 {
		t.Fatalf("runner.Start called %d times after lost commit ack, want 0", r.runner.count())
	}
	if got := r.jobState(f.JobID); got != "running/stop_failed/1/1" {
		t.Fatalf("job state = %s, want running/stop_failed/1/1", got)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempt_authorities WHERE job_id = $1`, f.JobID); got != "1" {
		t.Fatalf("authorities = %s, want 1", got)
	}
	if got := r.scalar(`SELECT termination_confirmed_at IS NOT NULL FROM morningstar.job_attempts WHERE job_id = $1`, f.JobID); got != "false" {
		t.Fatalf("attempt confirmed = %s, want false", got)
	}
}

// syncReconcileRunner wraps fakeRunner to observe and deterministically overlap
// concurrent ReconcileAttempt calls without mutating fakeRunner semantics.
type syncReconcileRunner struct {
	*fakeRunner
	reconcileCalls atomic.Int32
	entered        chan struct{}
	release        chan struct{}
}

func (s *syncReconcileRunner) ReconcileAttempt(ctx context.Context, req outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
	s.reconcileCalls.Add(1)
	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		default:
		}
	}
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			return outbound.TerminalCleanupReceipt{}, ctx.Err()
		}
	}
	return s.fakeRunner.ReconcileAttempt(ctx, req)
}

func (r *rig) workerWithRunner(id string, runner outbound.AttemptRunner) *appjob.Worker {
	r.t.Helper()
	jobs := persistence.NewJobs(r.pool)
	ev := appscope.New(appscope.Deps{Inputs: r.inputs, Decisions: jobs, Audit: r.sink, NewID: ids.New, Now: r.clock.Now})
	w, err := appjob.New(appjob.Deps{
		Store: jobs, Uses: persistence.NewApprovalUses(r.pool), Tx: persistence.NewTransactor(r.pool), Evaluator: ev, Runner: runner,
		Alerts: persistence.NewAlerts(r.pool), Audit: r.sink, Recovery: r.rec, Timing: r.timing, WorkerID: id, ClaimPoll: 10 * time.Millisecond,
		NewID: ids.New, Now: r.clock.Now,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return w
}

// TestConcurrentReapersProduceAtMostOneProofAndRequeue launches an attempt
// without Watch/graceful shutdown (simulating a vanished worker), asserts the
// expired unconfirmed attempt is pending before any reaper runs, overlaps two
// concurrent reapers deterministically around ReconcileAttempt/publication, and
// verifies exactly one proof, one confirmation, and one lease_lost transition.
func TestConcurrentReapersProduceAtMostOneProofAndRequeue(t *testing.T) {
	r := newRig(t)
	f := r.seedJob(jobSpec{Risk: job.LowImpact, Retry: job.RetryBounded, MaxAttempts: 2})

	vanished := r.worker("w-vanished")
	act := mustLaunch(t, vanished, mustClaim(t, vanished))

	// Prove the expired, unconfirmed attempt is pending before either reaper runs.
	if got := r.jobState(f.JobID); got != "running/none/1/1" {
		t.Fatalf("pre-reap job state = %s, want running/none/1/1", got)
	}
	if got := r.scalar(`SELECT state || '/' || (termination_confirmed_at IS NOT NULL) FROM morningstar.job_attempts WHERE id = $1`, act.Attempt.ID); got != "running/false" {
		t.Fatalf("pre-reap attempt = %s, want running/false", got)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempt_proofs WHERE job_id = $1`, f.JobID); got != "0" {
		t.Fatalf("pre-reap proof count = %s, want 0", got)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_transitions WHERE job_id = $1 AND from_state = 'running' AND to_state = 'queued'`, f.JobID); got != "0" {
		t.Fatalf("pre-reap requeue transitions = %s, want 0", got)
	}

	r.clock.Advance(r.timing.LeaseTTL + time.Second)
	syncRunner := &syncReconcileRunner{
		fakeRunner: r.runner,
		entered:    make(chan struct{}, 2),
		release:    make(chan struct{}),
	}
	reaper1 := r.workerWithRunner("w-reaper-1", syncRunner)
	reaper2 := r.workerWithRunner("w-reaper-2", syncRunner)

	var wg sync.WaitGroup
	errs := make(chan error, 2)

	// Start reaper1 and wait until it is inside ReconcileAttempt (after releasing
	// the ListExpiredLeases lock and pre-dispatch lock).
	wg.Add(1)
	go func() {
		defer wg.Done()
		errs <- reaper1.Reap(t.Context())
	}()
	select {
	case <-syncRunner.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reaper1 to enter ReconcileAttempt")
	}

	// Start reaper2 while reaper1 is mid-reconciliation so both overlap on the
	// expired unconfirmed attempt and race at the publication boundary.
	wg.Add(1)
	go func() {
		defer wg.Done()
		errs <- reaper2.Reap(t.Context())
	}()
	select {
	case <-syncRunner.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reaper2 to overlap in ReconcileAttempt")
	}

	// Release both reapers simultaneously into the DB commit boundary.
	close(syncRunner.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Reap err: %v", err)
		}
	}

	if got := syncRunner.reconcileCalls.Load(); got != 2 {
		t.Fatalf("reconcileCalls = %d, want 2 (overlapping reapers)", got)
	}
	if got := r.jobState(f.JobID); got != "queued/none/1/1" {
		t.Fatalf("job state after concurrent reap = %s, want queued/none/1/1", got)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempt_proofs WHERE job_id = $1`, f.JobID); got != "1" {
		t.Fatalf("proof count = %s, want 1", got)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempts WHERE job_id = $1 AND termination_confirmed_at IS NOT NULL`, f.JobID); got != "1" {
		t.Fatalf("confirmed attempts = %s, want 1", got)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_transitions WHERE job_id = $1 AND from_state = 'running' AND to_state = 'queued' AND reason = 'lease_lost'`, f.JobID); got != "1" {
		t.Fatalf("lease_lost requeue transitions = %s, want 1", got)
	}
}

// cancelOnStartRunner cancels the worker context deterministically right after
// fakeRunner.Start creates the process and before Start returns to Launch.
type cancelOnStartRunner struct {
	*fakeRunner
	cancel context.CancelFunc
}

func (c *cancelOnStartRunner) Start(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
	p, err := c.fakeRunner.Start(ctx, s)
	if err == nil && c.cancel != nil {
		c.cancel()
	}
	return p, err
}

// TestDeterministicShutdownDuringPostStartBind proves that when worker shutdown
// cancels ctx immediately after Runner.Start returns a live process, Launch
// still binds ProcessRef and authority under the bounded detached context and
// Watch settles the attempt cleanly with durable proof.
func TestDeterministicShutdownDuringPostStartBind(t *testing.T) {
	r := newRig(t)
	f := r.seedJob(jobSpec{Risk: job.Passive, Retry: job.RetryBounded, MaxAttempts: 3})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	w := r.workerWithRunner("w-shutdown-bind", &cancelOnStartRunner{fakeRunner: r.runner, cancel: cancel})
	if err := w.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if r.runner.count() != 1 {
		t.Fatalf("runner.Start count = %d, want 1", r.runner.count())
	}
	if !r.runner.last().stopped.Load() {
		t.Fatal("started process was left running after shutdown")
	}
	if got := r.jobState(f.JobID); got != "queued/none/1/1" {
		t.Fatalf("job state = %s, want queued/none/1/1", got)
	}
	if got := r.scalar(`SELECT state || '/' || (termination_confirmed_at IS NOT NULL) FROM morningstar.job_attempts WHERE job_id = $1`, f.JobID); got != "killed/true" {
		t.Fatalf("attempt = %s, want killed/true", got)
	}
	if got := r.scalar(`SELECT instance_ref FROM morningstar.job_attempt_authorities WHERE job_id = $1`, f.JobID); got != "pgrp-1" {
		t.Fatalf("authority instance_ref = %q, want pgrp-1", got)
	}
	if got := r.scalar(`SELECT count(*) FROM morningstar.job_attempt_proofs WHERE job_id = $1`, f.JobID); got != "1" {
		t.Fatalf("proof count = %s, want 1", got)
	}
}

// TestHistoricalAttemptWithoutProofStaysFailClosed verifies that pre-00020
// historical job_attempts rows lacking durable job_attempt_proofs rows remain
// fail-closed for both E3 retry admission and reaper recovery.
func TestHistoricalAttemptWithoutProofStaysFailClosed(t *testing.T) {
	t.Run("historical confirmed attempt without proof blocks E3 retry", func(t *testing.T) {
		r := newRig(t)
		f := r.seedJob(jobSpec{Risk: job.Passive, Retry: job.RetryBounded, MaxAttempts: 2})
		owner := r.c.Owner(t)

		// Seed a historical confirmed attempt (attempt_no=1, termination_confirmed_at set)
		// with NO job_attempt_authorities and NO job_attempt_proofs rows, then leave
		// the job queued for retry at epoch 1.
		var decID string
		if err := owner.QueryRow(t.Context(), `
			INSERT INTO morningstar.policy_decisions (id, program_id, assessment_id, point, job_id, outcome, scope_version_id, validation_id, policy_snapshot_hash)
			VALUES (uuidv7(), $1, $2, 'E3', $3, 'allow', $4, $5, $6) RETURNING id`,
			r.b.ProgramID, r.b.AssessmentID, f.JobID, r.b.ScopeID, r.b.ValidationID, r.b.PolicyHash).Scan(&decID); err != nil {
			t.Fatal(err)
		}
		tx, err := owner.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE morningstar.jobs SET state = 'running', claim_epoch = 1, lease_owner = 'w-hist', lease_expires_at = now() + interval '1 minute', heartbeat_at = now(), execution_attempts = 1, updated_at = now(), version = version + 1 WHERE id = $1`, []any{f.JobID}},
			{`INSERT INTO morningstar.job_transitions (id, job_id, from_state, to_state, control_state, claim_epoch, actor_kind) VALUES (uuidv7(), $1, 'queued', 'running', 'none', 1, 'worker')`, []any{f.JobID}},
			// Simulate a pre-00020 row inserted before migration 00020 installed job_attempts_proof_guard.
			{`ALTER TABLE morningstar.job_attempts DISABLE TRIGGER job_attempts_proof_guard`, nil},
			{`INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, decision_id, worker_instance, state, ended_at, termination_confirmed_at) VALUES (uuidv7(), $1, 1, 1, $2, 'w-hist', 'failed', now(), now())`, []any{f.JobID, decID}},
			{`ALTER TABLE morningstar.job_attempts ENABLE TRIGGER job_attempts_proof_guard`, nil},
			{`UPDATE morningstar.jobs SET state = 'queued', lease_owner = NULL, lease_expires_at = NULL, updated_at = now(), version = version + 1 WHERE id = $1`, []any{f.JobID}},
			{`INSERT INTO morningstar.job_transitions (id, job_id, from_state, to_state, control_state, claim_epoch, actor_kind, reason) VALUES (uuidv7(), $1, 'running', 'queued', 'none', 1, 'worker', 'historical_requeue')`, []any{f.JobID}},
		} {
			if _, err := tx.Exec(t.Context(), q.sql, q.args...); err != nil {
				_ = tx.Rollback(t.Context())
				t.Fatalf("seed historical confirmed attempt: %v", err)
			}
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatalf("commit historical confirmed attempt: %v", err)
		}

		// Worker claims the job at epoch 2, hits E3 prior-attempt proof check,
		// and fails closed without launching.
		w := r.worker("w-retry")
		c := mustClaim(t, w)
		active, err := w.Launch(t.Context(), c)
		if active != nil || err != nil {
			t.Fatalf("Launch = (%v, %v), want (nil, nil)", active, err)
		}
		if r.runner.count() != 0 {
			t.Fatalf("runner.Start called %d times for historical unproved attempt, want 0", r.runner.count())
		}
		if got := r.jobState(f.JobID); got != "failed/none/2/1" {
			t.Fatalf("job state = %s, want failed/none/2/1", got)
		}
	})

	t.Run("historical unconfirmed attempt without authority blocks reaper recovery", func(t *testing.T) {
		r := newRig(t)
		f := r.seedJob(jobSpec{Risk: job.Passive, Retry: job.RetryBounded, MaxAttempts: 2})
		owner := r.c.Owner(t)

		var decID string
		if err := owner.QueryRow(t.Context(), `
			INSERT INTO morningstar.policy_decisions (id, program_id, assessment_id, point, job_id, outcome, scope_version_id, validation_id, policy_snapshot_hash)
			VALUES (uuidv7(), $1, $2, 'E3', $3, 'allow', $4, $5, $6) RETURNING id`,
			r.b.ProgramID, r.b.AssessmentID, f.JobID, r.b.ScopeID, r.b.ValidationID, r.b.PolicyHash).Scan(&decID); err != nil {
			t.Fatal(err)
		}
		tx, err := owner.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE morningstar.jobs SET state = 'running', claim_epoch = 1, lease_owner = 'w-hist', lease_expires_at = now() - interval '1 minute', heartbeat_at = now() - interval '2 minutes', execution_attempts = 1, updated_at = now(), version = version + 1 WHERE id = $1`, []any{f.JobID}},
			{`INSERT INTO morningstar.job_transitions (id, job_id, from_state, to_state, control_state, claim_epoch, actor_kind) VALUES (uuidv7(), $1, 'queued', 'running', 'none', 1, 'worker')`, []any{f.JobID}},
			{`ALTER TABLE morningstar.job_attempts DISABLE TRIGGER job_attempts_proof_guard`, nil},
			{`INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, decision_id, worker_instance, state, ended_at) VALUES (uuidv7(), $1, 1, 1, $2, 'w-hist', 'lost', now())`, []any{f.JobID, decID}},
			{`ALTER TABLE morningstar.job_attempts ENABLE TRIGGER job_attempts_proof_guard`, nil},
		} {
			if _, err := tx.Exec(t.Context(), q.sql, q.args...); err != nil {
				_ = tx.Rollback(t.Context())
				t.Fatalf("seed historical unconfirmed attempt: %v", err)
			}
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatalf("commit historical unconfirmed attempt: %v", err)
		}

		if err := r.worker("w-reaper").Reap(t.Context()); err != nil {
			t.Fatalf("Reap: %v", err)
		}
		if got := r.jobState(f.JobID); got != "running/stop_failed/1/1" {
			t.Fatalf("job state = %s, want running/stop_failed/1/1 (fail-closed)", got)
		}
		if got := r.scalar(`SELECT termination_confirmed_at IS NOT NULL FROM morningstar.job_attempts WHERE job_id = $1`, f.JobID); got != "false" {
			t.Fatalf("historical attempt confirmed = %s, want false", got)
		}
	})
}
