package db_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

// These tests are the database side of TD-M3-01 and TD-M3-02. They write as the
// worker role, because the rule is that a defect in the worker cannot break the
// lifecycle.

func (e *env) workerTx(t *testing.T, fn func(ctx context.Context, tx pgx.Tx) error) error {
	t.Helper()
	conn := e.c.Conn(t, persistence.RoleWorker)
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := fn(t.Context(), tx); err != nil {
		_ = tx.Rollback(t.Context())
		return err
	}
	return tx.Commit(t.Context())
}

func transition(ctx context.Context, tx pgx.Tx, job, from, to string, epoch int) error {
	_, err := tx.Exec(ctx, `INSERT INTO morningstar.job_transitions (id, job_id, from_state, to_state, control_state, claim_epoch, actor_kind) VALUES (uuidv7(), $1, $2, $3, 'none', $4, 'worker')`, job, from, to, epoch)
	return err
}

// claimRunning claims a job the way the worker does and returns the use id.
func (e *env) claimRunning(t *testing.T, a pgtest.Approval, job string) string {
	t.Helper()
	res, err := e.uses.Claim(t.Context(), e.claim(a, job))
	if err != nil {
		t.Fatal(err)
	}
	e.runJob(t, job)
	return res.UseID
}

func (e *env) decision(t *testing.T, job string) string {
	t.Helper()
	var id string
	if err := e.c.Owner(t).QueryRow(t.Context(), `INSERT INTO morningstar.policy_decisions (id, program_id, assessment_id, point, job_id, outcome, scope_version_id, validation_id, policy_snapshot_hash)
		VALUES (uuidv7(), $1, $2, 'E3', $3, 'allow', $4, $5, $6) RETURNING id`, e.b.ProgramID, e.b.AssessmentID, job, e.b.ScopeID, e.b.ValidationID, e.b.PolicyHash).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// launch raises the counter and inserts the attempt in one transaction, as the worker does.
func (e *env) launchAttempt(t *testing.T, job, use string, attemptNo, epoch int, counter int) error {
	t.Helper()
	decision := e.decision(t, job)
	return e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE morningstar.jobs SET execution_attempts = $2 WHERE id = $1`, job, counter); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, approval_use_id, decision_id, worker_instance) VALUES (uuidv7(), $1, $2, $3, $4, $5, 'w1')`,
			job, attemptNo, epoch, use, decision)
		return err
	})
}

// seedAttemptProof inserts matching authority and no-launch proof rows for an
// attempt so database-enforced termination confirmation (migration 00020) passes
// in lifecycle tests that exercise attempt counters and uniqueness.
func (e *env) seedAttemptProof(t *testing.T, jobID string, attemptNo int) {
	t.Helper()
	owner := e.c.Owner(t)
	var attemptID, worker string
	var epoch int
	if err := owner.QueryRow(t.Context(), `SELECT id::text, claim_epoch, worker_instance FROM morningstar.job_attempts WHERE job_id = $1 AND attempt_no = $2`, jobID, attemptNo).Scan(&attemptID, &epoch, &worker); err != nil {
		t.Fatal(err)
	}
	digest := pgtest.Random(32)
	if _, err := owner.Exec(t.Context(), `
		INSERT INTO morningstar.job_attempt_authorities (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation)
		VALUES ($1, $2, $3, $4, 1, $5, 'test-backend', 1)`,
		attemptID, jobID, epoch, worker, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `
		INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, no_launch, no_earlier_side_effect, operation_key, receipt_ref)
		VALUES ($1, $2, $3, $4, 1, $5, 'test-backend', 1, true, true, 'op-test', 'rcpt-test')`,
		attemptID, jobID, epoch, worker, digest); err != nil {
		t.Fatal(err)
	}
}

func TestContainerJournalPersistence(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	approval := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{})
	jobID := e.c.SeedJob(t, e.b, approval, "low_impact", 1)
	useID := e.claimRunning(t, approval, jobID)
	if err := e.launchAttempt(t, jobID, useID, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	var attemptID string
	if err := e.c.Owner(t).QueryRow(ctx, `SELECT id FROM morningstar.job_attempts WHERE job_id = $1`, jobID).Scan(&attemptID); err != nil {
		t.Fatal(err)
	}
	pool := e.c.Pool(t, persistence.RoleWorker, 2)
	journal := persistence.NewContainerJournal(pool)
	authority := outbound.AttemptAuthorityRecord{
		AttemptID: attemptID, JobID: jobID, ClaimEpoch: 1, Worker: "w1", RecoveryGeneration: 1,
		OperationDigest: [32]byte{1}, BackendID: "fixture", BackendGeneration: 1,
	}
	if err := persistence.NewJobs(pool).RecordAttemptAuthority(ctx, authority); err != nil {
		t.Fatal(err)
	}
	rec := outbound.ContainerJournalRecord{
		AttemptID: attemptID, JobID: jobID, ClaimEpoch: 1, OperationDigest: authority.OperationDigest,
		BackendKey: "fixture", BackendGeneration: 1, Version: 1,
		State: "CREATING", LastIntent: "CREATE", LastOperationKey: "create-1", LastDispatch: "IN_FLIGHT",
		DesiredPolicyJSON: []byte(`{"fixture":true}`), UpdatedAt: time.Now(),
		WallDeadlineRFC3339Nano: time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano),
	}
	t.Run("context resolution uses the migrated schema", func(t *testing.T) {
		got, err := journal.ResolveContainerEvidenceContext(ctx, attemptID)
		if err != nil || got.JobID != jobID || got.AttemptID != attemptID || got.AssessmentID != e.b.AssessmentID {
			t.Fatalf("context = %+v, err = %v", got, err)
		}
	})
	t.Run("ambient transaction cannot acknowledge CAS", func(t *testing.T) {
		rollback := errors.New("fixture rollback")
		if err := persistence.NewTransactor(pool).InTx(ctx, func(txCtx context.Context) error {
			if ok, err := journal.CompareAndSwapContainerJournal(txCtx, 0, rec); ok || err == nil {
				t.Error("CAS must refuse an ambient transaction")
			}
			return rollback
		}); !errors.Is(err, rollback) {
			t.Fatal(err)
		}
	})
	t.Run("initial row and transitions are checked", func(t *testing.T) {
		bad := rec
		bad.State = "RUNNING"
		bad.InstanceRef = "fixture-container"
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, 0, bad); ok || err == nil {
			t.Fatal("initial RUNNING row was accepted")
		}
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, 0, rec); !ok || err != nil {
			t.Fatalf("initial create CAS = %v, %v", ok, err)
		}
		bad = rec
		bad.Version, bad.State, bad.LastDispatch = 2, "NO_LAUNCH", "NOT_DISPATCHED"
		bad.LastOperationKey, bad.NotDispatchedOperationKey = "other-create", "other-create"
		bad.NotDispatchedIntent, bad.NoLaunchProof, bad.NoLaunchReceipt = "CREATE", true, "fixture-no-launch"
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, 1, bad); ok || err == nil {
			t.Fatal("no-launch receipt for a different create operation was accepted")
		}
		bound := rec
		bound.Version++
		bound.AnchorInvocationRef = strings.Repeat("a", 32)
		bad = bound
		bad.LastOperationKey = "rewritten-intent"
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, rec.Version, bad); ok || err == nil {
			t.Fatal("binding rewrote the create intent")
		}
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, rec.Version, bound); !ok || err != nil {
			t.Fatalf("write-ahead binding CAS = %v, %v", ok, err)
		}
		reloaded, found, err := persistence.NewContainerJournal(pool).GetContainerJournal(ctx, attemptID)
		if err != nil || !found || reloaded.AnchorInvocationRef != bound.AnchorInvocationRef || reloaded.State != "CREATING" {
			t.Fatalf("binding read back as %q in state %q, found=%v, err=%v", reloaded.AnchorInvocationRef, reloaded.State, found, err)
		}
		bad = bound
		bad.Version++
		bad.AnchorInvocationRef = strings.Repeat("b", 32)
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, bound.Version, bad); ok || err == nil {
			t.Fatal("binding was replaced")
		}
		rec = bound
		next := rec
		next.Version++
		next.State, next.InstanceRef, next.LastDispatch = "CREATED", "fixture-container", "SETTLED"
		bad = next
		bad.WallDeadlineRFC3339Nano = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, rec.Version, bad); ok || err == nil {
			t.Fatal("a subsequent CAS changed the authorized deadline")
		}
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, rec.Version, next); !ok || err != nil {
			t.Fatalf("valid create settlement CAS = %v, %v", ok, err)
		}
		bad = next
		bad.Version++
		bad.State = "RUNNING"
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, next.Version, bad); ok || err == nil {
			t.Fatal("CREATED skipped STARTING")
		}
	})
	t.Run("remove intent requires matching audited evidence", func(t *testing.T) {
		cur, found, err := journal.GetContainerJournal(ctx, attemptID)
		if err != nil || !found || cur.State != "CREATED" {
			t.Fatalf("missing CREATED journal: state=%q, found=%v, err=%v", cur.State, found, err)
		}
		advance := func(state, intent, dispatch string, exit *int) {
			t.Helper()
			previous := cur.Version
			cur.Version++
			cur.State, cur.LastIntent, cur.LastDispatch, cur.ExitCode = state, intent, dispatch, exit
			cur.LastOperationKey = state + "-op"
			if ok, err := journal.CompareAndSwapContainerJournal(ctx, previous, cur); !ok || err != nil {
				t.Fatalf("CAS to %s = %v, %v", state, ok, err)
			}
		}
		advance("STARTING", "START", "IN_FLIGHT", nil)
		advance("RUNNING", "START", "SETTLED", nil)
		cur.RetryBlockReason = job.RetryBlockCPU
		advance("STOPPING", "STOP", "IN_FLIGHT", nil)
		reloaded, found, err := journal.GetContainerJournal(ctx, attemptID)
		if err != nil || !found || reloaded.RetryBlockReason != job.RetryBlockCPU || reloaded.TimedOut {
			t.Fatalf("retry block read-back = %q, timeout=%v, found=%v, err=%v", reloaded.RetryBlockReason, reloaded.TimedOut, found, err)
		}
		for _, replacement := range []job.RetryBlockReason{"", job.RetryBlockAmbiguousStop} {
			bad := cur
			bad.Version++
			bad.State = "UNKNOWN"
			bad.RetryBlockReason = replacement
			if ok, err := journal.CompareAndSwapContainerJournal(ctx, cur.Version, bad); ok || err == nil {
				t.Fatalf("sticky reason changed to %q", replacement)
			}
		}
		code := 0
		advance("EXITED", "STOP", "SETTLED", &code)
		itemID := "00000000-0000-4000-8000-000000000301"
		ev := outbound.ContainerEvidenceRecord{
			EvidenceKey: "fixture-evidence", EvidenceItemID: itemID, AttemptID: attemptID,
			JobID: jobID, ClaimEpoch: 1, OperationDigest: authority.OperationDigest, BackendKey: "fixture",
			BackendGeneration: 1, InstanceRef: cur.InstanceRef, Redacted: true, ContentDigest: "fixture-digest",
			PayloadSHA256: [32]byte{2}, StorageKey: itemID, ProofRef: "ev-item:" + itemID, CapturedAt: time.Now(),
		}
		remove := cur
		remove.Version++
		remove.State, remove.LastIntent, remove.LastDispatch = "REMOVING", "REMOVE", "IN_FLIGHT"
		remove.LastOperationKey = "remove-op"
		remove.EvidenceRetained, remove.EvidenceKey, remove.EvidenceDigest, remove.EvidenceProofRef = true, ev.EvidenceKey, ev.ContentDigest, ev.ProofRef
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, cur.Version, remove); ok || err == nil {
			t.Fatal("remove intent without persisted evidence was accepted")
		}
		provenance, err := journal.ResolveContainerEvidenceContext(ctx, attemptID)
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.RecordContainerEvidence(ctx, ev, provenance); err != nil {
			t.Fatal(err)
		}
		if err := journal.RecordContainerEvidence(ctx, ev, provenance); !errors.Is(err, outbound.ErrEvidenceExists) {
			t.Fatalf("duplicate retention = %v, want existing evidence", err)
		}
		var captures int
		if err := e.c.Owner(t).QueryRow(ctx, `SELECT count(*) FROM morningstar.audit_events
			WHERE action = 'evidence.captured' AND job_id = $1 AND entity_id = $2`, jobID, itemID).Scan(&captures); err != nil || captures != 1 {
			t.Fatalf("evidence capture events = %d, %v, want exactly one", captures, err)
		}
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, cur.Version, remove); !ok || err != nil {
			t.Fatalf("remove intent with matching evidence = %v, %v", ok, err)
		}
		bad := remove
		bad.Version++
		bad.State, bad.LastOperationKey, bad.LastDispatch = "REMOVED", "other-remove", "SETTLED"
		bad.CleanupVerified, bad.TerminalProof, bad.CleanupReceipt = true, true, "fixture-cleanup"
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, remove.Version, bad); ok || err == nil {
			t.Fatal("cleanup receipt for a different remove operation was accepted")
		}
		terminal := bad
		terminal.LastOperationKey = remove.LastOperationKey
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, remove.Version, terminal); !ok || err != nil {
			t.Fatalf("terminal journal CAS = %v, %v", ok, err)
		}
		authority.InstanceID = terminal.InstanceRef
		jobs := persistence.NewJobs(pool)
		if err := jobs.RecordAttemptAuthority(ctx, authority); err != nil {
			t.Fatal(err)
		}
		proof := outbound.TerminalCleanupReceipt{
			JobID: jobID, AttemptID: attemptID, ClaimEpoch: 1, Worker: "w1", RecoveryGeneration: 1,
			OperationDigest: authority.OperationDigest, BackendID: "fixture", BackendGeneration: 1,
			InstanceID: terminal.InstanceRef, InstanceBindingRef: "fixture-binding",
			OperationID: terminal.LastOperationKey, TerminationConfirmed: true, CleanupVerified: true,
			EvidenceRef: terminal.EvidenceProofRef, ReceiptRef: terminal.CleanupReceipt, ExitCode: &code,
		}
		if err := jobs.RecordAttemptProof(ctx, proof); err == nil {
			t.Fatal("proof without the journal retry block was accepted")
		}
		proof.RetryBlockReason = job.RetryBlockCPU
		wrongReceipt := proof
		wrongReceipt.ReceiptRef = "other-receipt"
		if err := jobs.RecordAttemptProof(ctx, wrongReceipt); err == nil {
			t.Fatal("proof with the wrong terminal receipt was accepted")
		}
		if err := jobs.RecordAttemptProof(ctx, proof); err != nil {
			t.Fatal(err)
		}
		if err := jobs.RecordAttemptProof(ctx, proof); err != nil {
			t.Fatalf("repeat proof: %v", err)
		}
		got, found, err := jobs.AttemptProof(ctx, attemptID)
		if err != nil || !found || got.RetryBlockReason != job.RetryBlockCPU || got.TimedOut {
			t.Fatalf("terminal reason after read-back = %q, timeout=%v, found=%v, err=%v", got.RetryBlockReason, got.TimedOut, found, err)
		}
	})
	t.Run("protective UNKNOWN(START/STOP) -> STOPPING requires anchor binding and matching 5A reason", func(t *testing.T) {
		seedAttempt := func(t *testing.T, withAnchor bool, lastIntent string) (string, outbound.ContainerJournalRecord) {
			t.Helper()
			a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{})
			jID := e.c.SeedJob(t, e.b, a, "low_impact", 1)
			uID := e.claimRunning(t, a, jID)
			if err := e.launchAttempt(t, jID, uID, 1, 1, 1); err != nil {
				t.Fatal(err)
			}
			var aID string
			if err := e.c.Owner(t).QueryRow(ctx, `SELECT id FROM morningstar.job_attempts WHERE job_id = $1`, jID).Scan(&aID); err != nil {
				t.Fatal(err)
			}
			auth := outbound.AttemptAuthorityRecord{
				AttemptID: aID, JobID: jID, ClaimEpoch: 1, Worker: "w1", RecoveryGeneration: 1,
				OperationDigest: [32]byte{9}, BackendID: "fixture", BackendGeneration: 1,
			}
			if err := persistence.NewJobs(pool).RecordAttemptAuthority(ctx, auth); err != nil {
				t.Fatal(err)
			}
			r := outbound.ContainerJournalRecord{
				AttemptID: aID, JobID: jID, ClaimEpoch: 1, OperationDigest: auth.OperationDigest,
				BackendKey: "fixture", BackendGeneration: 1, Version: 1,
				State: "CREATING", LastIntent: "CREATE", LastOperationKey: "create-1", LastDispatch: "IN_FLIGHT",
				DesiredPolicyJSON: []byte(`{"fixture":true}`), UpdatedAt: time.Now(),
				WallDeadlineRFC3339Nano: time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano),
			}
			if ok, err := journal.CompareAndSwapContainerJournal(ctx, 0, r); !ok || err != nil {
				t.Fatalf("insert = %v, %v", ok, err)
			}
			if withAnchor {
				r.Version++
				r.AnchorInvocationRef = strings.Repeat("c", 32)
				if ok, err := journal.CompareAndSwapContainerJournal(ctx, r.Version-1, r); !ok || err != nil {
					t.Fatalf("bind anchor = %v, %v", ok, err)
				}
			}
			r.Version++
			r.State, r.InstanceRef, r.LastDispatch = "CREATED", "ctr-"+aID[:8], "SETTLED"
			if ok, err := journal.CompareAndSwapContainerJournal(ctx, r.Version-1, r); !ok || err != nil {
				t.Fatalf("created = %v, %v", ok, err)
			}
			if lastIntent == "START" {
				r.Version++
				r.State, r.LastIntent, r.LastOperationKey, r.LastDispatch = "STARTING", "START", "start-op", "IN_FLIGHT"
				if ok, err := journal.CompareAndSwapContainerJournal(ctx, r.Version-1, r); !ok || err != nil {
					t.Fatalf("starting = %v, %v", ok, err)
				}
			} else {
				r.Version++
				r.State, r.LastIntent, r.LastOperationKey, r.LastDispatch = "STARTING", "START", "start-op", "IN_FLIGHT"
				if ok, err := journal.CompareAndSwapContainerJournal(ctx, r.Version-1, r); !ok || err != nil {
					t.Fatalf("starting = %v, %v", ok, err)
				}
				r.Version++
				r.State, r.LastDispatch = "RUNNING", "SETTLED"
				if ok, err := journal.CompareAndSwapContainerJournal(ctx, r.Version-1, r); !ok || err != nil {
					t.Fatalf("running = %v, %v", ok, err)
				}
				r.Version++
				r.State, r.LastIntent, r.LastOperationKey, r.LastDispatch = "STOPPING", "STOP", "stop-op", "IN_FLIGHT"
				if ok, err := journal.CompareAndSwapContainerJournal(ctx, r.Version-1, r); !ok || err != nil {
					t.Fatalf("stopping = %v, %v", ok, err)
				}
			}
			r.Version++
			r.State, r.LastDispatch = "UNKNOWN", "UNKNOWN"
			if ok, err := journal.CompareAndSwapContainerJournal(ctx, r.Version-1, r); !ok || err != nil {
				t.Fatalf("unknown = %v, %v", ok, err)
			}
			return aID, r
		}

		// 1. Without anchor binding, UNKNOWN(START) -> STOPPING must be refused even with reason.
		_, noAnchor := seedAttempt(t, false, "START")
		bad := noAnchor
		bad.Version++
		bad.State, bad.LastIntent, bad.LastOperationKey, bad.LastDispatch = "STOPPING", "STOP", "prot-1", "IN_FLIGHT"
		bad.RetryBlockReason = job.RetryBlockAmbiguousStart
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, noAnchor.Version, bad); ok || err == nil {
			t.Fatal("UNKNOWN(START) -> STOPPING without anchor binding was accepted")
		}

		// 2. With anchor binding, UNKNOWN(START) -> STOPPING without reason or with wrong reason is refused; with ambiguous_start succeeds.
		_, withStart := seedAttempt(t, true, "START")
		for _, badReason := range []job.RetryBlockReason{"", job.RetryBlockAmbiguousStop, job.RetryBlockCPU} {
			b := withStart
			b.Version++
			b.State, b.LastIntent, b.LastOperationKey, b.LastDispatch = "STOPPING", "STOP", "prot-2", "IN_FLIGHT"
			b.RetryBlockReason = badReason
			if ok, err := journal.CompareAndSwapContainerJournal(ctx, withStart.Version, b); ok || err == nil {
				t.Fatalf("UNKNOWN(START) -> STOPPING with reason %q was accepted", badReason)
			}
		}
		okStart := withStart
		okStart.Version++
		okStart.State, okStart.LastIntent, okStart.LastOperationKey, okStart.LastDispatch = "STOPPING", "STOP", "prot-2", "IN_FLIGHT"
		okStart.RetryBlockReason = job.RetryBlockAmbiguousStart
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, withStart.Version, okStart); !ok || err != nil {
			t.Fatalf("protective UNKNOWN(START) -> STOPPING failed: %v, %v", ok, err)
		}

		// 3. With anchor binding, UNKNOWN(STOP) -> STOPPING requires ambiguous_stop.
		_, withStop := seedAttempt(t, true, "STOP")
		badStop := withStop
		badStop.Version++
		badStop.State, badStop.LastIntent, badStop.LastOperationKey, badStop.LastDispatch = "STOPPING", "STOP", "prot-3", "IN_FLIGHT"
		badStop.RetryBlockReason = job.RetryBlockAmbiguousStart
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, withStop.Version, badStop); ok || err == nil {
			t.Fatal("UNKNOWN(STOP) -> STOPPING with ambiguous_start was accepted")
		}
		okStop := withStop
		okStop.Version++
		okStop.State, okStop.LastIntent, okStop.LastOperationKey, okStop.LastDispatch = "STOPPING", "STOP", "prot-3", "IN_FLIGHT"
		okStop.RetryBlockReason = job.RetryBlockAmbiguousStop
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, withStop.Version, okStop); !ok || err != nil {
			t.Fatalf("protective UNKNOWN(STOP) -> STOPPING failed: %v, %v", ok, err)
		}

		// 4. Lost Start -> protective STOPPING (ambiguous_start) -> lost Stop (UNKNOWN/STOP) -> second protective STOPPING must preserve ambiguous_start.
		lostProtStop := okStart
		lostProtStop.Version++
		lostProtStop.State, lostProtStop.LastDispatch = "UNKNOWN", "UNKNOWN"
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, okStart.Version, lostProtStop); !ok || err != nil {
			t.Fatalf("protective STOPPING -> UNKNOWN failed: %v, %v", ok, err)
		}
		badChange := lostProtStop
		badChange.Version++
		badChange.State, badChange.LastIntent, badChange.LastOperationKey, badChange.LastDispatch = "STOPPING", "STOP", "prot-4", "IN_FLIGHT"
		badChange.RetryBlockReason = job.RetryBlockAmbiguousStop
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, lostProtStop.Version, badChange); ok || err == nil {
			t.Fatal("mutating sticky ambiguous_start to ambiguous_stop on retry stop was accepted")
		}
		okRetryStop := lostProtStop
		okRetryStop.Version++
		okRetryStop.State, okRetryStop.LastIntent, okRetryStop.LastOperationKey, okRetryStop.LastDispatch = "STOPPING", "STOP", "prot-4", "IN_FLIGHT"
		okRetryStop.RetryBlockReason = job.RetryBlockAmbiguousStart
		if ok, err := journal.CompareAndSwapContainerJournal(ctx, lostProtStop.Version, okRetryStop); !ok || err != nil {
			t.Fatalf("second protective UNKNOWN(STOP) -> STOPPING preserving ambiguous_start failed: %v, %v", ok, err)
		}
	})
}

func TestTheDatabaseRefusesAnIllegalJobTransition(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{})
	job := e.c.SeedJob(t, e.b, a, "low_impact", 1)

	for name, to := range map[string]string{"queued to succeeded": "succeeded", "queued to awaiting approval": "awaiting_approval"} {
		err := e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE morningstar.jobs SET state = $2, finished_at = CASE WHEN $2 = 'succeeded' THEN now() END WHERE id = $1`, job, to); err != nil {
				return err
			}
			return transition(ctx, tx, job, "queued", to, 0)
		})
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A finished job does not move again, and a job is not created in a state that needs a history.
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.jobs SET state = 'failed', finished_at = now(), failure_class = 'x' WHERE id = $1`, job); err == nil {
		// The owner is refused by the transition parity (no history row), which is checked at commit. A direct statement commits at once.
		t.Error("the owner changed the state without a history row")
	}
	for _, state := range []string{"running", "succeeded", "failed", "cancelled"} {
		_, err := e.c.Owner(t).Exec(t.Context(), `INSERT INTO morningstar.jobs (id, program_id, assessment_id, job_kind, operation_id, risk_class, state, approval_id, scope_version_id, validation_id, finished_at, lease_owner, lease_expires_at, approval_use_id, failure_class)
			SELECT uuidv7(), program_id, assessment_id, job_kind, operation_id, risk_class, $2, approval_id, scope_version_id, validation_id,
			       CASE WHEN $2 IN ('succeeded','failed','cancelled') THEN now() END, CASE WHEN $2 = 'running' THEN 'w' END, CASE WHEN $2 = 'running' THEN now() + interval '1 minute' END,
			       NULL, 'policy_denial' FROM morningstar.jobs WHERE id = $1`, job, state)
		if err == nil {
			t.Errorf("a job was created %s", state)
		}
	}
}

func TestAChangeOfStateNeedsItsHistoryRowFromTheSameTransaction(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{})
	job := e.c.SeedJob(t, e.b, a, "low_impact", 1)

	// No history row.
	err := e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE morningstar.jobs SET state = 'cancelled', finished_at = now(), updated_at = now() WHERE id = $1`, job)
		return err
	})
	if err == nil {
		t.Fatal("a job was cancelled without a history row")
	}
	// A history row of an earlier transaction does not count.
	if err := e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error { return transition(ctx, tx, job, "queued", "cancelled", 0) }); err != nil {
		t.Fatal(err)
	}
	err = e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE morningstar.jobs SET state = 'cancelled', finished_at = now(), updated_at = now() WHERE id = $1`, job)
		return err
	})
	if err == nil {
		t.Fatal("an old history row justified a new change")
	}
	// The change and its row together are accepted.
	if err := e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE morningstar.jobs SET state = 'cancelled', finished_at = now(), updated_at = now() WHERE id = $1`, job); err != nil {
			return err
		}
		return transition(ctx, tx, job, "queued", "cancelled", 0)
	}); err != nil {
		t.Fatalf("the legal change was refused: %v", err)
	}
	// And a finished job does not move.
	err = e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE morningstar.jobs SET state = 'queued', finished_at = NULL WHERE id = $1`, job); err != nil {
			return err
		}
		return transition(ctx, tx, job, "cancelled", "queued", 0)
	})
	if err == nil {
		t.Error("a cancelled job was requeued")
	}
}

func TestTheEpochAndTheAttemptCounterOnlyGrow(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 3})
	job := e.c.SeedJob(t, e.b, a, "low_impact", 3)
	use := e.claimRunning(t, a, job)
	if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	for name, stmt := range map[string]string{
		"lower the counter": `UPDATE morningstar.jobs SET execution_attempts = 0 WHERE id = $1`,
		"lower the epoch":   `UPDATE morningstar.jobs SET claim_epoch = 0 WHERE id = $1`,
	} {
		if err := e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error { _, err := tx.Exec(ctx, stmt, job); return err }); err == nil {
			t.Errorf("the worker could %s", name)
		}
	}
}

func TestAnAttemptBelongsToTheClaimThatHoldsARunningJob(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 3})
	job := e.c.SeedJob(t, e.b, a, "low_impact", 3)

	// A queued job has no attempt, whoever asks.
	if err := e.launchAttempt(t, job, "", 1, 0, 1); err == nil {
		t.Fatal("an attempt was made for a job that is not running")
	}
	use := e.claimRunning(t, a, job)
	if err := e.launchAttempt(t, job, use, 1, 7, 1); err == nil {
		t.Error("an attempt was made under another epoch")
	}
	if err := e.launchAttempt(t, job, use, 1, 1, 0); err == nil {
		t.Error("an attempt was made without raising the counter")
	}
	if err := e.launchAttempt(t, job, use, 2, 1, 2); err == nil {
		t.Error("the first attempt was numbered 2")
	}
	if err := e.launchAttempt(t, job, newID(), 1, 1, 1); err == nil {
		t.Error("an attempt named another approval use")
	}
	if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
		t.Fatalf("the first attempt was refused: %v", err)
	}
	// The first attempt has not confirmed its termination: one live attempt at a time.
	if err := e.launchAttempt(t, job, use, 2, 1, 2); err == nil {
		t.Error("a second attempt started before the first was confirmed gone")
	}
	e.seedAttemptProof(t, job, 1)
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'failed', ended_at = now(), termination_confirmed_at = now() WHERE job_id = $1`, job); err != nil {
		t.Fatal(err)
	}
	if err := e.launchAttempt(t, job, use, 2, 1, 2); err != nil {
		t.Fatalf("the second attempt was refused after the first was confirmed: %v", err)
	}
}

func TestTheAttemptsOfAJobStayWithinTheApprovedNumber(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
	job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
	use := e.claimRunning(t, a, job)
	for n := 1; n <= 2; n++ {
		if err := e.launchAttempt(t, job, use, n, 1, n); err != nil {
			t.Fatalf("attempt %d: %v", n, err)
		}
		e.seedAttemptProof(t, job, n)
		if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'failed', ended_at = now(), termination_confirmed_at = now() WHERE job_id = $1 AND attempt_no = $2`, job, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.launchAttempt(t, job, use, 3, 1, 3); err == nil {
		t.Error("a third attempt of a job that allows two")
	}
}

// A retry waits for the confirmed end of the previous process tree (D-80). The
// unique index job_attempts_unconfirmed_uq of 00013 says so in the database,
// even if the worker has a defect.
func TestALaterAttemptNeedsTheEarlierTreeConfirmedGone(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
	job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
	use := e.claimRunning(t, a, job)
	if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'lost', ended_at = now() WHERE job_id = $1`, job); err != nil {
		t.Fatal(err)
	}
	if err := e.launchAttempt(t, job, use, 2, 1, 2); err == nil {
		t.Error("a second attempt started while the first tree was not confirmed gone")
	}
	e.seedAttemptProof(t, job, 1)
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET termination_confirmed_at = now() WHERE job_id = $1`, job); err != nil {
		t.Fatal(err)
	}
	if err := e.launchAttempt(t, job, use, 2, 1, 2); err != nil {
		t.Errorf("a second attempt after the confirmation: %v", err)
	}
}

// An intrusive operation has exactly one launch (D-49), and the database says so.
func TestAnIntrusiveJobCannotLaunchTwice(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{Risk: "intrusive"})
	job := e.c.SeedJob(t, e.b, a, "intrusive", 1)
	use := e.claimRunning(t, a, job)
	if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	e.seedAttemptProof(t, job, 1)
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'failed', ended_at = now(), termination_confirmed_at = now() WHERE job_id = $1`, job); err != nil {
		t.Fatal(err)
	}
	if err := e.launchAttempt(t, job, use, 2, 1, 2); err == nil {
		t.Error("an intrusive job launched a second time")
	}
}

// Migration 00020 enforces durable attempt authority and proof at the database
// level across both UpdateLiveAttempt and ConfirmAttemptTermination paths.
func TestTerminationConfirmationRequiresAuthorityAndProof(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
	job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
	use := e.claimRunning(t, a, job)
	if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
		t.Fatal(err)
	}

	// Direct confirmation without authority/proof is refused for worker and owner.
	if err := e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE morningstar.job_attempts SET state = 'failed', ended_at = now(), termination_confirmed_at = now() WHERE job_id = $1`, job)
		return err
	}); err == nil {
		t.Fatal("worker confirmed live attempt termination without proof")
	}
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'lost', ended_at = now() WHERE job_id = $1`, job); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET termination_confirmed_at = now() WHERE job_id = $1`, job); err == nil {
		t.Fatal("owner confirmed lost attempt termination without proof")
	}

	// Once matching authority + proof exist, confirmation succeeds, and proof rows
	// remain strictly append-only (no UPDATE or DELETE).
	e.seedAttemptProof(t, job, 1)
	if err := e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE morningstar.job_attempts SET termination_confirmed_at = now() WHERE job_id = $1`, job)
		return err
	}); err != nil {
		t.Fatalf("confirmation with matching proof refused: %v", err)
	}
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempt_proofs SET receipt_ref = 'mutated' WHERE job_id = $1`, job); err == nil {
		t.Error("UPDATE on job_attempt_proofs succeeded")
	}
	if _, err := e.c.Owner(t).Exec(t.Context(), `DELETE FROM morningstar.job_attempt_proofs WHERE job_id = $1`, job); err == nil {
		t.Error("DELETE on job_attempt_proofs succeeded")
	}
	if _, err := e.c.Owner(t).Exec(t.Context(), `DELETE FROM morningstar.job_attempt_authorities WHERE job_id = $1`, job); err == nil {
		t.Error("DELETE on job_attempt_authorities succeeded")
	}
}

// 2B-01: direct INSERT into job_attempts must enforce safe initial state
// (launching, no ended_at, no termination_confirmed_at, no exit_code).
func TestInitialAttemptInsertEnforcesSafeState(t *testing.T) {
	badInserts := map[string]string{
		"pre-confirmed failed": `INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, approval_use_id, decision_id, worker_instance, state, ended_at, termination_confirmed_at)
			VALUES (uuidv7(), $1, 1, 1, $2, $3, 'w1', 'failed', now(), now())`,
		"launching with termination_confirmed_at": `INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, approval_use_id, decision_id, worker_instance, state, termination_confirmed_at)
			VALUES (uuidv7(), $1, 1, 1, $2, $3, 'w1', 'launching', now())`,
		"initial running state": `INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, approval_use_id, decision_id, worker_instance, state)
			VALUES (uuidv7(), $1, 1, 1, $2, $3, 'w1', 'running')`,
		"initial lost state": `INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, approval_use_id, decision_id, worker_instance, state, ended_at)
			VALUES (uuidv7(), $1, 1, 1, $2, $3, 'w1', 'lost', now())`,
		"initial exit_code": `INSERT INTO morningstar.job_attempts (id, job_id, attempt_no, claim_epoch, approval_use_id, decision_id, worker_instance, state, exit_code)
			VALUES (uuidv7(), $1, 1, 1, $2, $3, 'w1', 'launching', 0)`,
	}
	for name, sql := range badInserts {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
			job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
			use := e.claimRunning(t, a, job)
			decision := e.decision(t, job)
			err := e.workerTx(t, func(ctx context.Context, tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `UPDATE morningstar.jobs SET execution_attempts = 1 WHERE id = $1`, job); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, sql, job, use, decision)
				return err
			})
			if err == nil {
				t.Errorf("worker INSERT accepted unsafe initial attempt (%s)", name)
			}
		})
	}

	// Normal safe initial INSERT still succeeds.
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
	job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
	use := e.claimRunning(t, a, job)
	if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
		t.Fatalf("normal initial INSERT refused: %v", err)
	}
}

// 2B-02: database guards must enforce consistent instance binding across
// job_attempt_authorities, job_attempt_proofs, and job_attempts.process_group_ref,
// while preserving legitimate recovery starting from NULL process_group_ref.
func TestInstanceBindingConsistencyAcrossAuthorityProofAndAttempt(t *testing.T) {
	t.Run("launched proof requires bound authority instance", func(t *testing.T) {
		e := newEnv(t)
		a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
		job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
		use := e.claimRunning(t, a, job)
		if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
			t.Fatal(err)
		}
		var attemptID string
		if err := e.c.Owner(t).QueryRow(t.Context(), `SELECT id::text FROM morningstar.job_attempts WHERE job_id = $1`, job).Scan(&attemptID); err != nil {
			t.Fatal(err)
		}
		digest := pgtest.Random(32)
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_authorities (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1)`, attemptID, job, digest); err != nil {
			t.Fatal(err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, instance_ref, instance_binding_ref, no_launch, no_earlier_side_effect, operation_key, evidence_ref, receipt_ref)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, 'inst-1', 'bind-1', false, false, 'op-1', 'ev-1', 'rcpt-1')`, attemptID, job, digest); err == nil {
			t.Fatal("launched proof inserted without bound authority instance")
		}
	})

	t.Run("authority update cannot contradict existing no-launch proof", func(t *testing.T) {
		e := newEnv(t)
		a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
		job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
		use := e.claimRunning(t, a, job)
		if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
			t.Fatal(err)
		}
		e.seedAttemptProof(t, job, 1)
		if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-late', bound_at = now() WHERE job_id = $1`, job); err == nil {
			t.Fatal("authority bound an instance after a no-launch proof already existed")
		}
	})

	t.Run("attempt process_group_ref cannot disagree with bound authority and proof", func(t *testing.T) {
		e := newEnv(t)
		a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
		job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
		use := e.claimRunning(t, a, job)
		if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
			t.Fatal(err)
		}
		var attemptID string
		if err := e.c.Owner(t).QueryRow(t.Context(), `SELECT id::text FROM morningstar.job_attempts WHERE job_id = $1`, job).Scan(&attemptID); err != nil {
			t.Fatal(err)
		}
		digest := pgtest.Random(32)
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_authorities (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, instance_ref, bound_at)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, 'inst-A', now())`, attemptID, job, digest); err != nil {
			t.Fatal(err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, instance_ref, instance_binding_ref, no_launch, no_earlier_side_effect, operation_key, evidence_ref, receipt_ref)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, 'inst-A', 'bind-A', false, false, 'op-A', 'ev-A', 'rcpt-A')`, attemptID, job, digest); err != nil {
			t.Fatal(err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			UPDATE morningstar.job_attempts SET process_group_ref = 'inst-B', state = 'failed', ended_at = now(), termination_confirmed_at = now() WHERE id = $1`, attemptID); err == nil {
			t.Fatal("confirmed attempt with process_group_ref disagreeing with authority/proof")
		}
		// Matching process_group_ref succeeds.
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			UPDATE morningstar.job_attempts SET process_group_ref = 'inst-A', state = 'failed', ended_at = now(), termination_confirmed_at = now() WHERE id = $1`, attemptID); err != nil {
			t.Fatalf("confirmation with matching process_group_ref refused: %v", err)
		}
	})

	t.Run("no-launch proof rejected when process_group_ref is set", func(t *testing.T) {
		e := newEnv(t)
		a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
		job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
		use := e.claimRunning(t, a, job)
		if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
			t.Fatal(err)
		}
		var attemptID string
		if err := e.c.Owner(t).QueryRow(t.Context(), `SELECT id::text FROM morningstar.job_attempts WHERE job_id = $1`, job).Scan(&attemptID); err != nil {
			t.Fatal(err)
		}
		digest := pgtest.Random(32)
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_authorities (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1)`, attemptID, job, digest); err != nil {
			t.Fatal(err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'running', process_group_ref = 'inst-live' WHERE id = $1`, attemptID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, no_launch, no_earlier_side_effect, operation_key, receipt_ref)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, true, true, 'op-nl', 'rcpt-nl')`, attemptID, job, digest); err == nil {
			t.Fatal("no-launch proof inserted while job_attempts.process_group_ref was set")
		}
	})

	t.Run("legitimate empty process_group_ref recovery binds authority then confirms", func(t *testing.T) {
		e := newEnv(t)
		a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
		job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
		use := e.claimRunning(t, a, job)
		if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
			t.Fatal(err)
		}
		var attemptID string
		if err := e.c.Owner(t).QueryRow(t.Context(), `SELECT id::text FROM morningstar.job_attempts WHERE job_id = $1`, job).Scan(&attemptID); err != nil {
			t.Fatal(err)
		}
		digest := pgtest.Random(32)
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_authorities (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1)`, attemptID, job, digest); err != nil {
			t.Fatal(err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'lost', ended_at = now() WHERE id = $1`, attemptID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-rec', bound_at = now() WHERE attempt_id = $1`, attemptID); err != nil {
			t.Fatalf("bind recovery instance: %v", err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, instance_ref, instance_binding_ref, no_launch, no_earlier_side_effect, operation_key, evidence_ref, receipt_ref)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, 'inst-rec', 'bind-rec', false, false, 'op-rec', 'ev-rec', 'rcpt-rec')`, attemptID, job, digest); err != nil {
			t.Fatalf("insert recovery proof: %v", err)
		}
		if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.job_attempts SET termination_confirmed_at = now() WHERE id = $1`, attemptID); err != nil {
			t.Fatalf("confirm recovery attempt with NULL process_group_ref refused: %v", err)
		}
	})
}

// Remaining 2B-02: deterministic two-transaction concurrency regressions under
// READ COMMITTED proving that cross-table authority binding, proof insertion,
// and process_group_ref updates serialize on a shared per-attempt boundary and
// can never both commit contradictory rows.
func TestConcurrentCrossTableBindingCannotCommitContradictions(t *testing.T) {
	setupAttempt := func(t *testing.T) (*env, string, string, []byte) {
		t.Helper()
		e := newEnv(t)
		a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxAttempts: 2})
		job := e.c.SeedJob(t, e.b, a, "low_impact", 2)
		use := e.claimRunning(t, a, job)
		if err := e.launchAttempt(t, job, use, 1, 1, 1); err != nil {
			t.Fatal(err)
		}
		var attemptID string
		if err := e.c.Owner(t).QueryRow(t.Context(), `SELECT id::text FROM morningstar.job_attempts WHERE job_id = $1`, job).Scan(&attemptID); err != nil {
			t.Fatal(err)
		}
		digest := pgtest.Random(32)
		if _, err := e.c.Owner(t).Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_authorities (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1)`, attemptID, job, digest); err != nil {
			t.Fatal(err)
		}
		return e, job, attemptID, digest
	}

	runRace := func(t *testing.T, e *env, txAFn, txBFn func(ctx context.Context, tx pgx.Tx) error) (errA, errB error) {
		t.Helper()
		connA := e.c.Conn(t, persistence.RoleWorker)
		connB := e.c.Conn(t, persistence.RoleWorker)

		txA, err := connA.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := txAFn(t.Context(), txA); err != nil {
			_ = txA.Rollback(t.Context())
			t.Fatalf("txA statement failed unexpectedly: %v", err)
		}

		txB, err := connB.Begin(t.Context())
		if err != nil {
			_ = txA.Rollback(t.Context())
			t.Fatal(err)
		}
		bDone := make(chan error, 1)
		go func() {
			err := txBFn(t.Context(), txB)
			if err != nil {
				_ = txB.Rollback(t.Context())
				bDone <- err
				return
			}
			bDone <- txB.Commit(t.Context())
		}()

		// Give txB time to reach the serialization boundary (or slip through if unserialized).
		select {
		case errB = <-bDone:
			errA = txA.Commit(t.Context())
			return errA, errB
		case <-time.After(100 * time.Millisecond):
		}

		errA = txA.Commit(t.Context())
		errB = <-bDone
		return errA, errB
	}

	assertSQLState := func(t *testing.T, label string, err error, wantCodes ...string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected SQLSTATE in %v, got nil", label, wantCodes)
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) {
			t.Fatalf("%s: expected *pgconn.PgError (%v), got %T: %v", label, wantCodes, err, err)
		}
		for _, want := range wantCodes {
			if pgErr.Code == want {
				return
			}
		}
		t.Fatalf("%s: SQLSTATE = %s (%s), want one of %v", label, pgErr.Code, pgErr.Message, wantCodes)
	}
	assertRestrictViolation := func(t *testing.T, label string, err error) {
		t.Helper()
		assertSQLState(t, label, err, "23001")
	}

	t.Run("instance bind vs concurrent no-launch proof", func(t *testing.T) {
		e, job, attemptID, digest := setupAttempt(t)
		errA, errB := runRace(t, e,
			func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-1', bound_at = now() WHERE attempt_id = $1`, attemptID)
				return err
			},
			func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, no_launch, no_earlier_side_effect, operation_key, receipt_ref)
					VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, true, true, 'op-nl', 'rcpt-nl')`, attemptID, job, digest)
				return err
			},
		)
		if errA != nil {
			t.Fatalf("txA (instance bind) failed: %v", errA)
		}
		assertRestrictViolation(t, "concurrent no-launch proof", errB)
	})

	t.Run("no-launch proof vs concurrent in-protocol instance bind", func(t *testing.T) {
		e, job, attemptID, digest := setupAttempt(t)
		errA, errB := runRace(t, e,
			func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, no_launch, no_earlier_side_effect, operation_key, receipt_ref)
					VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, true, true, 'op-nl', 'rcpt-nl')`, attemptID, job, digest)
				return err
			},
			func(ctx context.Context, tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `SELECT 1 FROM morningstar.jobs WHERE id = $1 FOR NO KEY UPDATE`, job); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-1', bound_at = now() WHERE attempt_id = $1`, attemptID)
				return err
			},
		)
		if errA != nil {
			t.Fatalf("txA (no-launch proof) failed: %v", errA)
		}
		assertRestrictViolation(t, "concurrent in-protocol instance bind", errB)
	})

	t.Run("process_group_ref update vs conflicting in-protocol authority bind", func(t *testing.T) {
		e, job, attemptID, _ := setupAttempt(t)
		errA, errB := runRace(t, e,
			func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE morningstar.job_attempts SET state = 'running', process_group_ref = 'inst-A' WHERE id = $1`, attemptID)
				return err
			},
			func(ctx context.Context, tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `SELECT 1 FROM morningstar.jobs WHERE id = $1 FOR NO KEY UPDATE`, job); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-B', bound_at = now() WHERE attempt_id = $1`, attemptID)
				return err
			},
		)
		if errA != nil {
			t.Fatalf("txA (process_group_ref update) failed: %v", errA)
		}
		assertRestrictViolation(t, "conflicting in-protocol authority bind", errB)
	})

	t.Run("process_group_ref update vs concurrent no-launch proof", func(t *testing.T) {
		e, job, attemptID, digest := setupAttempt(t)
		errA, errB := runRace(t, e,
			func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE morningstar.job_attempts SET state = 'running', process_group_ref = 'inst-A' WHERE id = $1`, attemptID)
				return err
			},
			func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, no_launch, no_earlier_side_effect, operation_key, receipt_ref)
					VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, true, true, 'op-nl', 'rcpt-nl')`, attemptID, job, digest)
				return err
			},
		)
		if errA != nil {
			t.Fatalf("txA (process_group_ref update) failed: %v", errA)
		}
		assertRestrictViolation(t, "contradictory no-launch proof", errB)
	})

	// 2B-04: mixed worker LockJob (FOR UPDATE) and standalone granted proof INSERT
	// must share a deadlock-free lock order (jobs lock before per-attempt advisory lock).
	t.Run("worker LockJob FOR UPDATE vs standalone proof insert makes progress without deadlock", func(t *testing.T) {
		e, job, attemptID, digest := setupAttempt(t)
		connW := e.c.Conn(t, persistence.RoleWorker)
		connP := e.c.Conn(t, persistence.RoleWorker)

		txW, err := connW.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		// Worker acquires LockJob (FOR UPDATE) first, matching launch.go and reap.go.
		var lockedID string
		if err := txW.QueryRow(t.Context(), `SELECT id::text FROM morningstar.jobs WHERE id = $1 FOR UPDATE`, job).Scan(&lockedID); err != nil {
			_ = txW.Rollback(t.Context())
			t.Fatalf("LockJob: %v", err)
		}

		// Standalone granted proof insert starts concurrently while worker holds LockJob.
		txP, err := connP.Begin(t.Context())
		if err != nil {
			_ = txW.Rollback(t.Context())
			t.Fatal(err)
		}
		pDone := make(chan error, 1)
		go func() {
			_, err := txP.Exec(t.Context(), `
				INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, no_launch, no_earlier_side_effect, operation_key, receipt_ref)
				VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, true, true, 'op-standalone', 'rcpt-standalone')`, attemptID, job, digest)
			if err != nil {
				_ = txP.Rollback(t.Context())
				pDone <- err
				return
			}
			pDone <- txP.Commit(t.Context())
		}()

		// Give standalone proof insert time to reach the job-row lock (or, before 2B-04 fix,
		// acquire the advisory lock and block on the FK FOR KEY SHARE lock).
		time.Sleep(100 * time.Millisecond)

		// Worker now binds instance, inserts matching proof, confirms termination, and commits.
		if _, err := txW.Exec(t.Context(), `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-w', bound_at = now() WHERE attempt_id = $1`, attemptID); err != nil {
			_ = txW.Rollback(t.Context())
			<-pDone
			t.Fatalf("worker bind instance failed (possible deadlock): %v", err)
		}
		if _, err := txW.Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, instance_ref, instance_binding_ref, no_launch, no_earlier_side_effect, operation_key, evidence_ref, receipt_ref)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, 'inst-w', 'bind-w', false, false, 'op-w', 'ev-w', 'rcpt-w')`, attemptID, job, digest); err != nil {
			_ = txW.Rollback(t.Context())
			<-pDone
			t.Fatalf("worker proof insert failed: %v", err)
		}
		if _, err := txW.Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'failed', process_group_ref = 'inst-w', ended_at = now(), termination_confirmed_at = now() WHERE id = $1`, attemptID); err != nil {
			_ = txW.Rollback(t.Context())
			<-pDone
			t.Fatalf("worker confirm failed: %v", err)
		}
		if err := txW.Commit(t.Context()); err != nil {
			<-pDone
			t.Fatalf("worker commit failed: %v", err)
		}
		errP := <-pDone
		assertRestrictViolation(t, "standalone conflicting proof after worker commit", errP)
	})

	t.Run("standalone proof insert vs concurrent worker LockJob makes progress without deadlock", func(t *testing.T) {
		e, job, attemptID, digest := setupAttempt(t)
		connP := e.c.Conn(t, persistence.RoleWorker)
		connW := e.c.Conn(t, persistence.RoleWorker)

		txP, err := connP.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := txP.Exec(t.Context(), `
			INSERT INTO morningstar.job_attempt_proofs (attempt_id, job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, no_launch, no_earlier_side_effect, operation_key, receipt_ref)
			VALUES ($1, $2, 1, 'w1', 1, $3, 'b1', 1, true, true, 'op-standalone', 'rcpt-standalone')`, attemptID, job, digest); err != nil {
			_ = txP.Rollback(t.Context())
			t.Fatalf("standalone proof insert: %v", err)
		}

		txW, err := connW.Begin(t.Context())
		if err != nil {
			_ = txP.Rollback(t.Context())
			t.Fatal(err)
		}
		wDone := make(chan error, 1)
		go func() {
			var lockedID string
			if err := txW.QueryRow(t.Context(), `SELECT id::text FROM morningstar.jobs WHERE id = $1 FOR UPDATE`, job).Scan(&lockedID); err != nil {
				_ = txW.Rollback(t.Context())
				wDone <- err
				return
			}
			_, err := txW.Exec(t.Context(), `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-w', bound_at = now() WHERE attempt_id = $1`, attemptID)
			if err != nil {
				_ = txW.Rollback(t.Context())
				wDone <- err
				return
			}
			wDone <- txW.Commit(t.Context())
		}()

		time.Sleep(100 * time.Millisecond)
		if err := txP.Commit(t.Context()); err != nil {
			<-wDone
			t.Fatalf("standalone proof commit failed: %v", err)
		}
		errW := <-wDone
		assertRestrictViolation(t, "worker conflicting bind after standalone no-launch proof", errW)
	})

	// 2B-04 follow-up: mixed worker LockJob (FOR UPDATE) vs direct child UPDATEs on
	// job_attempt_authorities and job_attempts must never form a child->parent /
	// parent->child deadlock cycle (40P01). Out-of-order direct child UPDATEs while
	// the parent job is locked fail fast with bounded 55P03 (lock_not_available),
	// and adapter-level persistence.Jobs calls wait cleanly in parent-first order.
	t.Run("worker LockJob FOR UPDATE vs out-of-order direct authority UPDATE refuses safely without deadlock", func(t *testing.T) {
		e, job, attemptID, _ := setupAttempt(t)
		connW := e.c.Conn(t, persistence.RoleWorker)
		connU := e.c.Conn(t, persistence.RoleWorker)

		txW, err := connW.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var lockedID string
		if err := txW.QueryRow(t.Context(), `SELECT id::text FROM morningstar.jobs WHERE id = $1 FOR UPDATE`, job).Scan(&lockedID); err != nil {
			_ = txW.Rollback(t.Context())
			t.Fatalf("LockJob: %v", err)
		}

		txU, err := connU.Begin(t.Context())
		if err != nil {
			_ = txW.Rollback(t.Context())
			t.Fatal(err)
		}
		uDone := make(chan error, 1)
		go func() {
			_, err := txU.Exec(t.Context(), `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-direct', bound_at = now() WHERE attempt_id = $1`, attemptID)
			if err != nil {
				_ = txU.Rollback(t.Context())
				uDone <- err
				return
			}
			uDone <- txU.Commit(t.Context())
		}()

		time.Sleep(100 * time.Millisecond)

		if _, err := txW.Exec(t.Context(), `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-worker', bound_at = now() WHERE attempt_id = $1`, attemptID); err != nil {
			_ = txW.Rollback(t.Context())
			<-uDone
			t.Fatalf("worker authority bind failed (deadlock or interruption): %v", err)
		}
		if err := txW.Commit(t.Context()); err != nil {
			<-uDone
			t.Fatalf("worker commit failed: %v", err)
		}
		errU := <-uDone
		assertSQLState(t, "out-of-order direct authority UPDATE", errU, "55P03")
	})

	t.Run("worker LockJob FOR UPDATE vs out-of-order direct attempt UPDATE refuses safely without deadlock", func(t *testing.T) {
		e, job, attemptID, _ := setupAttempt(t)
		connW := e.c.Conn(t, persistence.RoleWorker)
		connU := e.c.Conn(t, persistence.RoleWorker)

		txW, err := connW.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var lockedID string
		if err := txW.QueryRow(t.Context(), `SELECT id::text FROM morningstar.jobs WHERE id = $1 FOR UPDATE`, job).Scan(&lockedID); err != nil {
			_ = txW.Rollback(t.Context())
			t.Fatalf("LockJob: %v", err)
		}

		txU, err := connU.Begin(t.Context())
		if err != nil {
			_ = txW.Rollback(t.Context())
			t.Fatal(err)
		}
		uDone := make(chan error, 1)
		go func() {
			_, err := txU.Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'running', process_group_ref = 'inst-direct' WHERE id = $1`, attemptID)
			if err != nil {
				_ = txU.Rollback(t.Context())
				uDone <- err
				return
			}
			uDone <- txU.Commit(t.Context())
		}()

		time.Sleep(100 * time.Millisecond)

		if _, err := txW.Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'running', process_group_ref = 'inst-worker' WHERE id = $1`, attemptID); err != nil {
			_ = txW.Rollback(t.Context())
			<-uDone
			t.Fatalf("worker attempt update failed (deadlock or interruption): %v", err)
		}
		if err := txW.Commit(t.Context()); err != nil {
			<-uDone
			t.Fatalf("worker commit failed: %v", err)
		}
		errU := <-uDone
		assertSQLState(t, "out-of-order direct attempt UPDATE", errU, "55P03")
	})

	t.Run("worker LockJob FOR UPDATE vs standalone persistence.Jobs UpdateAttempt and RecordAttemptAuthority waits cleanly without deadlock", func(t *testing.T) {
		e, job, attemptID, digest := setupAttempt(t)
		connW := e.c.Conn(t, persistence.RoleWorker)
		store := persistence.NewJobs(e.c.Pool(t, persistence.RoleWorker, 4))

		txW, err := connW.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var lockedID string
		if err := txW.QueryRow(t.Context(), `SELECT id::text FROM morningstar.jobs WHERE id = $1 FOR UPDATE`, job).Scan(&lockedID); err != nil {
			_ = txW.Rollback(t.Context())
			t.Fatalf("LockJob: %v", err)
		}

		sDone := make(chan error, 1)
		go func() {
			sDone <- store.RecordAttemptAuthority(t.Context(), outbound.AttemptAuthorityRecord{
				JobID:              job,
				AttemptID:          attemptID,
				ClaimEpoch:         1,
				Worker:             "w1",
				RecoveryGeneration: 1,
				OperationDigest:    [32]byte(digest),
				BackendID:          "b1",
				BackendGeneration:  1,
				InstanceID:         "inst-standalone-adapter",
			})
		}()

		time.Sleep(100 * time.Millisecond)

		if _, err := txW.Exec(t.Context(), `UPDATE morningstar.job_attempt_authorities SET instance_ref = 'inst-worker', bound_at = now() WHERE attempt_id = $1`, attemptID); err != nil {
			_ = txW.Rollback(t.Context())
			<-sDone
			t.Fatalf("worker authority bind failed: %v", err)
		}
		if err := txW.Commit(t.Context()); err != nil {
			<-sDone
			t.Fatalf("worker commit failed: %v", err)
		}
		errS := <-sDone
		if errS == nil || !strings.Contains(errS.Error(), "conflicting attempt authority") {
			t.Fatalf("standalone RecordAttemptAuthority err = %v, want conflicting attempt authority (no 40P01/55P03)", errS)
		}
	})

	t.Run("worker LockJob FOR UPDATE vs standalone persistence.Jobs UpdateAttempt waits cleanly without deadlock", func(t *testing.T) {
		e, jobID, attemptID, _ := setupAttempt(t)
		connW := e.c.Conn(t, persistence.RoleWorker)
		store := persistence.NewJobs(e.c.Pool(t, persistence.RoleWorker, 4))

		txW, err := connW.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var lockedID string
		if err := txW.QueryRow(t.Context(), `SELECT id::text FROM morningstar.jobs WHERE id = $1 FOR UPDATE`, jobID).Scan(&lockedID); err != nil {
			_ = txW.Rollback(t.Context())
			t.Fatalf("LockJob: %v", err)
		}

		sDone := make(chan error, 1)
		go func() {
			sDone <- store.UpdateAttempt(t.Context(), outbound.AttemptUpdate{
				ID:         attemptID,
				JobID:      jobID,
				ClaimEpoch: 1,
				Worker:     "w1",
				State:      job.AttemptRunning,
				ProcessRef: "inst-standalone",
			})
		}()

		time.Sleep(100 * time.Millisecond)

		if _, err := txW.Exec(t.Context(), `UPDATE morningstar.job_attempts SET state = 'lost', ended_at = now() WHERE id = $1`, attemptID); err != nil {
			_ = txW.Rollback(t.Context())
			<-sDone
			t.Fatalf("worker mark lost failed: %v", err)
		}
		if err := txW.Commit(t.Context()); err != nil {
			<-sDone
			t.Fatalf("worker commit failed: %v", err)
		}
		if errS := <-sDone; !errors.Is(errS, outbound.ErrStaleClaim) {
			t.Fatalf("standalone UpdateAttempt err = %v, want ErrStaleClaim (no 40P01/55P03)", errS)
		}
	})
}

func TestTheClaimFunctionNeedsAQueuedJobAndTheNextEpoch(t *testing.T) {
	e := newEnv(t)
	a := e.c.SeedApproval(t, e.b, pgtest.ApprovalSpec{MaxUses: 5})

	skipped := e.c.SeedJob(t, e.b, a, "low_impact", 1)
	c := e.claim(a, skipped)
	c.ClaimEpoch = 3
	if got := reasonOf(t, e.tryClaim(t, c)); got != approval.ReasonInvalidInput {
		t.Errorf("a skipped epoch: %s", got)
	}
	stopped := e.c.SeedJob(t, e.b, a, "low_impact", 1)
	if _, err := e.c.Owner(t).Exec(t.Context(), `UPDATE morningstar.jobs SET control_state = 'stop_requested', control_reason = 'test', control_requested_at = now() WHERE id = $1`, stopped); err != nil {
		t.Fatal(err)
	}
	if got := reasonOf(t, e.tryClaim(t, e.claim(a, stopped))); got != approval.ReasonInvalidInput {
		t.Errorf("a job with a stop request: %s", got)
	}
	running := e.c.SeedJob(t, e.b, a, "low_impact", 1)
	e.claimRunning(t, a, running)
	again := e.claim(a, running)
	again.ClaimEpoch = 2
	if got := reasonOf(t, e.tryClaim(t, again)); got != approval.ReasonInvalidInput {
		t.Errorf("a job that is running: %s", got)
	}
	ok := e.c.SeedJob(t, e.b, a, "low_impact", 1)
	if _, err := e.uses.Claim(t.Context(), e.claim(a, ok)); err != nil {
		t.Errorf("the next epoch of a queued job: %v", err)
	}
	if c, rows := e.counts(t, a.ID); c != 2 || rows != 2 {
		t.Errorf("counter %d, rows %d, want 2 and 2: a refused claim consumed a use", c, rows)
	}
}

func (e *env) tryClaim(t *testing.T, c outbound.ApprovalClaim) error {
	t.Helper()
	_, err := e.uses.Claim(t.Context(), c)
	return err
}
