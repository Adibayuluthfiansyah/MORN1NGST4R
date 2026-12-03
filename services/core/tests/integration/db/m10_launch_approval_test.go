package db_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/tools"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

type pgInspectingRunner struct {
	starts  atomic.Int32
	onStart func(ctx context.Context, spec outbound.LaunchSpec) error
}

func (r *pgInspectingRunner) Preflight(context.Context, outbound.LaunchSpec) error { return nil }
func (r *pgInspectingRunner) Start(ctx context.Context, spec outbound.LaunchSpec) (outbound.Process, error) {
	r.starts.Add(1)
	if r.onStart != nil {
		if err := r.onStart(ctx, spec); err != nil {
			return nil, err
		}
	}
	return m10FakeProc{ref: "fake-" + spec.AttemptID}, nil
}
func (r *pgInspectingRunner) Terminate(context.Context, string, string) (bool, error) {
	return true, nil
}

type m10FakeProc struct{ ref string }

func (p m10FakeProc) Ref() string { return p.ref }
func (p m10FakeProc) Done() <-chan outbound.ProcessExit {
	ch := make(chan outbound.ProcessExit, 1)
	ch <- outbound.ProcessExit{Code: 0}
	return ch
}
func (p m10FakeProc) Stop(context.Context) error { return nil }

func TestM10DurableApprovalLaunchRecordingPostgreSQL(t *testing.T) {
	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	base := cluster.SeedBase(t)
	ownerPool := cluster.Owner(t)
	workerPool := cluster.Pool(t, persistence.RoleWorker, 4)

	now := time.Now().UTC().Truncate(time.Microsecond)
	var policySnap [32]byte
	copy(policySnap[:], base.PolicyHash)

	// Inert local fixture binary for M10 manifest verification.
	binBytes := []byte("#!/bin/sh\necho '{\"ok\":true}'\n")
	binPath := filepath.Join(t.TempDir(), "inert-probe")
	if err := os.WriteFile(binPath, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	binSum := sha256.Sum256(binBytes)
	binSHA := hex.EncodeToString(binSum[:])

	manifest := tools.Manifest{
		ToolKey:                       "inert-probe",
		Version:                       "1.0.0",
		Source:                        "local-inert-fixture",
		BinaryPath:                    binPath,
		BinarySHA256:                  binSHA,
		StaticallyLinked:              true,
		SupportsDoubleDash:            true,
		UpdateCheckDisabled:           true,
		TelemetryDisabled:             true,
		CallbackDisabled:              true,
		SecretDelivery:                tools.SecretDeliveryProtectedFile,
		SandboxSecretDeliveryVerified: true,
		SecretFlag:                    "-auth-file",
		Destinations: tools.DestinationPolicy{
			Declared:      true,
			TargetAllowed: true,
		},
		Operations: map[string]tools.OperationSpec{
			"low_probe": {
				Kind:         "low_probe",
				Category:     operation.CategorySafeReplay,
				FixedFlags:   []string{"-json"},
				Idempotent:   true,
				NeedsSecrets: true,
				Parameters: map[string]tools.ParameterSpec{
					"host": {Type: tools.ParamHost, Flag: "-u", Required: true},
				},
			},
			"intrusive_probe": {
				Kind:       "intrusive_probe",
				Category:   operation.CategoryStateChangingReplay,
				FixedFlags: []string{"-json"},
				Idempotent: false,
				Parameters: map[string]tools.ParameterSpec{
					"host": {Type: tools.ParamHost, Flag: "-u", Required: true},
				},
			},
		},
	}
	reg, err := tools.NewRegistry(manifest)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	buildLowOp := func(t *testing.T, port uint16) operation.Operation {
		t.Helper()
		op, err := reg.BuildOperation(tools.BuildOperationInput{
			AssessmentID: base.AssessmentID, ToolKey: "inert-probe", Kind: "low_probe", Target: "app.test", Port: port,
			Params:       map[string]string{"host": "app.test"},
			Destinations: []string{"app.test:443"},
			Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
		})
		if err != nil {
			t.Fatalf("BuildOperation(low, %d): %v", port, err)
		}
		return op
	}
	intrusiveOp, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: base.AssessmentID, ToolKey: "inert-probe", Kind: "intrusive_probe", Target: "app.test", Port: 443,
		Params:       map[string]string{"host": "app.test"},
		Destinations: []string{"app.test:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatalf("BuildOperation(intrusive): %v", err)
	}

	rule, err := scope.NewRule(scope.KindDomain, false, "app.test", "443,444,445,446,447,448", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	human, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	bind := approval.Binding{ScopeVersionID: base.ScopeID, ValidationID: base.ValidationID, PolicySnapshot: policySnap}
	polState := scope.PolicyState{ScopeVersionID: base.ScopeID, PolicySnapshot: policySnap, IntrusiveEnabled: true}
	valState := scope.ValidationState{ID: base.ValidationID, Current: true}

	tx := persistence.NewTransactor(workerPool)
	jobsRepo := persistence.NewJobs(workerPool)
	usesRepo := persistence.NewApprovalUses(workerPool)
	auditSink, err := persistence.NewAuditSink(workerPool, audit.RetryPolicy{
		MaxAttempts: 2, Delays: []time.Duration{5 * time.Millisecond}, AttemptTimeout: 2 * time.Second,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := outbound.BackendIdentity{ID: "fake-m10-backend", Generation: 1}
	recorder, err := tools.NewTransactionalLaunchRecorder(tools.TransactionalRecorderDeps{
		Tx: tx, Jobs: jobsRepo, Uses: usesRepo, Proofs: jobsRepo, Audit: auditSink, Backend: backend, NewID: ids.New,
	})
	if err != nil {
		t.Fatalf("NewTransactionalLaunchRecorder: %v", err)
	}

	// Helper: insert a policy_decisions row and build E3 AuthorizedOperation bound to it.
	seedE3 := func(t *testing.T, op operation.Operation, jobID string, appr *approval.Approval) scope.AuthorizedOperation {
		t.Helper()
		decID := ids.New()
		if _, err := ownerPool.Exec(t.Context(), `
			INSERT INTO morningstar.policy_decisions (id, program_id, assessment_id, point, job_id, outcome, scope_version_id, validation_id, policy_snapshot_hash)
			VALUES ($1, $2, $3, 'E3', $4, 'allow', $5, $6, $7)
		`, decID, base.ProgramID, base.AssessmentID, jobID, base.ScopeID, base.ValidationID, base.PolicyHash); err != nil {
			t.Fatalf("seed policy_decision: %v", err)
		}
		v := scope.Decide(scope.DecisionInput{
			Point: scope.PointE3, DecisionID: decID, Now: now,
			Operation: op, Rules: scope.RuleSet{rule}, Policy: polState, Validation: valState,
			Job: approval.JobID(jobID), Approval: appr, PreviousTreeConfirmed: true,
		})
		if v.Outcome != scope.OutcomeAllow {
			t.Fatalf("E3 decide = %+v", v)
		}
		return v.Authorized
	}

	// Helper: claim a queued job as worker-1 at epoch inside a transaction,
	// optionally consuming an approval use.
	claimJob := func(t *testing.T, pgAppr pgtest.Approval, opHash [32]byte, jobID string, epoch int, claimUse bool) string {
		t.Helper()
		var useID string
		if err := tx.InTx(t.Context(), func(txCtx context.Context) error {
			if claimUse {
				res, err := usesRepo.Claim(txCtx, outbound.ApprovalClaim{
					UseID: ids.New(), ApprovalID: pgAppr.ID, JobID: jobID, ClaimEpoch: epoch, Generation: 1,
					Operation: opHash, Binding: bind,
				})
				if err != nil {
					return err
				}
				useID = res.UseID
			}
			return jobsRepo.Claim(txCtx, outbound.ClaimJob{
				Fence:      outbound.Fence{JobID: jobID, Epoch: epoch, Worker: "worker-1"},
				LeaseUntil: now.Add(5 * time.Minute),
				Generation: 1,
				UseID:      useID,
			})
		}); err != nil {
			t.Fatalf("claimJob: %v", err)
		}
		return useID
	}

	// Helper: construct an in-memory claimed approval matching pgAppr.
	makeClaimedApproval := func(t *testing.T, pgAppr pgtest.Approval, op operation.Operation, jobID string, maxUses, maxAttempts int, reauthID string) approval.Approval {
		t.Helper()
		reqA, err := approval.Request(pgAppr.ID, op, human, bind, now.Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		appr, err := reqA.Approve(human, approval.Terms{
			ExpiresAt: now.Add(time.Hour), MaxUses: maxUses, MaxAttempts: maxAttempts, ReauthGrantID: reauthID,
		}, now, approval.Ceilings{MaxUses: 5, MaxLifetime: 24 * time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		claimed, _, err := appr.Claim(approval.JobID(jobID), 1, op, bind, now)
		if err != nil {
			t.Fatal(err)
		}
		return claimed
	}

	// Helper: assert inside fakeRunner.Start that PostgreSQL ALREADY has committed
	// job_attempts, job_attempt_authorities, approval_uses, jobs counter, and
	// job.launched audit_events bound to (approval, operation, job, attempt).
	assertCommittedBeforeStart := func(t *testing.T, ctx context.Context, spec outbound.LaunchSpec, approvalID, useID string, wantAttemptNo int) error {
		t.Helper()
		var gotJobID, gotUseID, gotDecID string
		var gotNo, gotEpoch int
		if err := ownerPool.QueryRow(ctx, `
			SELECT job_id::text, approval_use_id::text, decision_id::text, attempt_no, claim_epoch
			FROM morningstar.job_attempts WHERE id = $1
		`, spec.AttemptID).Scan(&gotJobID, &gotUseID, &gotDecID, &gotNo, &gotEpoch); err != nil {
			return err
		}
		if gotJobID != spec.JobID || gotUseID != useID || gotDecID != spec.Authorized.DecisionID() || gotNo != wantAttemptNo || gotEpoch != spec.Epoch {
			t.Fatalf("job_attempts mismatch: job=%s use=%s dec=%s no=%d epoch=%d", gotJobID, gotUseID, gotDecID, gotNo, gotEpoch)
		}

		var authJobID, authBackend string
		var authGen uint64
		var authDigest []byte
		if err := ownerPool.QueryRow(ctx, `
			SELECT job_id::text, backend_key, backend_generation, operation_digest
			FROM morningstar.job_attempt_authorities WHERE attempt_id = $1
		`, spec.AttemptID).Scan(&authJobID, &authBackend, &authGen, &authDigest); err != nil {
			return err
		}
		if authJobID != spec.JobID || authBackend != backend.ID || authGen != backend.Generation || !bytes.Equal(authDigest, spec.OperationDigest[:]) {
			t.Fatalf("job_attempt_authorities mismatch: job=%s backend=%s/%d", authJobID, authBackend, authGen)
		}

		var execAttempts int
		var jobOpID, jobApprID string
		if err := ownerPool.QueryRow(ctx, `
			SELECT execution_attempts, operation_id::text, approval_id::text
			FROM morningstar.jobs WHERE id = $1
		`, spec.JobID).Scan(&execAttempts, &jobOpID, &jobApprID); err != nil {
			return err
		}
		if execAttempts != wantAttemptNo || jobOpID != spec.OperationID || jobApprID != approvalID {
			t.Fatalf("jobs binding mismatch: attempts=%d op=%s appr=%s", execAttempts, jobOpID, jobApprID)
		}

		var useCount int
		if err := ownerPool.QueryRow(ctx, `
			SELECT count(*) FROM morningstar.approval_uses
			WHERE id = $1 AND approval_id = $2 AND job_id = $3
		`, useID, approvalID, spec.JobID).Scan(&useCount); err != nil || useCount != 1 {
			t.Fatalf("approval_uses count = (%d, %v), want 1", useCount, err)
		}

		var auditCount int
		if err := ownerPool.QueryRow(ctx, `
			SELECT count(*) FROM morningstar.audit_events
			WHERE action = 'job.launched' AND outcome = 'success'
			  AND job_id = $1 AND approval_id = $2 AND decision_id = $3
			  AND detail->>'attempt_id' = $4 AND detail->>'operation_id' = $5
		`, spec.JobID, approvalID, spec.Authorized.DecisionID(), spec.AttemptID, spec.OperationID).Scan(&auditCount); err != nil || auditCount != 1 {
			t.Fatalf("audit_events(job.launched) count = (%d, %v), want 1", auditCount, err)
		}
		return nil
	}

	// 1. Happy path + retry (max_attempts = 2 succeeds on attempt 1 & 2, refuses attempt 3).
	t.Run("committed_before_start_and_low_impact_retry", func(t *testing.T) {
		lowOp := buildLowOp(t, 443)
		lowHash := lowOp.Hash()
		pgAppr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{
			Risk: "low_impact", MaxUses: 1, MaxAttempts: 2, OperationHash: lowHash[:],
		})
		jobID := cluster.SeedJob(t, base, pgAppr, "low_impact", 2)
		useID := claimJob(t, pgAppr, lowHash, jobID, 1, true)
		claimedAppr := makeClaimedApproval(t, pgAppr, lowOp, jobID, 1, 2, "")

		var verifiedBeforeStart atomic.Int32
		wantNo := 1
		runner := &pgInspectingRunner{
			onStart: func(ctx context.Context, spec outbound.LaunchSpec) error {
				if err := assertCommittedBeforeStart(t, ctx, spec, pgAppr.ID, useID, wantNo); err != nil {
					return err
				}
				verifiedBeforeStart.Add(1)
				return nil
			},
		}
		launcher := &tools.Launcher{
			Registry: reg, Runner: runner, RecordApprovalLaunch: recorder, Now: func() time.Time { return now },
		}

		// Attempt 1
		att1ID := ids.New()
		e3Auth1 := seedE3(t, lowOp, jobID, &claimedAppr)
		res1, err := launcher.Launch(t.Context(), tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{
				AttemptID: att1ID, JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 1,
				Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: lowHash,
				MaxDuration: time.Minute, Operation: lowOp, Authorized: e3Auth1,
			},
			JobDir: t.TempDir(), SecretPayload: []byte("sec-1"),
			Approval: &claimedAppr, ApprovalBinding: bind, PreviousTreeConfirmed: true,
		})
		if err != nil {
			t.Fatalf("attempt 1 Launch: %v", err)
		}
		_ = res1.Invocation.Cleanup()
		if runner.starts.Load() != 1 || verifiedBeforeStart.Load() != 1 {
			t.Fatalf("attempt 1 counts: starts=%d verified=%d, want 1/1", runner.starts.Load(), verifiedBeforeStart.Load())
		}

		// Complete attempt 1 with durable proof + requeue + reclaim at epoch 2 (reuses same UseID).
		if err := jobsRepo.RecordAttemptProof(t.Context(), outbound.TerminalCleanupReceipt{
			JobID: jobID, AttemptID: att1ID, ClaimEpoch: 1, Worker: "worker-1", RecoveryGeneration: 1,
			OperationDigest: lowHash, BackendID: backend.ID, BackendGeneration: backend.Generation,
			NoLaunch: true, NoEarlierSideEffect: true, OperationID: pgAppr.OperationID,
			TerminationConfirmed: true, CleanupVerified: true, ReceiptRef: "rcpt-1",
		}); err != nil {
			t.Fatalf("RecordAttemptProof(att1): %v", err)
		}
		if err := jobsRepo.UpdateAttempt(t.Context(), outbound.AttemptUpdate{
			ID: att1ID, JobID: jobID, ClaimEpoch: 1, Worker: "worker-1",
			State: job.AttemptFailed, End: true, ConfirmTermination: true,
		}); err != nil {
			t.Fatalf("UpdateAttempt(att1): %v", err)
		}
		if err := tx.InTx(t.Context(), func(txCtx context.Context) error {
			return jobsRepo.Move(txCtx, outbound.MoveJob{
				JobID: jobID, From: job.Running, To: job.Queued, Epoch: 1, Worker: "worker-1",
				Actor: outbound.TransitionActor{Kind: "worker"}, Reason: "retry",
			})
		}); err != nil {
			t.Fatalf("requeue job: %v", err)
		}
		reusedUseID := claimJob(t, pgAppr, lowHash, jobID, 2, true)
		if reusedUseID != useID {
			t.Fatalf("retry useID = %s, want reused %s", reusedUseID, useID)
		}

		// Attempt 2 succeeds reusing the same UseID and commits BEFORE fakeRunner.Start.
		wantNo = 2
		att2ID := ids.New()
		e3Auth2 := seedE3(t, lowOp, jobID, res1.Approval)
		res2, err := launcher.Launch(t.Context(), tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{
				AttemptID: att2ID, JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 2,
				Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: lowHash,
				MaxDuration: time.Minute, Operation: lowOp, Authorized: e3Auth2,
			},
			JobDir: t.TempDir(), SecretPayload: []byte("sec-2"),
			Approval: res1.Approval, ApprovalBinding: bind, PreviousTreeConfirmed: true,
		})
		if err != nil {
			t.Fatalf("attempt 2 Launch: %v", err)
		}
		_ = res2.Invocation.Cleanup()
		if runner.starts.Load() != 2 || verifiedBeforeStart.Load() != 2 {
			t.Fatalf("attempt 2 counts: starts=%d verified=%d, want 2/2", runner.starts.Load(), verifiedBeforeStart.Load())
		}

		// Attempt 3 exceeds max_attempts=2 -> refused before Runner.Start.
		att3ID := ids.New()
		if _, err := launcher.Launch(t.Context(), tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{
				AttemptID: att3ID, JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 2,
				Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: lowHash,
				MaxDuration: time.Minute, Operation: lowOp, Authorized: e3Auth2,
			},
			JobDir: t.TempDir(), SecretPayload: []byte("sec-3"),
			Approval: res2.Approval, ApprovalBinding: bind, PreviousTreeConfirmed: true,
		}); err == nil || runner.starts.Load() != 2 {
			t.Fatalf("attempt 3 = (err=%v, starts=%d), want refusal and starts=2", err, runner.starts.Load())
		}
	})

	// 2. Write failure inside transaction rolls back job_attempts, job_attempt_authorities,
	//    jobs.execution_attempts, and audit_events, with 0 Runner.Start calls.
	t.Run("write_failure_rolls_back_atomically_before_start", func(t *testing.T) {
		lowOp := buildLowOp(t, 444)
		lowHash := lowOp.Hash()
		pgAppr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{
			Risk: "low_impact", MaxUses: 1, MaxAttempts: 2, OperationHash: lowHash[:],
		})
		jobID := cluster.SeedJob(t, base, pgAppr, "low_impact", 2)
		claimJob(t, pgAppr, lowHash, jobID, 1, true)
		claimedAppr := makeClaimedApproval(t, pgAppr, lowOp, jobID, 1, 2, "")
		e3Auth := seedE3(t, lowOp, jobID, &claimedAppr)

		// Inject a deterministic write failure on the last statement in the tx (audit_events).
		if _, err := ownerPool.Exec(t.Context(), `
			CREATE OR REPLACE FUNCTION morningstar.fail_job_launched_audit_test() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF NEW.action = 'job.launched' THEN
					RAISE EXCEPTION 'injected audit write failure';
				END IF;
				RETURN NEW;
			END;
			$$;
			CREATE TRIGGER trg_fail_job_launched_audit_test
				BEFORE INSERT ON morningstar.audit_events
				FOR EACH ROW EXECUTE FUNCTION morningstar.fail_job_launched_audit_test();
		`); err != nil {
			t.Fatalf("install fault trigger: %v", err)
		}
		t.Cleanup(func() {
			_, _ = ownerPool.Exec(context.Background(), `
				DROP TRIGGER IF EXISTS trg_fail_job_launched_audit_test ON morningstar.audit_events;
				DROP FUNCTION IF EXISTS morningstar.fail_job_launched_audit_test();
			`)
		})

		runner := &pgInspectingRunner{}
		launcher := &tools.Launcher{
			Registry: reg, Runner: runner, RecordApprovalLaunch: recorder, Now: func() time.Time { return now },
		}
		attID := ids.New()
		failDir := t.TempDir()
		_, err := launcher.Launch(t.Context(), tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{
				AttemptID: attID, JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 1,
				Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: lowHash,
				MaxDuration: time.Minute, Operation: lowOp, Authorized: e3Auth,
			},
			JobDir: failDir, SecretPayload: []byte("sec-rollback"),
			Approval: &claimedAppr, ApprovalBinding: bind, PreviousTreeConfirmed: true,
		})
		if !errors.Is(err, tools.ErrApprovalRecordFailed) || runner.starts.Load() != 0 {
			t.Fatalf("write failure Launch = (err=%v, starts=%d), want ErrApprovalRecordFailed/0", err, runner.starts.Load())
		}

		// Verify atomic rollback: zero attempts, zero authorities, execution_attempts=0, zero job.launched audits.
		var attCount, authCount, execAttempts, auditCount int
		_ = ownerPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.job_attempts WHERE job_id = $1`, jobID).Scan(&attCount)
		_ = ownerPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.job_attempt_authorities WHERE job_id = $1`, jobID).Scan(&authCount)
		_ = ownerPool.QueryRow(t.Context(), `SELECT execution_attempts FROM morningstar.jobs WHERE id = $1`, jobID).Scan(&execAttempts)
		_ = ownerPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.audit_events WHERE job_id = $1 AND action = 'job.launched'`, jobID).Scan(&auditCount)
		if attCount != 0 || authCount != 0 || execAttempts != 0 || auditCount != 0 {
			t.Fatalf("rollback incomplete: attempts=%d authorities=%d execAttempts=%d audits=%d, want 0/0/0/0",
				attCount, authCount, execAttempts, auditCount)
		}
		if entries, _ := os.ReadDir(failDir); len(entries) != 0 {
			t.Fatalf("secret file left behind after rollback: %v", entries)
		}
	})

	// 3. Invalid approvals (revoked in DB, stale policy snapshot, unclaimed use) rejected before Start.
	t.Run("invalid_approval_cases_rejected_before_start", func(t *testing.T) {
		// 3a. Approval revoked in PostgreSQL after claim (even with stale in-memory Approved snapshot).
		t.Run("revoked_in_db", func(t *testing.T) {
			lowOp := buildLowOp(t, 445)
			lowHash := lowOp.Hash()
			pgAppr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{
				Risk: "low_impact", MaxUses: 1, MaxAttempts: 2, OperationHash: lowHash[:],
			})
			jobID := cluster.SeedJob(t, base, pgAppr, "low_impact", 2)
			claimJob(t, pgAppr, lowHash, jobID, 1, true)
			claimedAppr := makeClaimedApproval(t, pgAppr, lowOp, jobID, 1, 2, "")
			e3Auth := seedE3(t, lowOp, jobID, &claimedAppr)

			if _, err := ownerPool.Exec(t.Context(), `
				UPDATE morningstar.approvals SET status = 'revoked', revoked_at = now(), revoked_by = $2, revoke_reason = 'owner revoke'
				WHERE id = $1
			`, pgAppr.ID, base.UserID); err != nil {
				t.Fatalf("revoke approval in DB: %v", err)
			}

			runner := &pgInspectingRunner{}
			launcher := &tools.Launcher{Registry: reg, Runner: runner, RecordApprovalLaunch: recorder, Now: func() time.Time { return now }}
			_, err := launcher.Launch(t.Context(), tools.LaunchRequest{
				LaunchSpec: outbound.LaunchSpec{
					AttemptID: ids.New(), JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 1,
					Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: lowHash,
					MaxDuration: time.Minute, Operation: lowOp, Authorized: e3Auth,
				},
				JobDir: t.TempDir(), SecretPayload: []byte("sec-revoked"),
				Approval: &claimedAppr, ApprovalBinding: bind, PreviousTreeConfirmed: true,
			})
			var dErr *approval.DenialError
			if !errors.Is(err, tools.ErrApprovalRecordFailed) || !errors.As(err, &dErr) || dErr.Reason != approval.ReasonRevoked || runner.starts.Load() != 0 {
				t.Fatalf("revoked Launch = (err=%v, starts=%d), want ErrApprovalRecordFailed(ReasonRevoked)/0", err, runner.starts.Load())
			}
			var attCount int
			_ = ownerPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.job_attempts WHERE job_id = $1`, jobID).Scan(&attCount)
			if attCount != 0 {
				t.Fatalf("revoked approval inserted %d job_attempts, want 0", attCount)
			}
		})

		// 3b. Stale policy snapshot mismatch.
		t.Run("stale_policy_snapshot", func(t *testing.T) {
			lowOp := buildLowOp(t, 446)
			lowHash := lowOp.Hash()
			pgAppr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{
				Risk: "low_impact", MaxUses: 1, MaxAttempts: 1, OperationHash: lowHash[:],
			})
			jobID := cluster.SeedJob(t, base, pgAppr, "low_impact", 1)
			claimJob(t, pgAppr, lowHash, jobID, 1, true)
			claimedAppr := makeClaimedApproval(t, pgAppr, lowOp, jobID, 1, 1, "")
			e3Auth := seedE3(t, lowOp, jobID, &claimedAppr)

			staleBind := bind
			staleBind.PolicySnapshot = sha256.Sum256([]byte("different-policy-snapshot"))

			runner := &pgInspectingRunner{}
			launcher := &tools.Launcher{Registry: reg, Runner: runner, RecordApprovalLaunch: recorder, Now: func() time.Time { return now }}
			if _, err := launcher.Launch(t.Context(), tools.LaunchRequest{
				LaunchSpec: outbound.LaunchSpec{
					AttemptID: ids.New(), JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 1,
					Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: lowHash,
					MaxDuration: time.Minute, Operation: lowOp, Authorized: e3Auth,
				},
				JobDir: t.TempDir(), SecretPayload: []byte("sec-stale"),
				Approval: &claimedAppr, ApprovalBinding: staleBind, PreviousTreeConfirmed: true,
			}); err == nil || runner.starts.Load() != 0 {
				t.Fatalf("stale policy Launch = (err=%v, starts=%d), want error/0", err, runner.starts.Load())
			}
		})

		// 3c. Job running without a claimed approval_use_id.
		t.Run("unclaimed_approval_use", func(t *testing.T) {
			lowOp := buildLowOp(t, 447)
			lowHash := lowOp.Hash()
			pgAppr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{
				Risk: "low_impact", MaxUses: 1, MaxAttempts: 1, OperationHash: lowHash[:],
			})
			jobID := cluster.SeedJob(t, base, pgAppr, "low_impact", 1)
			claimJob(t, pgAppr, lowHash, jobID, 1, false) // no approval_use claimed!
			claimedAppr := makeClaimedApproval(t, pgAppr, lowOp, jobID, 1, 1, "")
			e3Auth := seedE3(t, lowOp, jobID, &claimedAppr)

			runner := &pgInspectingRunner{}
			launcher := &tools.Launcher{Registry: reg, Runner: runner, RecordApprovalLaunch: recorder, Now: func() time.Time { return now }}
			_, err := launcher.Launch(t.Context(), tools.LaunchRequest{
				LaunchSpec: outbound.LaunchSpec{
					AttemptID: ids.New(), JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 1,
					Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: lowHash,
					MaxDuration: time.Minute, Operation: lowOp, Authorized: e3Auth,
				},
				JobDir: t.TempDir(), SecretPayload: []byte("sec-unclaimed"),
				Approval: &claimedAppr, ApprovalBinding: bind, PreviousTreeConfirmed: true,
			})
			var dErr *approval.DenialError
			if !errors.Is(err, tools.ErrApprovalRecordFailed) || !errors.As(err, &dErr) || dErr.Reason != approval.ReasonUseNotClaimed || runner.starts.Load() != 0 {
				t.Fatalf("unclaimed Launch = (err=%v, starts=%d), want ErrApprovalRecordFailed(ReasonUseNotClaimed)/0", err, runner.starts.Load())
			}
		})
	})

	// 4. Intrusive operation (max_attempts = 1): attempt 1 commits before Start;
	//    retry attempt 2 is refused before Start.
	t.Run("intrusive_no_retry_committed_before_start", func(t *testing.T) {
		intHash := intrusiveOp.Hash()
		pgAppr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{
			Risk: "intrusive", MaxUses: 1, MaxAttempts: 1, OperationHash: intHash[:],
		})
		jobID := cluster.SeedJob(t, base, pgAppr, "intrusive", 1)
		useID := claimJob(t, pgAppr, intHash, jobID, 1, true)
		claimedAppr := makeClaimedApproval(t, pgAppr, intrusiveOp, jobID, 1, 1, ids.New())

		var verifiedBeforeStart atomic.Int32
		runner := &pgInspectingRunner{
			onStart: func(ctx context.Context, spec outbound.LaunchSpec) error {
				if err := assertCommittedBeforeStart(t, ctx, spec, pgAppr.ID, useID, 1); err != nil {
					return err
				}
				verifiedBeforeStart.Add(1)
				return nil
			},
		}
		launcher := &tools.Launcher{Registry: reg, Runner: runner, RecordApprovalLaunch: recorder, Now: func() time.Time { return now }}
		att1ID := ids.New()
		e3Auth := seedE3(t, intrusiveOp, jobID, &claimedAppr)
		res1, err := launcher.Launch(t.Context(), tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{
				AttemptID: att1ID, JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 1,
				Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: intHash,
				MaxDuration: time.Minute, Operation: intrusiveOp, Authorized: e3Auth,
			},
			JobDir: t.TempDir(), Approval: &claimedAppr, ApprovalBinding: bind, PreviousTreeConfirmed: true,
		})
		if err != nil || runner.starts.Load() != 1 || verifiedBeforeStart.Load() != 1 {
			t.Fatalf("intrusive attempt 1 = (err=%v, starts=%d, verified=%d)", err, runner.starts.Load(), verifiedBeforeStart.Load())
		}
		_ = res1.Invocation.Cleanup()

		// Retry on intrusive operation MUST be rejected before Runner.Start.
		if _, err := launcher.Launch(t.Context(), tools.LaunchRequest{
			LaunchSpec: outbound.LaunchSpec{
				AttemptID: ids.New(), JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 1,
				Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: intHash,
				MaxDuration: time.Minute, Operation: intrusiveOp, Authorized: e3Auth,
			},
			JobDir: t.TempDir(), Approval: res1.Approval, ApprovalBinding: bind, PreviousTreeConfirmed: true,
		}); err == nil || runner.starts.Load() != 1 {
			t.Fatalf("intrusive retry = (err=%v, starts=%d), want error and starts=1", err, runner.starts.Load())
		}
	})

	// 5. Outer transaction that rolls back MUST NOT invoke Runner.Start:
	//    CommittedAttemptAuthority checks visibility on a separate connection
	//    so an uncommitted outer tx fails closed with 0 Start calls.
	t.Run("outer_transaction_rollback_produces_zero_starts", func(t *testing.T) {
		lowOp := buildLowOp(t, 448)
		lowHash := lowOp.Hash()
		pgAppr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{
			Risk: "low_impact", MaxUses: 1, MaxAttempts: 2, OperationHash: lowHash[:],
		})
		jobID := cluster.SeedJob(t, base, pgAppr, "low_impact", 2)
		claimJob(t, pgAppr, lowHash, jobID, 1, true)
		claimedAppr := makeClaimedApproval(t, pgAppr, lowOp, jobID, 1, 2, "")
		e3Auth := seedE3(t, lowOp, jobID, &claimedAppr)

		runner := &pgInspectingRunner{}
		launcher := &tools.Launcher{Registry: reg, Runner: runner, RecordApprovalLaunch: recorder, Now: func() time.Time { return now }}
		outerRollback := errors.New("outer transaction rolled back")
		var launchErr error

		txErr := tx.InTx(t.Context(), func(outerTxCtx context.Context) error {
			_, launchErr = launcher.Launch(outerTxCtx, tools.LaunchRequest{
				LaunchSpec: outbound.LaunchSpec{
					AttemptID: ids.New(), JobID: jobID, OperationID: pgAppr.OperationID, Epoch: 1,
					Worker: "worker-1", RecoveryGeneration: 1, OperationDigest: lowHash,
					MaxDuration: time.Minute, Operation: lowOp, Authorized: e3Auth,
				},
				JobDir: t.TempDir(), SecretPayload: []byte("sec-outer-tx"),
				Approval: &claimedAppr, ApprovalBinding: bind, PreviousTreeConfirmed: true,
			})
			return outerRollback
		})
		if !errors.Is(txErr, outerRollback) {
			t.Fatalf("outer tx err = %v, want %v", txErr, outerRollback)
		}
		if !errors.Is(launchErr, tools.ErrApprovalRecordFailed) || runner.starts.Load() != 0 {
			t.Fatalf("outer-tx Launch = (err=%v, starts=%d), want ErrApprovalRecordFailed/0", launchErr, runner.starts.Load())
		}
		var attCount, authCount, execAttempts, auditCount int
		_ = ownerPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.job_attempts WHERE job_id = $1`, jobID).Scan(&attCount)
		_ = ownerPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.job_attempt_authorities WHERE job_id = $1`, jobID).Scan(&authCount)
		_ = ownerPool.QueryRow(t.Context(), `SELECT execution_attempts FROM morningstar.jobs WHERE id = $1`, jobID).Scan(&execAttempts)
		_ = ownerPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.audit_events WHERE job_id = $1 AND action = 'job.launched'`, jobID).Scan(&auditCount)
		if attCount != 0 || authCount != 0 || execAttempts != 0 || auditCount != 0 {
			t.Fatalf("outer rollback left rows: attempts=%d authorities=%d execAttempts=%d audits=%d, want 0/0/0/0",
				attCount, authCount, execAttempts, auditCount)
		}
	})
}
