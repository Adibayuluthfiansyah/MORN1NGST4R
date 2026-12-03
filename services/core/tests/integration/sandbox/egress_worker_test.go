package sandbox_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressproxy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/recoverymarker"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/sandboxrunner"
	appjob "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/lab"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/recovery"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

type egressRecordingExec struct {
	*fakeContainerExec
	mu           sync.Mutex
	createEgress map[string]*containerexecutor.EgressBinding
	startEgress  map[string]*containerexecutor.EgressBinding
}

func newEgressRecordingExec() *egressRecordingExec {
	exec := newFakeContainerExec()
	// These attempts stay running until the worker handles stop or lease expiry.
	exec.autoExit = false
	return &egressRecordingExec{
		fakeContainerExec: exec,
		createEgress:      map[string]*containerexecutor.EgressBinding{},
		startEgress:       map[string]*containerexecutor.EgressBinding{},
	}
}

func (e *egressRecordingExec) Create(ctx context.Context, req containerexecutor.CreateRequest) (containerexecutor.CreateResult, error) {
	e.mu.Lock()
	if req.Egress != nil {
		cp := *req.Egress
		e.createEgress[req.Ownership.AttemptID] = &cp
	}
	e.mu.Unlock()
	return e.fakeContainerExec.Create(ctx, req)
}

func (e *egressRecordingExec) Start(ctx context.Context, req containerexecutor.StartRequest) (containerexecutor.StartResult, error) {
	e.mu.Lock()
	if req.Egress != nil {
		cp := *req.Egress
		e.startEgress[req.Ownership.AttemptID] = &cp
	}
	e.mu.Unlock()
	return e.fakeContainerExec.Start(ctx, req)
}

type pgAllowEvaluator struct {
	jobs      persistence.Jobs
	programID string
	assessID  string
	scopeID   string
	valID     string
	polHash   [32]byte
	now       func() time.Time
}

func (e pgAllowEvaluator) Evaluate(ctx context.Context, r inbound.ScopeRequest) (inbound.ScopeResult, error) {
	rule, err := scope.NewRule(scope.KindDomain, false, "allowed.test", "", scope.DefaultPrefixMin())
	if err != nil {
		return inbound.ScopeResult{}, err
	}
	op, err := operation.New(operation.Spec{
		AssessmentID: e.assessID, ToolKey: "subfinder", Kind: "synth",
		Category: operation.CategoryPassiveRecon, Target: "allowed.test", Port: 443,
		Params: map[string]string{"mode": "inert"}, Destinations: []string{"allowed.test:443"},
		Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10}, ManifestDigest: [32]byte{9},
	})
	if err != nil {
		return inbound.ScopeResult{}, err
	}
	decID := ids.New()
	v := scope.Decide(scope.DecisionInput{
		Point: r.Point, DecisionID: decID, Now: e.now(), Operation: op,
		Rules: scope.RuleSet{rule}, Policy: scope.PolicyState{ScopeVersionID: e.scopeID, PolicySnapshot: e.polHash},
		Validation: scope.ValidationState{ID: e.valID, Current: true}, Job: approval.JobID(r.Job.ID),
		PreviousTreeConfirmed: r.PreviousTreeConfirmed,
	})
	if v.Outcome != scope.OutcomeAllow {
		return inbound.ScopeResult{}, errors.New("unexpected deny: " + v.Reasons[0])
	}
	if err := e.jobs.Insert(ctx, outbound.PolicyDecision{
		ID: decID, ProgramID: e.programID, AssessmentID: e.assessID,
		OperationID: r.Job.OperationID, JobID: r.Job.ID, Point: r.Point,
		Outcome: v.Outcome, Reasons: v.Reasons,
		ScopeVersionID: e.scopeID, ValidationID: e.valID, PolicySnapshot: e.polHash,
	}); err != nil {
		return inbound.ScopeResult{}, err
	}
	return inbound.ScopeResult{
		DecisionID: decID,
		Verdict:    v,
		Input:      outbound.ScopeInput{Operation: op},
	}, nil
}

func (e pgAllowEvaluator) AuditDenial(context.Context, audit.Actor, inbound.ScopeRequest, inbound.ScopeResult, string) {
}

// TestWorkerEgressLifecycleAndM17CrossRoleRevokeAndExpiry proves:
//  1. Disposable worker path (appjob.Worker -> sandboxrunner.Runner ->
//     bootstrap.NewSandboxController -> Coordinator -> egressproxy.Manager)
//     binds per-attempt egress sockets at Launch, closes them on Stop and
//     lease expiry, and ignores stale CloseAttempt calls from an older attempt.
//  2. M17 RevokeLab and ExpireDueLabs run strictly on the ms_api role (existing
//     SQL grants, zero new migrations), write lab_registrations + audit_events,
//     set morningstar.jobs.control_state='stop_requested', and the ms_worker
//     appjob.Worker closes the active egress proxy via Supervise.
func TestWorkerEgressLifecycleAndM17CrossRoleRevokeAndExpiry(t *testing.T) {
	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	ownerPool := cluster.Owner(t)
	apiPool := cluster.Pool(t, persistence.RoleAPI, 6)
	workerPool := cluster.Pool(t, persistence.RoleWorker, 6)

	nowVal := time.Now().UTC().Truncate(time.Microsecond)
	var nowMu sync.Mutex
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return nowVal
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		nowVal = nowVal.Add(d)
		nowMu.Unlock()
	}

	markerStore, err := recoverymarker.New(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	recSvc := recovery.NewService(recovery.Deps{
		Markers: markerStore, Repo: persistence.NewRecovery(apiPool), NewID: ids.New, Now: nowFn,
	})
	if st, err := recSvc.Check(t.Context()); err != nil || st.Required {
		t.Fatalf("recovery.Check = (%+v, %v)", st, err)
	}
	base := cluster.SeedBaseWithoutRecovery(t)

	targetID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.targets (id, program_id, kind, canonical_value, display_value, origin, status, created_by)
		VALUES ($1, $2, 'hostname', 'allowed.test', 'allowed.test', 'human', 'registered', $3)
	`, targetID, base.ProgramID, base.UserID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	sessionID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.sessions (id, user_id, token_hash, csrf_token_hash, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, now() + interval '30 minutes', now() + interval '12 hours')
	`, sessionID, base.UserID, pgtest.Random(32), pgtest.Random(32)); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	humanAct, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	human := runtimePrincipal{userID: base.UserID, sessionID: sessionID, act: humanAct}
	reauth := &runtimeReauth{grants: map[string]inbound.ReauthUse{}}

	apiAudit, err := persistence.NewAuditSink(apiPool, audit.RetryPolicy{MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	workerAudit, err := persistence.NewAuditSink(workerPool, audit.RetryPolicy{MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// M17 lab.Service strictly on ms_api role (no in-process OnRevoke shortcut:
	// ms_worker observes morningstar.jobs.control_state='stop_requested').
	apiLabs := persistence.NewLabRepo(apiPool)
	addrPol := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints: runtimeOwnEndpoints{snap: outbound.OwnEndpointSnapshot{
			Complete:  true,
			Endpoints: []outbound.OwnEndpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, Label: "api"}},
		}},
		LabAuthorizer: apiLabs,
	})
	labSvc := lab.New(lab.Deps{
		Store: apiLabs, Tx: persistence.NewTransactor(apiPool), Reauth: reauth,
		Audit: apiAudit, AddressPolicy: addrPol, NewID: ids.New, Now: nowFn,
	})

	// Disposable ms_worker path wired with Coordinator OpenEgress/CloseEgress -> egressproxy.Manager.
	egMgr := egressproxy.NewManager()
	egDir := t.TempDir()
	exec := newEgressRecordingExec()
	attStore := newMemAttemptStore()
	evSink := newMemEvidenceSink()
	var sockMu sync.Mutex
	attemptSockets := map[string]string{}

	coordCfg := containerexecutor.CoordinatorConfig{
		Executor: exec, Store: attStore, Evidence: evSink,
		Redactor: secretRedactor{}, Now: nowFn, OpTimeout: 2 * time.Second,
		OpenEgress: func(ctx context.Context, own containerexecutor.OwnershipBinding) (string, error) {
			h, err := egMgr.StartJobProxy(ctx, egressproxy.JobProxySpec{
				JobID: own.JobID, AttemptID: own.AttemptID,
				ProgramID: base.ProgramID, AssessmentID: base.AssessmentID,
				RuntimeDir: egDir, Policy: addrPol, Scope: runtimeAllowAllScope{},
				Resolver: runtimeStaticResolver{answers: map[string][]netip.Addr{"allowed.test": {netip.MustParseAddr("93.184.216.34")}}},
			})
			if err != nil {
				return "", err
			}
			sockMu.Lock()
			attemptSockets[own.AttemptID] = h.SocketPath()
			sockMu.Unlock()
			return h.SocketPath(), nil
		},
		CloseEgress: func(_ context.Context, own containerexecutor.OwnershipBinding) error {
			return egMgr.CloseAttempt(own.JobID, own.AttemptID)
		},
	}
	ctrl, err := bootstrap.NewSandboxController(coordCfg)
	if err != nil {
		t.Fatalf("NewSandboxController: %v", err)
	}
	runner, err := sandboxrunner.New(sandboxrunner.Config{
		Backend: outbound.BackendIdentity{ID: "disposable-worker-egress", Generation: 1},
		Policy:  defaultHardenedPolicy(), Probe: &probeStub{caps: fullRuntimeCaps()},
		Controller: ctrl, Now: nowFn, CleanupTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("sandboxrunner.New: %v", err)
	}
	workerJobs := persistence.NewJobs(workerPool)
	var polHash [32]byte
	copy(polHash[:], base.PolicyHash)
	timing := job.DefaultTiming()
	timing.Heartbeat = 20 * time.Millisecond
	timing.ControlPoll = 20 * time.Millisecond
	w, err := appjob.New(appjob.Deps{
		Store: workerJobs, Uses: persistence.NewApprovalUses(workerPool), Tx: persistence.NewTransactor(workerPool),
		Evaluator: pgAllowEvaluator{jobs: workerJobs, programID: base.ProgramID, assessID: base.AssessmentID, scopeID: base.ScopeID, valID: base.ValidationID, polHash: polHash, now: nowFn},
		Runner:    runner, Alerts: persistence.NewAlerts(workerPool), Audit: workerAudit,
		Recovery: stubRecovery{gen: 1}, Timing: timing, WorkerID: "worker-egress-test",
		NewID: ids.New, Now: nowFn,
	})
	if err != nil {
		t.Fatalf("appjob.New: %v", err)
	}

	seedQueuedJob := func(t *testing.T) string {
		t.Helper()
		appr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{})
		id := cluster.SeedJob(t, base, appr, "passive", 3)
		if _, err := ownerPool.Exec(t.Context(), `UPDATE morningstar.jobs SET retry_policy = $2 WHERE id = $1`, id, string(job.RetryBounded)); err != nil {
			t.Fatalf("enable retry: %v", err)
		}
		advance(5 * time.Second)
		return id
	}

	// --- Part 1: Disposable worker launch binding + lease expiry + stale CloseAttempt ---
	job1 := seedQueuedJob(t)
	claim1, err := w.ClaimNext(t.Context())
	if err != nil || claim1 == nil {
		t.Fatalf("ClaimNext(job1) = (%v, %v)", claim1, err)
	}
	active1, err := w.Launch(t.Context(), claim1)
	if err != nil || active1 == nil {
		t.Fatalf("Launch(job1) = (%v, %v)", active1, err)
	}
	att1 := active1.Attempt.ID
	exec.mu.Lock()
	cBind1, sBind1 := exec.createEgress[att1], exec.startEgress[att1]
	exec.mu.Unlock()
	if cBind1 == nil || sBind1 == nil || !cBind1.Required || cBind1.JobID != job1 || cBind1.AttemptID != att1 || *cBind1 != *sBind1 {
		t.Fatalf("att1 egress binding mismatch: create=%+v start=%+v", cBind1, sBind1)
	}
	sock1 := cBind1.SocketPath
	if _, err := os.Stat(sock1); err != nil {
		t.Fatalf("att1 socket missing while running: %v", err)
	}

	// Expire lease -> w.Reap -> Coordinator.Reconcile(CloseEgress:true) closes att1 proxy and re-queues job1.
	if _, err := ownerPool.Exec(t.Context(), `UPDATE morningstar.jobs SET lease_expires_at = $2 WHERE id = $1`, job1, nowFn().Add(-time.Second)); err != nil {
		t.Fatalf("expire lease: %v", err)
	}
	if err := w.Reap(t.Context()); err != nil {
		t.Fatalf("Reap: %v", err)
	}
	if _, err := os.Stat(sock1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("att1 socket still exists after lease expiry reap: %v", err)
	}

	// Claim & launch attempt 2 on same job1; stale CloseAttempt(job1, att1) must NOT touch att2 socket!
	if _, err := ownerPool.Exec(t.Context(), `UPDATE morningstar.jobs SET available_at = $2 WHERE id = $1`, job1, nowFn().Add(-time.Second)); err != nil {
		t.Fatalf("make job1 available: %v", err)
	}
	claim2, err := w.ClaimNext(t.Context())
	if err != nil || claim2 == nil {
		var st, ctrl, fail string
		_ = ownerPool.QueryRow(t.Context(), `SELECT state, control_state, coalesce(failure_class,'') FROM morningstar.jobs WHERE id = $1`, job1).Scan(&st, &ctrl, &fail)
		t.Fatalf("ClaimNext(job1 attempt 2) = (%v, %v) [state=%s control=%s fail=%s]", claim2, err, st, ctrl, fail)
	}
	active2, err := w.Launch(t.Context(), claim2)
	if err != nil || active2 == nil {
		t.Fatalf("Launch(job1 attempt 2) = (%v, %v)", active2, err)
	}
	att2 := active2.Attempt.ID
	sockMu.Lock()
	sock2 := attemptSockets[att2]
	sockMu.Unlock()
	if err := egMgr.CloseAttempt(job1, att1); err != nil {
		t.Fatalf("stale CloseAttempt(att1): %v", err)
	}
	if _, err := os.Stat(sock2); err != nil {
		t.Fatalf("stale CloseAttempt(att1) closed att2 socket: %v", err)
	}

	// --- Part 2: M17 RevokeLab on ms_api -> PostgreSQL stop_requested -> ms_worker Supervise closes att2 egress ---
	sup2Done := make(chan error, 1)
	go func() { sup2Done <- w.Supervise(t.Context(), active2) }()

	labSub := map[string]any{"programId": base.ProgramID, "assessmentId": base.AssessmentID, "targetId": targetID}
	g1 := ids.New()
	seedReauthGrantRowSandbox(t, ownerPool, base.UserID, sessionID, g1, identity.PurposeLabRegistration, labSub)
	reauth.Issue(g1, identity.PurposeLabRegistration, labSub)
	lab1, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, TargetID: targetID,
		Kind: "address", Ranges: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowedPorts: []uint16{19091}, ScopeVersionID: base.ScopeID,
		ExpiresAt: nowFn().Add(20 * time.Minute), ReauthGrantID: g1, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterLab(lab1): %v", err)
	}
	if err := labSvc.RevokeLab(t.Context(), human, lab1.ID, "owner_revoke_test", ids.New()); err != nil {
		t.Fatalf("RevokeLab(lab1): %v", err)
	}
	var revokeAudits int
	if err := apiPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.audit_events WHERE action = 'lab.revoked' AND entity_id = $1`, lab1.ID).Scan(&revokeAudits); err != nil || revokeAudits != 1 {
		t.Fatalf("lab.revoked audit count = (%d, %v), want 1", revokeAudits, err)
	}
	select {
	case err := <-sup2Done:
		if err != nil {
			t.Fatalf("Supervise(att2) after RevokeLab: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ms_worker Supervise to stop att2 after ms_api RevokeLab")
	}
	if _, err := os.Stat(sock2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("att2 socket still exists after ms_api RevokeLab + ms_worker Supervise: %v", err)
	}

	// --- Part 3: M17 ExpireDueLabs on ms_api -> PostgreSQL stop_requested -> ms_worker Supervise closes job2 egress ---
	g2 := ids.New()
	seedReauthGrantRowSandbox(t, ownerPool, base.UserID, sessionID, g2, identity.PurposeLabRegistration, labSub)
	reauth.Issue(g2, identity.PurposeLabRegistration, labSub)
	lab2, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, TargetID: targetID,
		Kind: "address", Ranges: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowedPorts: []uint16{19092}, ScopeVersionID: base.ScopeID,
		ExpiresAt: nowFn().Add(10 * time.Second), ReauthGrantID: g2, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterLab(lab2): %v", err)
	}
	_ = seedQueuedJob(t)
	claim3, err := w.ClaimNext(t.Context())
	if err != nil || claim3 == nil {
		t.Fatalf("ClaimNext(job2) = (%v, %v)", claim3, err)
	}
	active3, err := w.Launch(t.Context(), claim3)
	if err != nil || active3 == nil {
		t.Fatalf("Launch(job2) = (%v, %v)", active3, err)
	}
	sockMu.Lock()
	sock3 := attemptSockets[active3.Attempt.ID]
	sockMu.Unlock()
	if _, err := os.Stat(sock3); err != nil {
		t.Fatalf("att3 socket missing while running: %v", err)
	}

	sup3Done := make(chan error, 1)
	go func() { sup3Done <- w.Supervise(t.Context(), active3) }()

	advance(12 * time.Second)
	expiredN, err := labSvc.ExpireDueLabs(t.Context())
	if err != nil || expiredN != 1 {
		t.Fatalf("ExpireDueLabs = (%d, %v), want (1, nil)", expiredN, err)
	}
	var lab2Status string
	if err := apiPool.QueryRow(t.Context(), `SELECT status FROM morningstar.lab_registrations WHERE id = $1`, lab2.ID).Scan(&lab2Status); err != nil || lab2Status != "expired" {
		t.Fatalf("lab2 status = (%q, %v), want expired", lab2Status, err)
	}
	var expAudits int
	if err := apiPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.audit_events WHERE action = 'lab.expired' AND entity_id = $1`, lab2.ID).Scan(&expAudits); err != nil || expAudits != 1 {
		t.Fatalf("lab.expired audit count = (%d, %v), want 1", expAudits, err)
	}
	select {
	case err := <-sup3Done:
		if err != nil {
			t.Fatalf("Supervise(att3) after ExpireDueLabs: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ms_worker Supervise to stop att3 after ms_api ExpireDueLabs")
	}
	if _, err := os.Stat(sock3); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("att3 socket still exists after ms_api ExpireDueLabs + ms_worker Supervise: %v", err)
	}
}

type runtimeAllowAllScope struct{}

func (runtimeAllowAllScope) Check(context.Context, outbound.ScopeCheckRequest) error { return nil }

type runtimeStaticResolver struct {
	answers map[string][]netip.Addr
}

func (r runtimeStaticResolver) LookupNetIP(_ context.Context, host string) ([]netip.Addr, error) {
	if ips, ok := r.answers[host]; ok {
		return ips, nil
	}
	return nil, errors.New("nxdomain")
}

func seedReauthGrantRowSandbox(t *testing.T, pool *pgxpool.Pool, userID, sessionID, grantID string, purpose identity.Purpose, subject map[string]any) {
	t.Helper()
	h, err := identity.SubjectHash(purpose, subject)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `
		INSERT INTO morningstar.reauth_grants (id, user_id, session_id, purpose, subject_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5, now() + interval '110 seconds')
	`, grantID, userID, sessionID, string(purpose), h[:]); err != nil {
		t.Fatalf("seed reauth grant: %v", err)
	}
}
