package db_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/evidencefile"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/unavailable"
	appai "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/ai"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/assessment"
	appevidence "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/evidence"
	appfinding "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/program"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/reporting"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/validation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

type m15ReplayAuth struct {
	ok bool
}

func (a m15ReplayAuth) CheckValidationCurrent(_ context.Context, _, _ string) (bool, error) {
	return a.ok, nil
}
func (a m15ReplayAuth) CheckApprovalForOperation(_ context.Context, _, _ string, _ operation.Hash) (bool, error) {
	return a.ok, nil
}

func TestM15InertEndToEndWorkflowDemoWithAllowedAndDeniedAudits(t *testing.T) {
	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	ownerPool := cluster.Owner(t)
	apiPool := cluster.Pool(t, persistence.RoleAPI, 4)
	base := cluster.SeedBaseWithoutRecovery(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Microsecond)
	clock := func() time.Time { return now }

	auditSink, err := persistence.NewAuditSink(apiPool, audit.RetryPolicy{
		MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx := persistence.NewTransactor(apiPool)
	humanAct, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	human := testPrincipal{userID: base.UserID, sessionID: ids.New(), act: humanAct}
	humanAuditActor, err := audit.FromActor(humanAct)
	if err != nil {
		t.Fatal(err)
	}

	addrPol := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  m18OwnEndpoints{snap: outbound.OwnEndpointSnapshot{Complete: true, Endpoints: []outbound.OwnEndpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, Label: "api"}}}},
		LabAuthorizer: unavailable.LabAuthorizer{},
	})
	resolver := fakeDNS{answers: map[string][]netip.Addr{
		"demo.example.com": {netip.MustParseAddr("93.184.216.34")},
	}}

	progSvc := program.New(program.Deps{Store: persistence.NewProgramRepo(apiPool), Tx: tx, Audit: auditSink, NewID: ids.New, Now: clock})
	valRepo := persistence.NewValidationRepo(apiPool)
	valSvc := validation.New(validation.Deps{
		PolicyState: progSvc, Store: valRepo, Tx: tx, Audit: auditSink,
		AddressPolicy: addrPol, Resolver: resolver, NewID: ids.New, Now: clock,
	})
	assSvc := assessment.New(assessment.Deps{
		Store: persistence.NewAssessmentRepo(apiPool), Validations: valRepo, Approvals: persistence.NewApprovalLifecycleRepo(apiPool),
		Readiness: progSvc, AddressPolicy: addrPol, Resolver: resolver, Audit: auditSink, Tx: tx, NewID: ids.New, Now: clock,
	})

	evFiles, err := evidencefile.New(filepath.Join(t.TempDir(), "evidence"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	evSvc := appevidence.New(appevidence.Deps{
		Store: evFiles, Repo: persistence.NewEvidence(apiPool), Audit: auditSink, Tx: tx, NewID: ids.New, Now: clock,
	})
	findingSvc := appfinding.New(appfinding.Deps{
		Store: persistence.NewFindingRepo(apiPool), EvidenceVerifier: evSvc,
		Audit: auditSink, Tx: tx, NewID: ids.New, Now: clock,
	})
	aiSvc := appai.New(appai.Deps{Audit: auditSink, NewID: ids.New})
	repFiles, err := evidencefile.New(filepath.Join(t.TempDir(), "reports"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	repSvc := &reporting.Service{Store: persistence.NewReportRepo(apiPool), Files: repFiles, Tx: tx, Audit: auditSink, NewID: ids.New}

	// 1. M16 + M18: Register program, target, scope, draft assessment, target validation
	reg, err := progSvc.RegisterProgram(ctx, human, program.RegisterProgramInput{
		Name: "M15 Inert Demo Program", ReferenceURL: "https://example.com/rules", RulesText: "In-scope demo.example.com", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterProgram: %v", err)
	}
	tgt, err := progSvc.RegisterTarget(ctx, human, program.RegisterTargetInput{
		ProgramID: reg.ProgramID, Kind: "hostname", Value: "demo.example.com", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterTarget: %v", err)
	}
	sv, err := progSvc.PublishScopeVersion(ctx, human, program.PublishScopeInput{
		ProgramID: reg.ProgramID, RulesVersionID: reg.RulesVersionID,
		Rules: []program.RuleInput{{Kind: scope.KindDomain, Value: "demo.example.com", Ports: "443"}}, Reason: "m15 demo scope", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("PublishScopeVersion: %v", err)
	}
	ass, err := progSvc.CreateDraftAssessment(ctx, human, program.CreateDraftAssessmentInput{
		ProgramID: reg.ProgramID, Name: "M15 Inert Assessment", TargetIDs: []string{tgt.ID}, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("CreateDraftAssessment: %v", err)
	}
	ps, err := progSvc.EvaluatorPolicyState(ctx, reg.ProgramID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := valSvc.RecordValidation(ctx, human, validation.RecordValidationInput{
		ProgramID: reg.ProgramID, AssessmentID: ass.ID, ScopeVersionID: sv.ScopeVersionID, RulesVersionID: reg.RulesVersionID,
		PolicySnapshotHash: ps.PolicySnapshot, Targets: []validation.TargetInput{{TargetID: tgt.ID, CanonicalValue: "demo.example.com", Port: 443}},
		AttestationKind: "standard", RequestID: ids.New(),
	}); err != nil {
		t.Fatalf("RecordValidation: %v", err)
	}

	// Seed an inert asset in M20 so finding FK to assets succeeds.
	assetID := ids.New()
	if _, err := ownerPool.Exec(ctx, `
		INSERT INTO morningstar.assets (id, program_id, kind, canonical_value, scope_decision, scope_version_id, first_seen_at, last_seen_at, first_origin)
		VALUES ($1, $2, 'domain', 'demo.example.com', 'in_scope', $3, now(), now(), 'human_entered')
	`, assetID, reg.ProgramID, sv.ScopeVersionID); err != nil {
		t.Fatalf("seed asset: %v", err)
	}

	// 2. M21: Denied ready (rebind to private IP) audited, then Allowed ready + start audited
	resolver.answers["demo.example.com"] = []netip.Addr{netip.MustParseAddr("10.0.0.5")}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{AssessmentID: ass.ID, Action: "ready", RequestID: ids.New()}); !errors.Is(err, outbound.ErrAddressPolicyRequired) {
		t.Fatalf("expected D-89 denial on private IP rebind, got %v", err)
	}
	resolver.answers["demo.example.com"] = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{AssessmentID: ass.ID, Action: "ready", RequestID: ids.New()}); err != nil {
		t.Fatalf("ready: %v", err)
	}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{AssessmentID: ass.ID, Action: "start", RequestID: ids.New()}); err != nil {
		t.Fatalf("start: %v", err)
	}

	// 3. M6: Capture inert evidence + fresh integrity check
	evItem, err := evSvc.Capture(ctx, inbound.CaptureInput{
		AssessmentID: ass.ID, TargetID: tgt.ID, Kind: evidence.KindRequestResponse, ContentType: "text/plain",
		Origin: evidence.Observed, Sensitivity: evidence.Normal,
		Content: []byte("HTTP/1.1 200 OK\r\nX-Inert-Fixture: ok\r\n\r\nbenign body"),
		Actor:   humanAuditActor, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("Capture evidence: %v", err)
	}
	chk, err := evSvc.Check(ctx, human, ids.New(), evItem.ID())
	if err != nil || chk.Result != evidence.ResultMatch {
		t.Fatalf("Check evidence = (%+v, %v)", chk, err)
	}

	// 4. M23: Typed AI evidence interpretation (labeled origin=ai, isRecommendation=true)
	aiJobID := ids.New()
	if _, err := ownerPool.Exec(ctx, `
		INSERT INTO morningstar.jobs
		(id, program_id, assessment_id, job_kind, risk_class, state, scope_version_id, created_by)
		VALUES ($1, $2, $3, 'ai_task', 'ai', 'queued', $4, $5)
	`, aiJobID, reg.ProgramID, ass.ID, sv.ScopeVersionID, base.UserID); err != nil {
		t.Fatalf("seed ai job: %v", err)
	}
	prop, err := aiSvc.RecordTypedAnalysis(ctx, appai.TypedAnalysisInput{
		ProgramID: reg.ProgramID, AssessmentID: ass.ID, JobID: aiJobID, ProviderID: ids.New(),
		WorkerRef: "worker:ai-demo", RequestID: ids.New(),
		RawOutput: []byte(`{"proposalType":"evidence_interpretation","summary":"Inert fixture header observed.","recommendedAction":"Human review required.","evidenceIds":["` + evItem.ID() + `"]}`),
	})
	if err != nil || prop.Origin != "ai" || !prop.IsRecommendation {
		t.Fatalf("RecordTypedAnalysis = (%+v, %v)", prop, err)
	}

	// 5. M22 + M22b: Ingest finding, run offline replay, deny AI verify (audited!), then Human verify (audited!)
	fnd, created, err := findingSvc.IngestObservation(ctx, appfinding.IngestInput{
		ProgramID: reg.ProgramID, AssessmentID: ass.ID, AssetID: assetID,
		CanonicalTarget: "https://demo.example.com:443/status", VulnerabilityClass: "missing_header",
		Title: "Inert Header Observation <script>alert(1)</script>", Description: "See https://evil.example/link",
		Origin: finding.OriginTool, ActorKind: finding.ActorTool, ActorRef: "tool:inert",
		EvidenceID: evItem.ID(), RequestID: ids.New(),
	})
	if err != nil || !created {
		t.Fatalf("IngestObservation = (%+v, %v, %v)", fnd, created, err)
	}
	if _, err := findingSvc.Transition(ctx, appfinding.TransitionInput{
		FindingID: fnd.ID, To: finding.StatusNeedsReview, ActorKind: finding.ActorWorker, ActorRef: "worker:demo", RequestID: ids.New(),
	}); err != nil {
		t.Fatalf("candidate -> needs_review: %v", err)
	}
	if _, err := findingSvc.Transition(ctx, appfinding.TransitionInput{
		FindingID: fnd.ID, To: finding.StatusAwaitingHumanVerification, Principal: human,
		ActorKind: finding.ActorUser, ActorUserID: base.UserID, Reason: "ready for human check", RequestID: ids.New(),
	}); err != nil {
		t.Fatalf("needs_review -> awaiting: %v", err)
	}

	// Capture a second inert evidence item representing the synthetic replay capture.
	evReplay, err := evSvc.Capture(ctx, inbound.CaptureInput{
		AssessmentID: ass.ID, TargetID: tgt.ID, Kind: evidence.KindRequestResponse, ContentType: "text/plain",
		Origin: evidence.Observed, Sensitivity: evidence.Normal,
		Content: []byte("HTTP/1.1 200 OK\r\nX-Inert-Replay: INERT_DEMO_OK\r\n\r\nsynthetic replay body"),
		Actor:   humanAuditActor, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("Capture replay evidence: %v", err)
	}
	replayRunner := appfinding.NewReplayRunner(appfinding.ReplayDeps{
		Findings: findingSvc, Auth: m15ReplayAuth{ok: true},
		Audit: auditSink, NewID: ids.New,
	})
	valRec, err := replayRunner.Run(ctx, appfinding.ReplayInput{
		FindingID: fnd.ID, AssessmentID: ass.ID, ProgramID: reg.ProgramID, Principal: human,
		ActorKind: finding.ActorUser, ActorUserID: base.UserID, ApprovalID: ids.New(),
		OperationHash: operation.Hash(sha256.Sum256([]byte("inert-replay"))), ExpectedMarker: "INERT_DEMO_OK",
		Response:  appfinding.SyntheticReplayResponse{StatusCode: 200, Body: "INERT_DEMO_OK"},
		RequestID: ids.New(),
	})
	if err != nil || valRec.Result != finding.ResultReproduced {
		t.Fatalf("offline replay = (%+v, %v)", valRec, err)
	}

	// Denied path: AI actor attempts Verify -> MUST fail closed and be audited!
	if _, err := findingSvc.Verify(ctx, appfinding.VerifyInput{
		FindingID: fnd.ID, ActorKind: finding.ActorAI, ActorRef: "ai:demo",
		ValidationID: valRec.ID, EvidenceIDs: []string{evReplay.ID()}, Notes: "ai claim", RequestID: ids.New(),
	}); !errors.Is(err, finding.ErrActorForbidden) {
		t.Fatalf("AI verify = %v, want ErrActorForbidden", err)
	}

	// The synthetic recommendation cannot support verification. Record a
	// separate human review of the fixture evidence.
	manual, err := findingSvc.RecordValidation(ctx, appfinding.RecordValidationInput{
		FindingID: fnd.ID, Kind: finding.ValidationManualReview, Result: finding.ResultReproduced,
		Principal: human, ActorKind: finding.ActorUser, ActorUserID: base.UserID, Origin: finding.OriginHuman,
		EvidenceIDs: []string{evReplay.ID()}, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("record human review: %v", err)
	}
	verified, err := findingSvc.Verify(ctx, appfinding.VerifyInput{
		FindingID: fnd.ID, Principal: human, ActorKind: finding.ActorUser, ActorUserID: base.UserID,
		ValidationID: manual.ID, EvidenceIDs: []string{evReplay.ID()}, Notes: "human verified inert fixture", RequestID: ids.New(),
	})
	if err != nil || verified.Status != finding.StatusVerified {
		t.Fatalf("Human verify = (%+v, %v)", verified, err)
	}

	// 6. M14: Create report -> attach verified finding -> generate -> finalize -> export Markdown
	rep, _, err := repSvc.Create(ctx, human, ass.ID, "M15 Inert Demo Report", ids.New(), ids.New())
	if err != nil {
		t.Fatalf("Report Create: %v", err)
	}
	if _, err := repSvc.SetFindings(ctx, human, rep.ID, ids.New(), []finding.Selection{{FindingID: fnd.ID, Section: "confirmed"}}); err != nil {
		t.Fatalf("Report SetFindings: %v", err)
	}
	if _, err := repSvc.Generate(ctx, human, rep.ID, ids.New()); err != nil {
		t.Fatalf("Report Generate: %v", err)
	}
	if _, err := repSvc.Finalize(ctx, human, rep.ID, ids.New()); err != nil {
		t.Fatalf("Report Finalize: %v", err)
	}
	mdBytes, err := repSvc.Export(ctx, human, rep.ID, ids.New())
	if err != nil {
		t.Fatalf("Report Export: %v", err)
	}
	md := string(mdBytes)
	if !strings.Contains(md, "M15 Inert Demo Report") || !strings.Contains(md, evReplay.ID()) {
		t.Fatalf("exported Markdown missing expected title/evidence provenance:\n%s", md)
	}

	// 7. Verify BOTH allowed and denied audit events exist in PostgreSQL!
	var allowedCount, deniedCount int
	if err := ownerPool.QueryRow(ctx, `SELECT COUNT(*) FROM morningstar.audit_events WHERE assessment_id = $1 AND outcome = 'success'`, ass.ID).Scan(&allowedCount); err != nil {
		t.Fatal(err)
	}
	if err := ownerPool.QueryRow(ctx, `SELECT COUNT(*) FROM morningstar.audit_events WHERE assessment_id = $1 AND outcome = 'denied'`, ass.ID).Scan(&deniedCount); err != nil {
		t.Fatal(err)
	}
	if allowedCount < 8 || deniedCount < 2 {
		t.Fatalf("audit trail incomplete: allowed=%d (want >=8), denied=%d (want >=2)", allowedCount, deniedCount)
	}
	t.Logf("M15 inert demo passed: exported %d bytes Markdown; audit events allowed=%d denied=%d", len(mdBytes), allowedCount, deniedCount)
}
