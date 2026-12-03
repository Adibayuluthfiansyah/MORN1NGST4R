package db_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/unavailable"
	appapproval "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/assessment"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/program"
	appscope "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/validation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

type failingAuditSink struct {
	failRequire error
	failGate    error
	failRecord  error
	delegate    outbound.AuditSink
}

func (f *failingAuditSink) Require(ctx context.Context, e audit.Event) error {
	if f.failRequire != nil {
		return f.failRequire
	}
	return f.delegate.Require(ctx, e)
}

func (f *failingAuditSink) Record(ctx context.Context, e audit.Event) error {
	if f.failRecord != nil {
		return f.failRecord
	}
	return f.delegate.Record(ctx, e)
}

func (f *failingAuditSink) Gate(ctx context.Context) error {
	if f.failGate != nil {
		return f.failGate
	}
	return f.delegate.Gate(ctx)
}

type m21StaticScopeInputs struct {
	input outbound.ScopeInput
}

func (s *m21StaticScopeInputs) Load(_ context.Context, _ outbound.JobRecord) (outbound.ScopeInput, error) {
	return s.input, nil
}

func TestM21AssessmentLifecycleStatusSummaryAndE1JobCreationPostgreSQL(t *testing.T) {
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

	addrPol := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  m18OwnEndpoints{snap: outbound.OwnEndpointSnapshot{Complete: true, Endpoints: []outbound.OwnEndpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, Label: "api"}}}},
		LabAuthorizer: unavailable.LabAuthorizer{},
	})
	resolver := fakeDNS{answers: map[string][]netip.Addr{
		"app.example.com": {netip.MustParseAddr("93.184.216.34")},
	}}

	progSvc := program.New(program.Deps{
		Store: persistence.NewProgramRepo(apiPool),
		Tx:    tx,
		Audit: auditSink,
		NewID: ids.New,
		Now:   clock,
	})
	valRepo := persistence.NewValidationRepo(apiPool)
	valSvc := validation.New(validation.Deps{
		PolicyState:   progSvc,
		Store:         valRepo,
		Tx:            tx,
		Audit:         auditSink,
		AddressPolicy: addrPol,
		Resolver:      resolver,
		NewID:         ids.New,
		Now:           clock,
	})
	apRepo := persistence.NewApprovalLifecycleRepo(apiPool)
	apSvc := appapproval.New(appapproval.Deps{
		Store:    apRepo,
		Ceilings: progSvc,
		Tx:       tx,
		Audit:    auditSink,
		NewID:    ids.New,
		Now:      clock,
	})

	// Seed program, target, scope version, and draft assessment
	reg, err := progSvc.RegisterProgram(ctx, human, program.RegisterProgramInput{
		Name: "M21 Demo Program", ReferenceURL: "https://example.com/rules", RulesText: "In-scope app.example.com", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterProgram: %v", err)
	}
	tgt, err := progSvc.RegisterTarget(ctx, human, program.RegisterTargetInput{
		ProgramID: reg.ProgramID, Kind: "hostname", Value: "app.example.com", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterTarget: %v", err)
	}
	sv, err := progSvc.PublishScopeVersion(ctx, human, program.PublishScopeInput{
		ProgramID: reg.ProgramID, RulesVersionID: reg.RulesVersionID,
		Rules:  []program.RuleInput{{Kind: scope.KindDomain, Value: "app.example.com", Ports: "443"}},
		Reason: "initial scope", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("PublishScopeVersion: %v", err)
	}
	draft, err := progSvc.CreateDraftAssessment(ctx, human, program.CreateDraftAssessmentInput{
		ProgramID: reg.ProgramID, Name: "M21 Lifecycle Assessment", TargetIDs: []string{tgt.ID}, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("CreateDraftAssessment: %v", err)
	}

	ps, err := progSvc.EvaluatorPolicyState(ctx, reg.ProgramID)
	if err != nil {
		t.Fatalf("EvaluatorPolicyState: %v", err)
	}
	validationInput := validation.RecordValidationInput{
		ProgramID: reg.ProgramID, AssessmentID: draft.ID,
		ScopeVersionID: sv.ScopeVersionID, RulesVersionID: reg.RulesVersionID,
		PolicySnapshotHash: ps.PolicySnapshot,
		Targets:            []validation.TargetInput{{TargetID: tgt.ID, CanonicalValue: "app.example.com", Port: 443}},
		AttestationKind:    "standard", RequestID: ids.New(),
	}
	valRec, _, err := valSvc.RecordValidation(ctx, human, validationInput)
	if err != nil {
		t.Fatalf("RecordValidation: %v", err)
	}

	// Build M7 application/scope.Evaluator for E1 (TD-M2-09)
	rule, err := scope.NewRule(scope.KindDomain, false, "app.example.com", "443", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	ruleSet := scope.RuleSet{rule}
	scopeInputs := &m21StaticScopeInputs{}
	scopeEval := appscope.New(appscope.Deps{
		Inputs:    scopeInputs,
		Decisions: persistence.NewJobs(apiPool),
		Audit:     auditSink,
		NewID:     ids.New,
		Now:       clock,
	})

	assRepo := persistence.NewAssessmentRepo(apiPool)
	faultyAudit := &failingAuditSink{delegate: auditSink}
	assSvc := assessment.New(assessment.Deps{
		Store:         assRepo,
		Validations:   valRepo,
		Approvals:     apRepo,
		Readiness:     progSvc,
		AddressPolicy: addrPol,
		Resolver:      resolver,
		ScopeEval:     scopeEval,
		Audit:         faultyAudit,
		Tx:            tx,
		NewID:         ids.New,
		Now:           clock,
	})

	// 1. AddressPolicy unavailable refuses ready (D-89)
	assNoAddrPol := assessment.New(assessment.Deps{
		Store: assRepo, Validations: valRepo, Approvals: apRepo, Readiness: progSvc,
		AddressPolicy: nil, ScopeEval: scopeEval, Audit: auditSink, Tx: tx, NewID: ids.New, Now: clock,
	})
	if _, err := assNoAddrPol.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: draft.ID, Action: "ready", Reason: "no address policy", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrAddressPolicyRequired) {
		t.Fatalf("ready without AddressPolicy = %v, want ErrAddressPolicyRequired", err)
	}
	incompletePolicy := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  m18OwnEndpoints{snap: outbound.OwnEndpointSnapshot{Complete: false}},
		LabAuthorizer: unavailable.LabAuthorizer{},
	})
	assIncompletePolicy := assessment.New(assessment.Deps{
		Store: assRepo, Validations: valRepo, Approvals: apRepo, Readiness: progSvc,
		AddressPolicy: incompletePolicy, Audit: auditSink, Tx: tx, NewID: ids.New, Now: clock,
	})
	if _, err := assIncompletePolicy.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: draft.ID, Action: "ready", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrAddressPolicyRequired) {
		t.Fatalf("ready with an incomplete endpoint snapshot = %v, want ErrAddressPolicyRequired", err)
	}
	assNoReadiness := assessment.New(assessment.Deps{
		Store: assRepo, Validations: valRepo, Approvals: apRepo,
		AddressPolicy: addrPol, Audit: auditSink, Tx: tx, NewID: ids.New, Now: clock,
	})
	if _, err := assNoReadiness.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: draft.ID, Action: "ready", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrValidationRequired) {
		t.Fatalf("ready without a current policy source = %v, want ErrValidationRequired", err)
	}

	// 2. Rollback when AuditSink.Require fails on ready (TD-M5-01)
	faultyAudit.failRequire = outbound.ErrAuditNotRecorded
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: draft.ID, Action: "ready", Reason: "audit failure test", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrAuditNotRecorded) {
		t.Fatalf("ready with failing audit Require = %v, want ErrAuditNotRecorded", err)
	}
	faultyAudit.failRequire = nil
	afterRollback, err := assSvc.Get(ctx, human, draft.ID)
	if err != nil || afterRollback.Status != "draft" {
		t.Fatalf("assessment status after audit failure rollback = %q, want draft", afterRollback.Status)
	}

	// 3. Degraded AuditSink.Gate refuses start/ready (TD-M5-01)
	faultyAudit.failGate = outbound.ErrAuditDegraded
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: draft.ID, Action: "ready", Reason: "degraded gate", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrAuditDegraded) {
		t.Fatalf("ready with degraded gate = %v, want ErrAuditDegraded", err)
	}
	faultyAudit.failGate = nil

	// 4. Positive transitions: draft -> ready -> running -> paused -> running
	for _, action := range []string{"ready", "start", "pause", "resume"} {
		if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
			AssessmentID: draft.ID, Action: action, Reason: "m21 lifecycle " + action, RequestID: ids.New(),
		}); err != nil {
			t.Fatalf("transition %s failed: %v", action, err)
		}
	}

	// 5. E1 Job Creation from accepted plan item via M7 application/scope.Evaluator
	opLow, err := operation.New(operation.Spec{
		AssessmentID:   draft.ID,
		ToolKey:        "inert-probe",
		Kind:           "safe_probe",
		Category:       operation.CategorySafeReplay,
		Target:         "app.example.com",
		Port:           443,
		Params:         map[string]string{"host": "app.example.com"},
		Destinations:   []string{"app.example.com:443"},
		ManifestDigest: sha256.Sum256([]byte("inert-manifest-v1")),
		Limits:         operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	opOther, err := operation.New(operation.Spec{
		AssessmentID:   draft.ID,
		ToolKey:        "inert-probe",
		Kind:           "safe_probe",
		Category:       operation.CategorySafeReplay,
		Target:         "app.example.com",
		Port:           443,
		Params:         map[string]string{"host": "app.example.com", "path": "/different"},
		Destinations:   []string{"app.example.com:443"},
		ManifestDigest: sha256.Sum256([]byte("inert-manifest-v1")),
		Limits:         operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatal(err)
	}

	opRec1, pi1, err := apSvc.CreateOperationAndPlanItem(ctx, human, appapproval.CreatePlanItemInput{
		ProgramID: reg.ProgramID, AssessmentID: draft.ID, TargetID: tgt.ID, Operation: opLow, Rationale: "probe target", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("CreateOperationAndPlanItem 1: %v", err)
	}
	opRec2, _, err := apSvc.CreateOperationAndPlanItem(ctx, human, appapproval.CreatePlanItemInput{
		ProgramID: reg.ProgramID, AssessmentID: draft.ID, TargetID: tgt.ID, Operation: opOther, Rationale: "other op", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("CreateOperationAndPlanItem 2: %v", err)
	}
	if _, err := assSvc.AcceptPlanItem(ctx, human, pi1.ID); err != nil {
		t.Fatalf("AcceptPlanItem: %v", err)
	}

	// Approve opRec2 (different operation hash) -> MUST be refused for pi1!
	apWrong, err := apSvc.RequestApproval(ctx, human, appapproval.RequestApprovalInput{
		ProgramID: reg.ProgramID, AssessmentID: draft.ID, OperationID: opRec2.ID, Operation: opOther,
		ValidationID: valRec.ID, ScopeVersionID: sv.ScopeVersionID, PolicySnapshotHash: ps.PolicySnapshot, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := apSvc.Approve(ctx, human, appapproval.ApproveInput{
		ApprovalID: apWrong.ID, Operation: opOther, RenderedOperationHash: opOther.Hash(),
		Terms: approval.Terms{ExpiresAt: now.Add(10 * time.Minute), MaxUses: 1, MaxAttempts: 1}, RequestID: ids.New(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := assSvc.CreateJobFromPlanItem(ctx, human, assessment.CreateJobInput{
		PlanItemID: pi1.ID, ApprovalID: apWrong.ID, RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrJobApprovalRequired) {
		t.Fatalf("CreateJob with mismatched approval hash = %v, want ErrJobApprovalRequired", err)
	}

	// Approve opRec1 (matching operation hash)
	apGood, err := apSvc.RequestApproval(ctx, human, appapproval.RequestApprovalInput{
		ProgramID: reg.ProgramID, AssessmentID: draft.ID, OperationID: opRec1.ID, Operation: opLow,
		ValidationID: valRec.ID, ScopeVersionID: sv.ScopeVersionID, PolicySnapshotHash: ps.PolicySnapshot, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	apGood, err = apSvc.Approve(ctx, human, appapproval.ApproveInput{
		ApprovalID: apGood.ID, Operation: opLow, RenderedOperationHash: opLow.Hash(),
		Terms: approval.Terms{ExpiresAt: now.Add(10 * time.Minute), MaxUses: 1, MaxAttempts: 1}, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	domReq, err := approval.Request(apGood.ID, opLow, humanAct, approval.Binding{
		ValidationID: valRec.ID, ScopeVersionID: sv.ScopeVersionID, PolicySnapshot: ps.PolicySnapshot,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	domAp, err := domReq.Approve(humanAct, approval.Terms{
		ExpiresAt: now.Add(10 * time.Minute), MaxUses: 1, MaxAttempts: 1,
	}, now, approval.Ceilings{MaxUses: 5, MaxLifetime: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	scopeInputs.input = outbound.ScopeInput{
		Operation:  opLow,
		Rules:      ruleSet,
		Validation: scope.ValidationState{ID: valRec.ID, Current: true},
		Policy:     ps,
		Approval:   &domAp,
	}

	// Rollback when AuditSink.Require fails on E1 job creation
	faultyAudit.failRequire = outbound.ErrAuditNotRecorded
	if _, err := assSvc.CreateJobFromPlanItem(ctx, human, assessment.CreateJobInput{
		PlanItemID: pi1.ID, ApprovalID: apGood.ID, RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrAuditNotRecorded) {
		t.Fatalf("CreateJob with failing audit Require = %v, want ErrAuditNotRecorded", err)
	}
	faultyAudit.failRequire = nil
	var jobCount int
	if err := ownerPool.QueryRow(ctx, `SELECT COUNT(*) FROM morningstar.jobs WHERE assessment_id = $1`, draft.ID).Scan(&jobCount); err != nil {
		t.Fatal(err)
	}
	if jobCount != 0 {
		t.Fatalf("expected 0 jobs after audit rollback, got %d", jobCount)
	}

	// Positive E1 job creation
	jobRec, err := assSvc.CreateJobFromPlanItem(ctx, human, assessment.CreateJobInput{
		PlanItemID: pi1.ID, ApprovalID: apGood.ID, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("CreateJobFromPlanItem positive path: %v", err)
	}
	if jobRec.State != "queued" || jobRec.ApprovalID != apGood.ID {
		t.Fatalf("created job = %+v", jobRec)
	}

	// 6. StatusSummary reflects targets, converted plan item, approved approval, and queued job
	sum, err := assSvc.StatusSummary(ctx, human, draft.ID)
	if err != nil {
		t.Fatalf("StatusSummary: %v", err)
	}
	if sum.Status != "running" || !sum.ValidationCurrent || sum.TargetCount != 1 || sum.JobsByState["queued"] != 1 || sum.PlanItemsByStatus["converted"] != 1 {
		t.Fatalf("unexpected StatusSummary: %+v", sum)
	}

	// 7. Stale validation blocks resume after pause
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: draft.ID, Action: "pause", Reason: "pause before stale check", RequestID: ids.New(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := valRepo.InvalidateValidationsForAssessment(ctx, draft.ID, "scope_change", now); err != nil {
		t.Fatal(err)
	}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: draft.ID, Action: "resume", Reason: "should fail stale", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrValidationRequired) {
		t.Fatalf("resume with stale validation = %v, want ErrValidationRequired", err)
	}

	// Cancel must still request job shutdown when the audit sink is unavailable.
	faultyAudit.failGate, faultyAudit.failRecord = outbound.ErrAuditDegraded, outbound.ErrAuditNotRecorded
	cancelled, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: draft.ID, Action: "cancel", Reason: "owner cancelled", RequestID: ids.New(),
	})
	faultyAudit.failGate, faultyAudit.failRecord = nil, nil
	if err != nil || cancelled.Status != "cancelled" {
		t.Fatalf("cancel with degraded audit: status=%q err=%v", cancelled.Status, err)
	}
	var control string
	if err := apiPool.QueryRow(ctx, `SELECT control_state FROM morningstar.jobs WHERE id=$1`, jobRec.ID).Scan(&control); err != nil || control != "stop_requested" {
		t.Fatalf("cancelled assessment job control=%q err=%v, want stop_requested", control, err)
	}

	deniedDraft, err := progSvc.CreateDraftAssessment(ctx, human, program.CreateDraftAssessmentInput{
		ProgramID: reg.ProgramID, Name: "Denied assessment", TargetIDs: []string{tgt.ID}, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	resolver.answers["app.example.com"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	validationInput.AssessmentID, validationInput.RequestID = deniedDraft.ID, ids.New()
	deniedValidation, items, err := valSvc.RecordValidation(ctx, human, validationInput)
	if err != nil || deniedValidation.Status != "current" || len(items) != 1 || items[0].Decision != "deny" {
		t.Fatalf("fixture requires a current record with a denied target: status=%q items=%d err=%v", deniedValidation.Status, len(items), err)
	}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: deniedDraft.ID, Action: "ready", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrValidationRequired) {
		t.Fatalf("ready with a denied target = %v, want ErrValidationRequired", err)
	}

	// 8. D-89 fresh AddressPolicy re-evaluation of real targets + legacy missing port + running jobs on complete + archived program
	d89Draft, err := progSvc.CreateDraftAssessment(ctx, human, program.CreateDraftAssessmentInput{
		ProgramID: reg.ProgramID, Name: "D-89 & Preconditions Assessment", TargetIDs: []string{tgt.ID}, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	resolver.answers["app.example.com"] = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	validationInput.AssessmentID, validationInput.RequestID = d89Draft.ID, ids.New()
	d89Val, _, err := valSvc.RecordValidation(ctx, human, validationInput)
	if err != nil {
		t.Fatal(err)
	}
	// If DNS rebinds target to metadata IP after validation, ready MUST fail closed via fresh AddressPolicy check!
	resolver.answers["app.example.com"] = []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: d89Draft.ID, Action: "ready", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrAddressPolicyRequired) {
		t.Fatalf("ready when target rebinds to metadata IP = %v, want ErrAddressPolicyRequired", err)
	}
	// Restore public IP -> ready + start succeed!
	resolver.answers["app.example.com"] = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: d89Draft.ID, Action: "ready", RequestID: ids.New(),
	}); err != nil {
		t.Fatalf("d89 ready: %v", err)
	}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: d89Draft.ID, Action: "start", RequestID: ids.New(),
	}); err != nil {
		t.Fatalf("d89 start: %v", err)
	}
	// Pause and insert a legacy validation record without persisted port -> resume MUST fail closed without guessing port!
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: d89Draft.ID, Action: "pause", RequestID: ids.New(),
	}); err != nil {
		t.Fatal(err)
	}
	legacyValID := ids.New()
	if err := valRepo.InsertValidation(ctx, outbound.TargetValidationRecord{
		ID: legacyValID, ProgramID: reg.ProgramID, AssessmentID: d89Draft.ID,
		ScopeVersionID: sv.ScopeVersionID, RulesVersionID: reg.RulesVersionID,
		TargetSetHash: d89Val.TargetSetHash, AttestationKind: "standard",
		AttestationTextVersion: "authorization-attestation-v1", AttestedBy: base.UserID,
		AttestedAt: now, Status: "current", PolicySnapshotHash: ps.PolicySnapshot,
		ExpiresAt: now.Add(24 * time.Hour),
	}, []outbound.TargetValidationItemRecord{{
		ID: ids.New(), ValidationID: legacyValID, TargetID: tgt.ID,
		CanonicalValue: "app.example.com", Decision: "allow",
		Reasons: []string{"scope:allowed", "address:allowed"},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: d89Draft.ID, Action: "resume", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrValidationRequired) {
		t.Fatalf("resume with legacy validation lacking persisted port = %v, want ErrValidationRequired", err)
	}

	// Complete MUST refuse while a job is running!
	runningJobID := ids.New()
	if _, err := ownerPool.Exec(ctx, `
		INSERT INTO morningstar.jobs
		(id, program_id, assessment_id, job_kind, risk_class, state, scope_version_id, validation_id, created_by)
		VALUES ($1, $2, $3, 'ai_task', 'ai', 'queued', $4, $5, $6)
	`, runningJobID, reg.ProgramID, d89Draft.ID, sv.ScopeVersionID, legacyValID, base.UserID); err != nil {
		t.Fatal(err)
	}
	if txRun, err := ownerPool.Begin(ctx); err != nil {
		t.Fatal(err)
	} else {
		if _, err := txRun.Exec(ctx, `
			UPDATE morningstar.jobs
			SET state = 'running', claim_epoch = 1, lease_owner = 'worker-1', lease_expires_at = now() + interval '5 minutes'
			WHERE id = $1
		`, runningJobID); err != nil {
			t.Fatal(err)
		}
		if _, err := txRun.Exec(ctx, `
			INSERT INTO morningstar.job_transitions
			(id, job_id, from_state, to_state, control_state, claim_epoch, actor_kind)
			VALUES ($1, $2, 'queued', 'running', 'none', 1, 'worker')
		`, ids.New(), runningJobID); err != nil {
			t.Fatal(err)
		}
		if err := txRun.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: d89Draft.ID, Action: "complete", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrAssessmentJobsRunning) {
		t.Fatalf("complete with running job = %v, want ErrAssessmentJobsRunning", err)
	}
	// Mark job succeeded -> complete would now be allowed, except if program is archived!
	if txDone, err := ownerPool.Begin(ctx); err != nil {
		t.Fatal(err)
	} else {
		if _, err := txDone.Exec(ctx, `
			UPDATE morningstar.jobs
			SET state = 'succeeded', lease_owner = NULL, lease_expires_at = NULL, finished_at = now()
			WHERE id = $1
		`, runningJobID); err != nil {
			t.Fatal(err)
		}
		if _, err := txDone.Exec(ctx, `
			INSERT INTO morningstar.job_transitions
			(id, job_id, from_state, to_state, control_state, claim_epoch, actor_kind)
			VALUES ($1, $2, 'running', 'succeeded', 'none', 1, 'worker')
		`, ids.New(), runningJobID); err != nil {
			t.Fatal(err)
		}
		if err := txDone.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ownerPool.Exec(ctx, `UPDATE morningstar.programs SET status = 'archived', archived_at = now() WHERE id = $1`, reg.ProgramID); err != nil {
		t.Fatal(err)
	}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: d89Draft.ID, Action: "complete", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrAssessmentProgramArchived) {
		t.Fatalf("complete on archived program = %v, want ErrAssessmentProgramArchived", err)
	}
	// Unarchive -> complete succeeds!
	if _, err := ownerPool.Exec(ctx, `UPDATE morningstar.programs SET status = 'active', archived_at = NULL WHERE id = $1`, reg.ProgramID); err != nil {
		t.Fatal(err)
	}
	if _, err := assSvc.Transition(ctx, human, assessment.TransitionInput{
		AssessmentID: d89Draft.ID, Action: "complete", RequestID: ids.New(),
	}); err != nil {
		t.Fatalf("complete after unarchive and no running jobs: %v", err)
	}
}
