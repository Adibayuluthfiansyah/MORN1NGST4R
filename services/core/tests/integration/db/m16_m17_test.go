package db_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/lab"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/program"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

type testPrincipal struct {
	userID    string
	sessionID string
	act       actor.Actor
}

func (p testPrincipal) UserID() string        { return p.userID }
func (p testPrincipal) SessionID() string     { return p.sessionID }
func (p testPrincipal) Actor() actor.Actor    { return p.act }
func (p testPrincipal) ValidCSRF(string) bool { return true }

type testReauth struct {
	mu     sync.Mutex
	grants map[string]inbound.ReauthUse
}

func (r *testReauth) Issue(id string, purpose identity.Purpose, subject map[string]any) {
	h, err := identity.SubjectHash(purpose, subject)
	if err != nil {
		panic(err)
	}
	r.mu.Lock()
	r.grants[id] = inbound.ReauthUse{GrantID: id, Purpose: purpose, SubjectHash: h}
	r.mu.Unlock()
}

func (r *testReauth) Consume(_ context.Context, _ inbound.Principal, use inbound.ReauthUse) error {
	if use.GrantID == "" {
		return inbound.ErrReauthRequired
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.grants[use.GrantID]
	if !ok || g.Purpose != use.Purpose || g.SubjectHash != use.SubjectHash {
		return inbound.ErrReauthInvalid
	}
	delete(r.grants, use.GrantID)
	return nil
}

type staticOwn struct{ snap outbound.OwnEndpointSnapshot }

func (s staticOwn) Snapshot(context.Context) (outbound.OwnEndpointSnapshot, error) {
	return s.snap, nil
}

func seedReauthGrantRow(t *testing.T, ownerPool *pgxpool.Pool, userID, sessionID, grantID string, purpose identity.Purpose, subject map[string]any) {
	t.Helper()
	h, err := identity.SubjectHash(purpose, subject)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.reauth_grants (id, user_id, session_id, purpose, subject_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5, now() + interval '110 seconds')
	`, grantID, userID, sessionID, string(purpose), h[:])
	if err != nil {
		t.Fatalf("seed reauth_grants: %v", err)
	}
}

func TestM16AndM17PostgreSQLProgramsPolicyAndLabLifecycle(t *testing.T) {
	c := pgtest.Get(t)
	c.Fresh(t)
	base := c.SeedBase(t)
	ownerPool := c.Owner(t)
	apiPool := c.Pool(t, persistence.RoleAPI, 6)

	// Seed a session row so reauth_grants FK is satisfied.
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
	aiAct, err := actor.New(actor.KindAI, "ai-planner")
	if err != nil {
		t.Fatal(err)
	}
	human := testPrincipal{userID: base.UserID, sessionID: sessionID, act: humanAct}
	aiPrincipal := testPrincipal{userID: base.UserID, sessionID: sessionID, act: aiAct}

	reauth := &testReauth{grants: map[string]inbound.ReauthUse{}}
	tx := persistence.NewTransactor(apiPool)
	auditSink, err := persistence.NewAuditSink(apiPool, fastPolicy, nil)
	if err != nil {
		t.Fatal(err)
	}
	progRepo := persistence.NewProgramRepo(apiPool)
	labRepo := persistence.NewLabRepo(apiPool)

	now := time.Now().UTC()
	clock := func() time.Time { return now }

	progSvc := program.New(program.Deps{
		Store:  progRepo,
		Tx:     tx,
		Reauth: reauth,
		Audit:  auditSink,
		NewID:  ids.New,
		Now:    clock,
	})

	// === M16: Program, rules, target, scope with refused exclusion, draft assessment, policy store ===
	regProg, err := progSvc.RegisterProgram(t.Context(), human, program.RegisterProgramInput{
		Name:         "M16 Test Program",
		ReferenceURL: "https://rules.example.test/v1",
		RulesText:    "Local lab rules v1",
		RequestID:    ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterProgram: %v", err)
	}

	target, err := progSvc.RegisterTarget(t.Context(), human, program.RegisterTargetInput{
		ProgramID: regProg.ProgramID,
		Kind:      "ip",
		Value:     "127.0.0.1",
		RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterTarget: %v", err)
	}

	// Publish scope version with one valid rule and one refused exclusion -> blocks readiness.
	svRes, err := progSvc.PublishScopeVersion(t.Context(), human, program.PublishScopeInput{
		ProgramID:      regProg.ProgramID,
		RulesVersionID: regProg.RulesVersionID,
		Rules: []program.RuleInput{
			{Kind: scope.KindIP, Exclude: false, Value: "127.0.0.1", Ports: "18080"},
			{Kind: scope.KindDomain, Exclude: true, Value: "bad..exclusion.test", Ports: "*"},
		},
		Reason:    "initial scope",
		RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("PublishScopeVersion: %v", err)
	}
	if svRes.RefusedExclusions != 1 {
		t.Fatalf("RefusedExclusions = %d, want 1", svRes.RefusedExclusions)
	}
	if err := progSvc.CheckAssessmentReadiness(t.Context(), regProg.ProgramID); !errors.Is(err, outbound.ErrRefusedExclusionsOpen) {
		t.Fatalf("CheckAssessmentReadiness = %v, want %v", err, outbound.ErrRefusedExclusionsOpen)
	}
	// Acknowledge the refused exclusion with reauth -> unblocks readiness!
	ackGrantID := ids.New()
	ackSub := map[string]any{"exclusionId": svRes.RefusedExclusionID}
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, ackGrantID, identity.PurposeExclusionAcknowledgement, ackSub)
	reauth.Issue(ackGrantID, identity.PurposeExclusionAcknowledgement, ackSub)
	var targetSetHash [32]byte
	targetSetHash[0] = 0xab
	if err := progSvc.AcknowledgeRefusedExclusion(t.Context(), human, svRes.RefusedExclusionID, targetSetHash, ackGrantID, ids.New()); err != nil {
		t.Fatalf("AcknowledgeRefusedExclusion: %v", err)
	}
	if err := progSvc.CheckAssessmentReadiness(t.Context(), regProg.ProgramID); err != nil {
		t.Fatalf("CheckAssessmentReadiness after ack = %v, want nil", err)
	}

	assess, err := progSvc.CreateDraftAssessment(t.Context(), human, program.CreateDraftAssessmentInput{
		ProgramID: regProg.ProgramID,
		Name:      "Draft Lab Assessment",
		TargetIDs: []string{target.ID},
		RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("CreateDraftAssessment: %v", err)
	}

	// Policy store: AI actor refused; below /24 refused; tightening allowed; widening needs reauth.
	if _, err := progSvc.UpdatePolicySetting(t.Context(), aiPrincipal, program.UpdatePolicyInput{
		SettingKey: "cidr_minimum_v4", ValueJSON: []byte("28"), Reason: "ai attempt",
	}); !errors.Is(err, outbound.ErrActorForbidden) {
		t.Fatalf("AI UpdatePolicySetting = %v, want ErrActorForbidden", err)
	}
	if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
		SettingKey: "cidr_minimum_v4", ValueJSON: []byte("16"), Reason: "below floor",
	}); !errors.Is(err, scope.ErrInvalidMinimum) {
		t.Fatalf("below floor UpdatePolicySetting = %v, want ErrInvalidMinimum", err)
	}
	if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
		SettingKey: "cidr_minimum_v4", ValueJSON: []byte("28"), Reason: "tighten floor",
	}); err != nil {
		t.Fatalf("tighten cidr_minimum_v4: %v", err)
	}
	if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
		SettingKey: "cidr_minimum_v4", ValueJSON: []byte("24"), Reason: "widen without reauth",
	}); !errors.Is(err, inbound.ErrReauthRequired) {
		t.Fatalf("widening without reauth = %v, want ErrReauthRequired", err)
	}
	widenGrantID := ids.New()
	widenSub := map[string]any{"settingKey": "cidr_minimum_v4", "versionNo": 2}
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, widenGrantID, identity.PurposePolicyWidening, widenSub)
	reauth.Issue(widenGrantID, identity.PurposePolicyWidening, widenSub)
	if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
		SettingKey: "cidr_minimum_v4", ValueJSON: []byte("24"), Reason: "widen with reauth", ReauthGrantID: widenGrantID,
	}); err != nil {
		t.Fatalf("widening with reauth: %v", err)
	}

	// TD-M2-02: Approval ceilings from policy store enforced by domain/approval.
	apprGrantID := ids.New()
	apprSub := map[string]any{"settingKey": "approval_defaults", "versionNo": 1}
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, apprGrantID, identity.PurposePolicyWidening, apprSub)
	reauth.Issue(apprGrantID, identity.PurposePolicyWidening, apprSub)
	if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
		SettingKey: "approval_defaults", ValueJSON: []byte(`{"lowImpactMaxUses":3,"lowImpactMaxLifetimeSec":3600,"intrusiveMaxLifetimeSec":600}`),
		Reason: "set approval ceilings", ReauthGrantID: apprGrantID,
	}); err != nil {
		t.Fatalf("set approval_defaults: %v", err)
	}
	ceilLow, err := progSvc.ApprovalCeilings(t.Context(), operation.ClassLowImpact)
	if err != nil || ceilLow.MaxUses != 3 || ceilLow.MaxLifetime != time.Hour {
		t.Fatalf("ApprovalCeilings(low) = (%+v, %v), want MaxUses=3 MaxLifetime=1h", ceilLow, err)
	}
	lowOp, err := operation.New(operation.Spec{
		AssessmentID: assess.ID, ToolKey: "nuclei", Kind: "low",
		Category: operation.CategorySafeReplay, Target: "app.example.com", Port: 443,
		Params: map[string]string{"mode": "safe"}, Destinations: []string{"app.example.com:443"},
		Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10}, ManifestDigest: [32]byte{7},
	})
	if err != nil {
		t.Fatalf("operation.New(low): %v", err)
	}
	apprBind := approval.Binding{ScopeVersionID: svRes.ScopeVersionID, ValidationID: base.ValidationID, PolicySnapshot: [32]byte{1}}
	// Historical approval granted under earlier looser ceilings (5 uses / 24h) stays readable/usable.
	histReq, err := approval.Request(ids.New(), lowOp, human.Actor(), apprBind, now.Add(-time.Minute))
	if err != nil {
		t.Fatalf("approval.Request(historical): %v", err)
	}
	histAppr, err := histReq.Approve(human.Actor(), approval.Terms{ExpiresAt: now.Add(24 * time.Hour), MaxUses: 5, MaxAttempts: 3}, now, approval.Ceilings{MaxUses: 5, MaxLifetime: 24 * time.Hour})
	if err != nil {
		t.Fatalf("Approve(historical): %v", err)
	}
	if err := histAppr.CheckUsable(lowOp, apprBind, now.Add(time.Second)); err != nil {
		t.Fatalf("historical approval CheckUsable after policy tightening: %v", err)
	}
	// New approvals MUST pass the policy store ceilings into Approval.Approve.
	pendingAppr, err := approval.Request(ids.New(), lowOp, human.Actor(), apprBind, now)
	if err != nil {
		t.Fatalf("approval.Request(pending): %v", err)
	}
	if _, err := pendingAppr.Approve(human.Actor(), approval.Terms{MaxUses: 2, MaxAttempts: 1, ExpiresAt: now.Add(30 * time.Minute)}, now, approval.Ceilings{}); !errors.Is(err, approval.ErrBadTerms) {
		t.Fatalf("Approve(empty ceilings) = %v, want ErrBadTerms", err)
	}
	if _, err := pendingAppr.Approve(human.Actor(), approval.Terms{MaxUses: 4, MaxAttempts: 1, ExpiresAt: now.Add(30 * time.Minute)}, now, ceilLow); !errors.Is(err, approval.ErrBadTerms) {
		t.Fatalf("Approve(uses > policy ceiling) = %v, want ErrBadTerms", err)
	}
	if _, err := pendingAppr.Approve(human.Actor(), approval.Terms{MaxUses: 2, MaxAttempts: 1, ExpiresAt: now.Add(2 * time.Hour)}, now, ceilLow); !errors.Is(err, approval.ErrBadTerms) {
		t.Fatalf("Approve(lifetime > policy ceiling) = %v, want ErrBadTerms", err)
	}
	if got, err := pendingAppr.Approve(human.Actor(), approval.Terms{MaxUses: 3, MaxAttempts: 1, ExpiresAt: now.Add(time.Hour)}, now, ceilLow); err != nil || got.Status() != approval.StatusApproved {
		t.Fatalf("Approve(within policy ceiling) = (%v, %v), want StatusApproved", got.Status(), err)
	}

	// TD-M2-03 Part A: Per-program passive source enablement + TD-M2-06 EvaluatorPolicyState + D-90 snapshot change.
	stateBefore, err := progSvc.EvaluatorPolicyState(t.Context(), regProg.ProgramID)
	if err != nil || stateBefore.ScopeVersionID != svRes.ScopeVersionID || stateBefore.IntrusiveEnabled {
		t.Fatalf("EvaluatorPolicyState before = (%+v, %v)", stateBefore, err)
	}
	if err := progSvc.CheckPassiveSourcesEnabled(t.Context(), regProg.ProgramID, []string{"crtsh.test"}); !errors.Is(err, outbound.ErrPassiveSourceNotEnabled) {
		t.Fatalf("CheckPassiveSourcesEnabled before enable = %v, want ErrPassiveSourceNotEnabled", err)
	}
	riskGrantID := ids.New()
	riskSub := map[string]any{"settingKey": "risk_overrides", "versionNo": 1}
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, riskGrantID, identity.PurposePolicyWidening, riskSub)
	reauth.Issue(riskGrantID, identity.PurposePolicyWidening, riskSub)
	for _, invalid := range []string{`" "`, `"*.example.test"`, `"source.example.test:0"`, `"https://source.example.test"`} {
		if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
			SettingKey: "risk_overrides", ValueJSON: []byte(`{"passiveSources":{"` + regProg.ProgramID + `":[` + invalid + `]}}`),
			Reason: "reject malformed passive destination", ReauthGrantID: riskGrantID,
		}); !errors.Is(err, outbound.ErrPolicyInvalid) {
			t.Fatalf("set malformed passive source %s = %v, want ErrPolicyInvalid", invalid, err)
		}
	}
	if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
		SettingKey: "risk_overrides", ValueJSON: []byte(`{"PassiveSources":{"` + regProg.ProgramID + `":["source.example.test"]}}`),
		Reason: "reject noncanonical passive-source keys", ReauthGrantID: riskGrantID,
	}); !errors.Is(err, outbound.ErrPolicyInvalid) {
		t.Fatalf("set noncanonical passive source key = %v, want ErrPolicyInvalid", err)
	}
	if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
		SettingKey: "risk_overrides",
		ValueJSON:  []byte(`{"intrusiveEnabled":true,"passiveSources":{"` + regProg.ProgramID + `":["crtsh.test","provider.example.test:443"]}}`),
		Reason:     "enable passive source", ReauthGrantID: riskGrantID,
	}); err != nil {
		t.Fatalf("set risk_overrides: %v", err)
	}
	if err := progSvc.CheckPassiveSourcesEnabled(t.Context(), regProg.ProgramID, []string{"crtsh.test"}); err != nil {
		t.Fatalf("CheckPassiveSourcesEnabled(enabled) = %v, want nil", err)
	}
	if err := progSvc.CheckPassiveSourcesEnabled(t.Context(), regProg.ProgramID, []string{"crtsh.test", "undeclared.test"}); !errors.Is(err, outbound.ErrPassiveSourceNotEnabled) {
		t.Fatalf("CheckPassiveSourcesEnabled(undeclared) = %v, want ErrPassiveSourceNotEnabled", err)
	}
	if err := progSvc.CheckPassiveSourcesEnabled(t.Context(), base.ProgramID, []string{"crtsh.test"}); !errors.Is(err, outbound.ErrPassiveSourceNotEnabled) {
		t.Fatalf("CheckPassiveSourcesEnabled(other program) = %v, want ErrPassiveSourceNotEnabled", err)
	}
	if err := progSvc.CheckPassiveSourcesEnabled(t.Context(), regProg.ProgramID, []string{"provider.example.test:443"}); err != nil {
		t.Fatalf("CheckPassiveSourcesEnabled(exact port) = %v", err)
	}
	for _, mismatch := range []string{"", "provider.example.test", "provider.example.test:8443"} {
		if err := progSvc.CheckPassiveSourcesEnabled(t.Context(), regProg.ProgramID, []string{mismatch}); !errors.Is(err, outbound.ErrPassiveSourceNotEnabled) {
			t.Fatalf("CheckPassiveSourcesEnabled(%q) = %v, want ErrPassiveSourceNotEnabled", mismatch, err)
		}
	}
	stateAfter, err := progSvc.EvaluatorPolicyState(t.Context(), regProg.ProgramID)
	if err != nil || !stateAfter.IntrusiveEnabled || stateAfter.PolicySnapshot == stateBefore.PolicySnapshot {
		t.Fatalf("EvaluatorPolicyState after = (%+v, %v), want IntrusiveEnabled=true and changed PolicySnapshot", stateAfter, err)
	}
	// D-90: verify base seeded target_validation was marked stale on policy change.
	var valStatus string
	if err := ownerPool.QueryRow(t.Context(), `SELECT status FROM morningstar.target_validations WHERE id = $1`, base.ValidationID).Scan(&valStatus); err != nil {
		t.Fatalf("read validation status: %v", err)
	}
	if valStatus != "stale" {
		t.Fatalf("D-90 validation status after policy change = %q, want stale", valStatus)
	}

	// === M17: Lab registration, shared AddressPolicy (D-89), live LabAuthorizer, revoke & expiry ===
	sharedPolicy := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  staticOwn{snap: outbound.OwnEndpointSnapshot{Complete: true}},
		LabAuthorizer: labRepo,
		LocalInterfaceAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})

	var revokedAssessments []string
	var failOnRevokeOnce bool
	labSvc := lab.New(lab.Deps{
		Store:         labRepo,
		Tx:            tx,
		Reauth:        reauth,
		Audit:         auditSink,
		AddressPolicy: sharedPolicy,
		OnRevoke: func(_ context.Context, assessmentID, _ string) error {
			if failOnRevokeOnce {
				failOnRevokeOnce = false
				return errors.New("transient egress revoke failure")
			}
			revokedAssessments = append(revokedAssessments, assessmentID)
			return nil
		},
		NewID: ids.New,
		Now:   clock,
	})

	// 1. Forbidden classes refused (D-72 metadata, link-local, multicast).
	for _, forbidden := range []string{"169.254.169.254/32", "168.63.129.16/32", "169.254.1.0/24", "224.0.0.0/24"} {
		if _, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
			ProgramID: regProg.ProgramID, AssessmentID: assess.ID, TargetID: target.ID,
			Kind: "address", Ranges: []netip.Prefix{netip.MustParsePrefix(forbidden)},
			AllowedPorts: []uint16{80}, ScopeVersionID: svRes.ScopeVersionID, ExpiresAt: now.Add(time.Hour),
		}); !errors.Is(err, outbound.ErrLabForbiddenClass) {
			t.Fatalf("RegisterLab(%s) = %v, want ErrLabForbiddenClass", forbidden, err)
		}
	}
	// 2. CIDR below /24 refused.
	if _, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, TargetID: target.ID,
		Kind: "cidr", Ranges: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")},
		ScopeVersionID: svRes.ScopeVersionID, ExpiresAt: now.Add(time.Hour),
	}); !errors.Is(err, scope.ErrPrefixTooShort) {
		t.Fatalf("RegisterLab(/16) = %v, want ErrPrefixTooShort", err)
	}
	// 3. Loopback without explicit ports refused.
	if _, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, TargetID: target.ID,
		Kind: "address", Ranges: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		ScopeVersionID: svRes.ScopeVersionID, ExpiresAt: now.Add(time.Hour),
	}); !errors.Is(err, outbound.ErrLabPortsRequired) {
		t.Fatalf("RegisterLab(loopback no ports) = %v, want ErrLabPortsRequired", err)
	}

	// 4. Valid loopback lab registration with reauth grant succeeds and authorizes initial target via live PostgreSQL.
	labGrantID := ids.New()
	labSub := map[string]any{"programId": regProg.ProgramID, "assessmentId": assess.ID, "targetId": target.ID}
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, labGrantID, identity.PurposeLabRegistration, labSub)
	reauth.Issue(labGrantID, identity.PurposeLabRegistration, labSub)

	labRec, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, TargetID: target.ID,
		Kind: "address", Ranges: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowedPorts: []uint16{18080}, ScopeVersionID: svRes.ScopeVersionID,
		ExpiresAt: now.Add(time.Hour), ReauthGrantID: labGrantID, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterLab valid: %v", err)
	}

	// Positive: initial target 127.0.0.1:18080 allowed via live PostgreSQL LabRepo.
	dec, err := sharedPolicy.Evaluate(t.Context(), outbound.AddressCheckRequest{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, Origin: outbound.OriginInitialTarget,
		Addr: netip.MustParseAddr("127.0.0.1"), Port: 18080, WasLiteralIP: true, Now: now,
	})
	if err != nil || !dec.Allowed || dec.Reason != outbound.AllowLabExemption || dec.LabGrantID != labRec.ID {
		t.Fatalf("live PostgreSQL lab allow = (%+v, %v), want AllowLabExemption", dec, err)
	}
	// Negative: public hostname resolving into lab range does NOT inherit it.
	dec, _ = sharedPolicy.Evaluate(t.Context(), outbound.AddressCheckRequest{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, Origin: outbound.OriginInitialTarget,
		CanonicalHost: "public.example.test", Addr: netip.MustParseAddr("127.0.0.1"), Port: 18080, WasLiteralIP: false, Now: now,
	})
	if dec.Allowed {
		t.Fatalf("public hostname inherited IP lab grant: %+v", dec)
	}

	// 5. RevokeLab immediately revokes DB row, fires OnRevoke, and denies subsequent evaluations.
	if err := labSvc.RevokeLab(t.Context(), human, labRec.ID, "assessment_paused", ids.New()); err != nil {
		t.Fatalf("RevokeLab: %v", err)
	}
	if len(revokedAssessments) != 1 || revokedAssessments[0] != assess.ID {
		t.Fatalf("OnRevoke = %v, want [%s]", revokedAssessments, assess.ID)
	}
	dec, _ = sharedPolicy.Evaluate(t.Context(), outbound.AddressCheckRequest{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, Origin: outbound.OriginInitialTarget,
		Addr: netip.MustParseAddr("127.0.0.1"), Port: 18080, WasLiteralIP: true, Now: now,
	})
	if dec.Allowed {
		t.Fatalf("revoked lab still allowed: %+v", dec)
	}

	// 6. Expiry: register short-lived lab, advance clock, ExpireDueLabs marks expired and fires OnRevoke.
	labGrantID2 := ids.New()
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, labGrantID2, identity.PurposeLabRegistration, labSub)
	reauth.Issue(labGrantID2, identity.PurposeLabRegistration, labSub)
	if _, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, TargetID: target.ID,
		Kind: "address", Ranges: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowedPorts: []uint16{18080}, ScopeVersionID: svRes.ScopeVersionID,
		ExpiresAt: now.Add(time.Minute), ReauthGrantID: labGrantID2, RequestID: ids.New(),
	}); err != nil {
		t.Fatalf("RegisterLab #2: %v", err)
	}
	now = now.Add(2 * time.Minute)
	failOnRevokeOnce = true
	expired, err := labSvc.ExpireDueLabs(t.Context())
	if err == nil || expired != 1 {
		t.Fatalf("ExpireDueLabs with transient OnRevoke error = (%d, %v), want (1, retryable error)", expired, err)
	}
	// Verify lab.expired audit row was persisted despite post-commit OnRevoke failure.
	var expiredAudits int
	if err := ownerPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.audit_events WHERE action = 'lab.expired' AND assessment_id = $1`, assess.ID).Scan(&expiredAudits); err != nil || expiredAudits != 1 {
		t.Fatalf("lab.expired audit count = (%d, %v), want 1", expiredAudits, err)
	}
	// Simulate a job left active on an inactive-lab assessment after restart -> ReconcileInvalidations recovers it!
	baseTarget, err := progSvc.RegisterTarget(t.Context(), human, program.RegisterTargetInput{
		ProgramID: base.ProgramID, Kind: "ip", Value: "127.0.0.1", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterTarget(base): %v", err)
	}
	baseLabGrantID := ids.New()
	baseLabSub := map[string]any{"programId": base.ProgramID, "assessmentId": base.AssessmentID, "targetId": baseTarget.ID}
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, baseLabGrantID, identity.PurposeLabRegistration, baseLabSub)
	reauth.Issue(baseLabGrantID, identity.PurposeLabRegistration, baseLabSub)
	baseLab, err := labSvc.RegisterLab(t.Context(), human, lab.RegisterLabInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, TargetID: baseTarget.ID,
		Kind: "address", Ranges: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowedPorts: []uint16{18080}, ScopeVersionID: base.ScopeID,
		ExpiresAt: now.Add(time.Hour), ReauthGrantID: baseLabGrantID, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RegisterLab(base): %v", err)
	}
	reconcileJob := c.SeedJob(t, base, c.SeedApproval(t, base, pgtest.ApprovalSpec{}), "passive", 1)
	failOnRevokeOnce = true
	if err := labSvc.RevokeLab(t.Context(), human, baseLab.ID, "base_revoked", ids.New()); err == nil {
		t.Fatal("RevokeLab(base) did not surface the failed egress notification")
	}
	var ctrlState string
	if err := ownerPool.QueryRow(t.Context(), `SELECT control_state FROM morningstar.jobs WHERE id = $1`, reconcileJob).Scan(&ctrlState); err != nil || ctrlState != "stop_requested" {
		t.Fatalf("job control_state after RevokeLab = (%q, %v), want stop_requested", ctrlState, err)
	}
	notifications := len(revokedAssessments)
	reconciled, err := labSvc.ReconcileInvalidations(t.Context())
	if err != nil || reconciled != 1 {
		t.Fatalf("ReconcileInvalidations = (%d, %v), want (1, nil)", reconciled, err)
	}
	if len(revokedAssessments) != notifications+1 || revokedAssessments[notifications] != base.AssessmentID {
		t.Fatalf("reconciliation did not replay egress notification: %v", revokedAssessments)
	}
	dec, _ = sharedPolicy.Evaluate(t.Context(), outbound.AddressCheckRequest{
		ProgramID: regProg.ProgramID, AssessmentID: assess.ID, Origin: outbound.OriginInitialTarget,
		Addr: netip.MustParseAddr("127.0.0.1"), Port: 18080, WasLiteralIP: true, Now: now,
	})
	if dec.Allowed {
		t.Fatalf("expired lab still allowed: %+v", dec)
	}
}
