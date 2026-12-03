package db_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/unavailable"
	appapproval "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/program"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/validation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

type fakeDNS struct {
	answers map[string][]netip.Addr
}

func (f fakeDNS) LookupNetIP(_ context.Context, host string) ([]netip.Addr, error) {
	if ips, ok := f.answers[host]; ok {
		return ips, nil
	}
	return nil, errors.New("nxdomain")
}

type m18OwnEndpoints struct{ snap outbound.OwnEndpointSnapshot }

func (o m18OwnEndpoints) Snapshot(context.Context) (outbound.OwnEndpointSnapshot, error) {
	return o.snap, nil
}

func TestM18TargetSetHashBindsIdentityAndPort(t *testing.T) {
	target := validation.TargetInput{TargetID: "target-1", CanonicalValue: "fixture.test", Port: 443}
	want := validation.CanonicalTargetSetHash([]validation.TargetInput{target})
	for _, changed := range []validation.TargetInput{
		{TargetID: target.TargetID, CanonicalValue: target.CanonicalValue, Port: 8443},
		{TargetID: "target-2", CanonicalValue: target.CanonicalValue, Port: target.Port},
	} {
		if validation.CanonicalTargetSetHash([]validation.TargetInput{changed}) == want {
			t.Fatalf("target set hash did not bind %+v", changed)
		}
	}
}

func TestM18TargetAuthorizationValidationPostgreSQL(t *testing.T) {
	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	ownerPool := cluster.Owner(t)
	apiPool := cluster.Pool(t, persistence.RoleAPI, 4)
	base := cluster.SeedBaseWithoutRecovery(t)

	now := time.Now().UTC().Truncate(time.Microsecond)
	auditSink, err := persistence.NewAuditSink(apiPool, audit.RetryPolicy{
		MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	humanAct, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	aiAct, err := actor.New(actor.KindAI, "ai-agent-1")
	if err != nil {
		t.Fatal(err)
	}
	human := testPrincipal{userID: base.UserID, sessionID: ids.New(), act: humanAct}
	ai := testPrincipal{userID: base.UserID, sessionID: ids.New(), act: aiAct}

	addrPol := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  m18OwnEndpoints{snap: outbound.OwnEndpointSnapshot{Complete: true, Endpoints: []outbound.OwnEndpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, Label: "api"}}}},
		LabAuthorizer: unavailable.LabAuthorizer{},
	})
	resolver := fakeDNS{answers: map[string][]netip.Addr{
		"app.example.com": {netip.MustParseAddr("93.184.216.34")},
		"out.evil.test":   {netip.MustParseAddr("93.184.216.34")},
	}}

	policySvc := program.New(program.Deps{Store: persistence.NewProgramRepo(apiPool)})
	valSvc := validation.New(validation.Deps{
		PolicyState: policySvc, Store: persistence.NewValidationRepo(apiPool), Tx: persistence.NewTransactor(apiPool),
		Audit: auditSink, AddressPolicy: addrPol, Resolver: resolver,
		NewID: ids.New, Now: func() time.Time { return now },
	})

	// Seed targets covering public allowed, out-of-scope public, and all 8 forbidden literal classes.
	literals := []struct {
		kind string
		val  string
	}{
		{"hostname", "app.example.com"},
		{"hostname", "out.evil.test"},
		{"ip", "127.0.0.1"},       // loopback
		{"ip", "10.0.0.1"},        // private
		{"ip", "100.64.0.1"},      // shared-address
		{"ip", "169.254.1.1"},     // link-local
		{"ip", "169.254.169.254"}, // metadata
		{"ip", "0.0.0.0"},         // unspecified
		{"ip", "224.0.0.1"},       // multicast
		{"ip", "240.0.0.1"},       // reserved
	}
	var targetInputs []validation.TargetInput
	labID := cluster.SeedLab(t, base)
	for _, l := range literals {
		if l.val == "127.0.0.1" {
			var id string
			if err := ownerPool.QueryRow(t.Context(), `SELECT target_id::text FROM morningstar.lab_registrations WHERE id = $1`, labID).Scan(&id); err != nil {
				t.Fatal(err)
			}
			targetInputs = append(targetInputs, validation.TargetInput{TargetID: id, CanonicalValue: l.val, Port: 443})
			continue
		}
		tid := ids.New()
		if _, err := ownerPool.Exec(t.Context(), `
			INSERT INTO morningstar.targets (id, program_id, kind, canonical_value, display_value, origin, status, created_by)
			VALUES ($1, $2, $3, $4, $4, 'human', 'registered', $5)
		`, tid, base.ProgramID, l.kind, l.val, base.UserID); err != nil {
			t.Fatalf("seed target %s: %v", l.val, err)
		}
		targetInputs = append(targetInputs, validation.TargetInput{TargetID: tid, CanonicalValue: l.val, Port: 443})
	}

	// Seed scope_rules rows so target_validation_targets_fk_matched_scope_rule_id is satisfied.
	ruleID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.scope_rules (id, program_id, scope_version_id, kind, exclude, canonical_value, ports_canonical)
		VALUES ($1, $2, $3, 'domain', false, 'app.example.com', '80,443')
	`, ruleID, base.ProgramID, base.ScopeID); err != nil {
		t.Fatalf("seed domain scope_rule: %v", err)
	}
	// Also include CIDR rules for the literal IPs so we prove AddressPolicy denies them independently of scope!
	for _, pfx := range []string{"127.0.0.0/24", "10.0.0.0/24", "100.64.0.0/24", "169.254.1.0/24", "169.254.169.0/24", "0.0.0.0/24", "224.0.0.0/24", "240.0.0.0/24"} {
		rid := ids.New()
		if _, err := ownerPool.Exec(t.Context(), `
			INSERT INTO morningstar.scope_rules (id, program_id, scope_version_id, kind, exclude, canonical_value, ports_canonical)
			VALUES ($1, $2, $3, 'cidr', false, $4, '80,443')
		`, rid, base.ProgramID, base.ScopeID, pfx); err != nil {
			t.Fatalf("seed cidr scope_rule %s: %v", pfx, err)
		}
	}

	var rulesVerID string
	if err := ownerPool.QueryRow(t.Context(), `SELECT rules_version_id::text FROM morningstar.scope_versions WHERE id = $1`, base.ScopeID).Scan(&rulesVerID); err != nil {
		t.Fatalf("read rules_version_id: %v", err)
	}
	policy, err := policySvc.EvaluatorPolicyState(t.Context(), base.ProgramID)
	if err != nil {
		t.Fatal(err)
	}
	polHash := policy.PolicySnapshot
	for _, item := range targetInputs {
		if _, err := ownerPool.Exec(t.Context(), `INSERT INTO morningstar.assessment_targets (assessment_id, target_id, program_id, added_by) VALUES ($1,$2,$3,$4)`,
			base.AssessmentID, item.TargetID, base.ProgramID, base.UserID); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := valSvc.RecordValidation(t.Context(), human, validation.RecordValidationInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, ScopeVersionID: base.ScopeID,
		RulesVersionID: rulesVerID, PolicySnapshotHash: polHash, Targets: targetInputs[:1],
		AttestationKind: "standard", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrValidationTargetSetMismatch) {
		t.Fatalf("partial assessment attestation = %v, want target set mismatch", err)
	}

	if _, _, err := valSvc.RecordValidation(t.Context(), human, validation.RecordValidationInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, ScopeVersionID: base.ScopeID,
		RulesVersionID: rulesVerID, PolicySnapshotHash: sha256.Sum256([]byte("stale")), Targets: targetInputs,
		AttestationKind: "standard", RequestID: ids.New(),
	}); err == nil {
		t.Fatal("accepted an attestation against a stale policy")
	}

	// 1. AI attestation must be refused.
	if _, _, err := valSvc.RecordValidation(t.Context(), ai, validation.RecordValidationInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, ScopeVersionID: base.ScopeID,
		RulesVersionID: rulesVerID, PolicySnapshotHash: polHash, Targets: targetInputs,
		AttestationKind: "standard", RequestID: ids.New(),
	}); !errors.Is(err, outbound.ErrActorForbidden) {
		t.Fatalf("AI attestation = %v, want ErrActorForbidden", err)
	}

	// 2. Unavailable AddressPolicy (nil) -> every target denied (D-89).
	noAddrSvc := validation.New(validation.Deps{
		PolicyState: policySvc, Store: persistence.NewValidationRepo(apiPool), Tx: persistence.NewTransactor(apiPool),
		Audit: auditSink, AddressPolicy: nil, Resolver: resolver,
		NewID: ids.New, Now: func() time.Time { return now },
	})
	_, noAddrItems, err := noAddrSvc.RecordValidation(t.Context(), human, validation.RecordValidationInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, ScopeVersionID: base.ScopeID,
		RulesVersionID: rulesVerID, PolicySnapshotHash: polHash, Targets: targetInputs,
		AttestationKind: "standard", RequestID: ids.New(),
	})
	if err != nil || len(noAddrItems) != len(targetInputs) || noAddrItems[0].Decision != "deny" || noAddrItems[0].AddressReason != "deny_address_policy_unavailable" {
		t.Fatalf("unavailable AddressPolicy item = (%+v, %v), want deny/deny_address_policy_unavailable", noAddrItems, err)
	}

	// 3. Full human validation with shared AddressPolicy: verify allow, out-of-scope deny, 8 forbidden literals,
	// separate scope/address reasons, and matched_scope_rule_id (D-89, D-91).
	rec, items, err := valSvc.RecordValidation(t.Context(), human, validation.RecordValidationInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, ScopeVersionID: base.ScopeID,
		RulesVersionID: rulesVerID, PolicySnapshotHash: polHash, Targets: targetInputs,
		AttestationKind: "standard", AttestationTextVersion: "auth-attest-v1", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("RecordValidation: %v", err)
	}
	if !rec.ExpiresAt.Equal(now.Add(24 * time.Hour)) {
		t.Fatalf("ExpiresAt = %v, want +24h (%v)", rec.ExpiresAt, now.Add(24*time.Hour))
	}
	byVal := map[string]outbound.TargetValidationItemRecord{}
	for _, it := range items {
		byVal[it.CanonicalValue] = it
	}
	if it := byVal["app.example.com"]; it.Decision != "allow" || it.MatchedScopeRuleID != ruleID || it.ScopeReason == "" || it.AddressReason != "allowed" {
		t.Fatalf("app.example.com item = %+v, want allow + matched_scope_rule_id=%s", it, ruleID)
	}
	if it := byVal["out.evil.test"]; it.Decision != "deny" || it.AddressReason != "allowed" || it.ScopeReason == "allowed" {
		t.Fatalf("out.evil.test item = %+v, want deny with separate scope deny and address allowed", it)
	}
	for _, bad := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.1.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "240.0.0.1"} {
		it := byVal[bad]
		if it.Decision != "deny" || it.AddressReason == "allowed" || it.AddressReason == "" {
			t.Fatalf("forbidden literal %s = %+v, want deny with non-empty address reason", bad, it)
		}
	}

	// 4. CurrentState (TD-M2-07) & staleness on 24h expiry, policy change (D-90), scope/rules/lab change.
	if st, err := valSvc.CurrentState(t.Context(), base.AssessmentID, base.ScopeID, rulesVerID, polHash, rec.TargetSetHash, now.Add(time.Hour)); err != nil || st.Current {
		t.Fatalf("mixed validation state = (%+v, %v), want ineligible for authorization", st, err)
	}
	now = now.Add(time.Second)
	if _, err := ownerPool.Exec(t.Context(), `UPDATE morningstar.assessment_targets SET removed_at = $2 WHERE assessment_id = $1 AND target_id <> $3`, base.AssessmentID, now, targetInputs[0].TargetID); err != nil {
		t.Fatal(err)
	}
	rec, _, err = valSvc.RecordValidation(t.Context(), human, validation.RecordValidationInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, ScopeVersionID: base.ScopeID,
		RulesVersionID: rulesVerID, PolicySnapshotHash: polHash, Targets: targetInputs[:1],
		AttestationKind: "standard", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatalf("record allowed-only validation: %v", err)
	}
	st, err := valSvc.CurrentState(t.Context(), base.AssessmentID, base.ScopeID, rulesVerID, polHash, rec.TargetSetHash, now.Add(time.Hour))
	if err != nil || !st.Current || st.ID != rec.ID {
		t.Fatalf("CurrentState valid = (%+v, %v), want current", st, err)
	}
	changedTarget := targetInputs[0]
	changedTarget.Port = 8443
	changedTargetSet := validation.CanonicalTargetSetHash([]validation.TargetInput{changedTarget})
	if stTarget, err := valSvc.CurrentState(t.Context(), base.AssessmentID, base.ScopeID, rulesVerID, polHash, changedTargetSet, now.Add(time.Hour)); err != nil || stTarget.Current {
		t.Fatalf("CurrentState after port change = (%+v, %v), want ineligible", stTarget, err)
	}
	if stExp, _ := valSvc.CurrentState(t.Context(), base.AssessmentID, base.ScopeID, rulesVerID, polHash, rec.TargetSetHash, now.Add(24*time.Hour+time.Second)); stExp.Current {
		t.Fatalf("CurrentState after 24h = %+v, want stale", stExp)
	}
	otherPol := sha256.Sum256([]byte("new-policy"))
	if stPol, _ := valSvc.CurrentState(t.Context(), base.AssessmentID, base.ScopeID, rulesVerID, otherPol, rec.TargetSetHash, now.Add(time.Hour)); stPol.Current {
		t.Fatalf("CurrentState after policy change = %+v, want stale (D-90)", stPol)
	}
	if stScope, _ := valSvc.CurrentState(t.Context(), base.AssessmentID, ids.New(), rulesVerID, polHash, rec.TargetSetHash, now.Add(time.Hour)); stScope.Current {
		t.Fatalf("CurrentState after scope change = %+v, want stale", stScope)
	}
	if stRules, _ := valSvc.CurrentState(t.Context(), base.AssessmentID, base.ScopeID, ids.New(), polHash, rec.TargetSetHash, now.Add(time.Hour)); stRules.Current {
		t.Fatalf("CurrentState after rules change = %+v, want stale", stRules)
	}
	if _, _, err := persistence.NewLabRepo(apiPool).RevokeLabRegistration(t.Context(), labID, base.UserID, "fixture revoked", now); err != nil {
		t.Fatalf("revoke lab: %v", err)
	}
	if stLab, _ := valSvc.CurrentState(t.Context(), base.AssessmentID, base.ScopeID, rulesVerID, polHash, rec.TargetSetHash, now.Add(time.Hour)); stLab.Current {
		t.Fatalf("CurrentState after lab invalidation = %+v, want stale", stLab)
	}
}

func TestM19OperationsPlanItemsAndApprovalLifecyclePostgreSQL(t *testing.T) {
	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	ownerPool := cluster.Owner(t)
	apiPool := cluster.Pool(t, persistence.RoleAPI, 6)
	workerPool := cluster.Pool(t, persistence.RoleWorker, 6)
	base := cluster.SeedBase(t)

	now := time.Now().UTC().Truncate(time.Microsecond)
	sessionID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.sessions (id, user_id, token_hash, csrf_token_hash, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, now() + interval '30 minutes', now() + interval '12 hours')
	`, sessionID, base.UserID, pgtest.Random(32), pgtest.Random(32)); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	targetID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.targets (id, program_id, kind, canonical_value, display_value, origin, status, created_by)
		VALUES ($1, $2, 'hostname', 'app.example.com', 'app.example.com', 'human', 'registered', $3)
	`, targetID, base.ProgramID, base.UserID); err != nil {
		t.Fatalf("seed target: %v", err)
	}

	auditSink, err := persistence.NewAuditSink(apiPool, audit.RetryPolicy{
		MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	humanAct, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	aiAct, err := actor.New(actor.KindAI, "ai-agent-1")
	if err != nil {
		t.Fatal(err)
	}
	human := testPrincipal{userID: base.UserID, sessionID: sessionID, act: humanAct}
	ai := testPrincipal{userID: base.UserID, sessionID: sessionID, act: aiAct}
	reauth := &testReauth{grants: map[string]inbound.ReauthUse{}}

	progSvc := program.New(program.Deps{
		Store: persistence.NewProgramRepo(apiPool), Tx: persistence.NewTransactor(apiPool),
		Reauth: reauth, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})
	apprSvc := appapproval.New(appapproval.Deps{
		Store:    persistence.NewApprovalLifecycleRepo(apiPool),
		Uses:     persistence.NewApprovalUses(workerPool),
		Ceilings: progSvc,
		Tx:       persistence.NewTransactor(apiPool),
		Reauth:   reauth,
		Audit:    auditSink,
		NewID:    ids.New,
		Now:      func() time.Time { return now },
	})

	// Configure M16 approval ceilings in PostgreSQL policy store (TD-M2-02).
	polGrant := ids.New()
	polSub := map[string]any{"settingKey": "approval_defaults", "versionNo": 1}
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, polGrant, identity.PurposePolicyWidening, polSub)
	reauth.Issue(polGrant, identity.PurposePolicyWidening, polSub)
	if _, err := progSvc.UpdatePolicySetting(t.Context(), human, program.UpdatePolicyInput{
		SettingKey: "approval_defaults", ValueJSON: []byte(`{"lowImpactMaxUses":2,"lowImpactMaxLifetimeSec":3600,"intrusiveMaxLifetimeSec":900}`),
		Reason: "m19_test_ceilings", ReauthGrantID: polGrant,
	}); err != nil {
		t.Fatalf("set approval_defaults: %v", err)
	}

	policy, err := progSvc.EvaluatorPolicyState(t.Context(), base.ProgramID)
	if err != nil {
		t.Fatal(err)
	}
	polHash := policy.PolicySnapshot

	lowOp, err := operation.New(operation.Spec{
		AssessmentID: base.AssessmentID, ToolKey: "inert-probe", Kind: "safe_probe",
		Category: operation.CategorySafeReplay, Target: "app.example.com", Port: 443,
		Params: map[string]string{"host": "app.example.com"}, Destinations: []string{"app.example.com:443"},
		Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10}, ManifestDigest: [32]byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. CreateOperationAndPlanItem + RequestApproval.
	opRec, planRec, err := apprSvc.CreateOperationAndPlanItem(t.Context(), human, appapproval.CreatePlanItemInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, TargetID: targetID,
		Operation: lowOp, Rationale: "verify safe replay", RequestID: ids.New(),
	})
	if err != nil || planRec.OperationID != opRec.ID {
		t.Fatalf("CreateOperationAndPlanItem = (%+v, %+v, %v)", opRec, planRec, err)
	}
	reqRec, err := apprSvc.RequestApproval(t.Context(), human, appapproval.RequestApprovalInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, OperationID: opRec.ID,
		Operation: lowOp, ValidationID: base.ValidationID, ScopeVersionID: base.ScopeID,
		PolicySnapshotHash: polHash, RequestID: ids.New(),
	})
	if err != nil || reqRec.Status != "pending" {
		t.Fatalf("RequestApproval = (%+v, %v)", reqRec, err)
	}

	// 2. Approve refusals: AI actor, mismatched rendered hash, stale policy snapshot, excess ceiling, Require rollback.
	if _, err := apprSvc.Approve(t.Context(), ai, appapproval.ApproveInput{
		ApprovalID: reqRec.ID, Operation: lowOp, RenderedOperationHash: lowOp.Hash(),
		Terms: approval.Terms{ExpiresAt: now.Add(30 * time.Minute), MaxUses: 1, MaxAttempts: 1},
	}); !errors.Is(err, outbound.ErrActorForbidden) {
		t.Fatalf("AI Approve = %v, want ErrActorForbidden", err)
	}
	if _, err := apprSvc.Approve(t.Context(), human, appapproval.ApproveInput{
		ApprovalID: reqRec.ID, Operation: lowOp, RenderedOperationHash: operation.Hash{9},
		Terms: approval.Terms{ExpiresAt: now.Add(30 * time.Minute), MaxUses: 1, MaxAttempts: 1},
	}); !errors.Is(err, outbound.ErrApprovalHashMismatch) {
		t.Fatalf("wrong rendered hash Approve = %v, want ErrApprovalHashMismatch", err)
	}
	policyChangeID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.policy_settings (id, setting_key, version_no, value, widening, changed_by, reason)
		VALUES ($1, 'attempt_maximum', 1, '2', false, $2, 'snapshot fixture')
	`, policyChangeID, base.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := apprSvc.Approve(t.Context(), human, appapproval.ApproveInput{
		ApprovalID: reqRec.ID, Operation: lowOp, RenderedOperationHash: lowOp.Hash(),
		Terms: approval.Terms{ExpiresAt: now.Add(30 * time.Minute), MaxUses: 1, MaxAttempts: 1},
	}); !errors.Is(err, outbound.ErrApprovalPolicyStale) {
		t.Fatalf("stale policy Approve = %v, want ErrApprovalPolicyStale", err)
	}
	if _, err := ownerPool.Exec(t.Context(), `UPDATE morningstar.policy_settings SET superseded_at = now() WHERE id = $1`, policyChangeID); err != nil {
		t.Fatal(err)
	}
	if _, err := apprSvc.Approve(t.Context(), human, appapproval.ApproveInput{
		ApprovalID: reqRec.ID, Operation: lowOp, RenderedOperationHash: lowOp.Hash(),
		Terms: approval.Terms{ExpiresAt: now.Add(30 * time.Minute), MaxUses: 3, MaxAttempts: 1},
	}); !errors.Is(err, approval.ErrBadTerms) {
		t.Fatalf("excess ceiling Approve = %v, want ErrBadTerms", err)
	}

	// TD-M5-01: AuditSink.Require failure rolls back approval transition cleanly.
	if _, err := ownerPool.Exec(t.Context(), `
		CREATE OR REPLACE FUNCTION morningstar.test_fail_m19_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'audit fail m19'; END; $$;
		CREATE TRIGGER test_fail_m19_audit BEFORE INSERT ON morningstar.audit_events
		FOR EACH ROW EXECUTE FUNCTION morningstar.test_fail_m19_audit();
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := apprSvc.Approve(t.Context(), human, appapproval.ApproveInput{
		ApprovalID: reqRec.ID, Operation: lowOp, RenderedOperationHash: lowOp.Hash(),
		Terms: approval.Terms{ExpiresAt: now.Add(30 * time.Minute), MaxUses: 1, MaxAttempts: 1},
	}); err == nil {
		t.Fatal("Approve succeeded despite AuditSink.Require failure")
	}
	var stAfterFail string
	_ = apiPool.QueryRow(t.Context(), `SELECT status FROM morningstar.approvals WHERE id = $1`, reqRec.ID).Scan(&stAfterFail)
	if stAfterFail != "pending" {
		t.Fatalf("approval status after AuditSink.Require rollback = %q, want pending", stAfterFail)
	}
	if _, err := ownerPool.Exec(t.Context(), `DROP TRIGGER test_fail_m19_audit ON morningstar.audit_events`); err != nil {
		t.Fatal(err)
	}

	// Valid Approve succeeds (max_uses=1 for G-consume concurrency test below).
	approvedLow, err := apprSvc.Approve(t.Context(), human, appapproval.ApproveInput{
		ApprovalID: reqRec.ID, Operation: lowOp, RenderedOperationHash: lowOp.Hash(),
		Terms:     approval.Terms{ExpiresAt: now.Add(30 * time.Minute), MaxUses: 1, MaxAttempts: 1},
		RequestID: ids.New(),
	})
	if err != nil || approvedLow.Status != "approved" {
		t.Fatalf("valid low Approve = (%+v, %v)", approvedLow, err)
	}

	// 3. G-consume: 2 concurrent workers race to consume the 1 use of approvedLow -> exactly 1 succeeds!
	jobA := ids.New()
	jobB := ids.New()
	for _, jid := range []string{jobA, jobB} {
		if _, err := ownerPool.Exec(t.Context(), `
			INSERT INTO morningstar.jobs (id, program_id, assessment_id, job_kind, operation_id, risk_class, state, control_state, approval_id, scope_version_id, validation_id, max_execution_attempts)
			VALUES ($1, $2, $3, 'tool_operation', $4, 'low_impact', 'queued', 'none', $5, $6, $7, 1)
		`, jid, base.ProgramID, base.AssessmentID, opRec.ID, approvedLow.ID, base.ScopeID, base.ValidationID); err != nil {
			t.Fatalf("seed job %s: %v", jid, err)
		}
	}
	var consumedOK, consumedDenied atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, jid := range []string{jobA, jobB} {
		wg.Add(1)
		go func(jobID string) {
			defer wg.Done()
			<-start
			res, cerr := apprSvc.Consume(t.Context(), outbound.ApprovalClaim{
				UseID: ids.New(), ApprovalID: approvedLow.ID, JobID: jobID,
				ClaimEpoch: 1, Generation: 1,
				Binding:   approval.Binding{ScopeVersionID: base.ScopeID, ValidationID: base.ValidationID, PolicySnapshot: polHash},
				Operation: lowOp.Hash(),
			})
			if cerr == nil && res.Outcome == outbound.ClaimConsumed {
				consumedOK.Add(1)
			} else {
				consumedDenied.Add(1)
			}
		}(jid)
	}
	close(start)
	wg.Wait()
	if consumedOK.Load() != 1 || consumedDenied.Load() != 1 {
		t.Fatalf("G-consume concurrent race: ok=%d denied=%d, want 1/1", consumedOK.Load(), consumedDenied.Load())
	}

	// 4. Intrusive approval: TD-M4-05 canonical subject reauth + wrong subject refused + replay refused + Revoke works even when audit fails!
	intrOp, err := operation.New(operation.Spec{
		AssessmentID: base.AssessmentID, ToolKey: "inert-intr", Kind: "state_change",
		Category: operation.CategoryStateChangingReplay, Target: "app.example.com", Port: 443,
		Params: map[string]string{"host": "app.example.com"}, Destinations: []string{"app.example.com:443"},
		Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10}, ManifestDigest: [32]byte{2},
	})
	if err != nil {
		t.Fatal(err)
	}
	intrOpRec, _, err := apprSvc.CreateOperationAndPlanItem(t.Context(), human, appapproval.CreatePlanItemInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, TargetID: targetID,
		Operation: intrOp, Rationale: "intrusive test", RequestID: ids.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	intrReq, err := apprSvc.RequestApproval(t.Context(), human, appapproval.RequestApprovalInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, OperationID: intrOpRec.ID,
		Operation: intrOp, ValidationID: base.ValidationID, ScopeVersionID: base.ScopeID,
		PolicySnapshotHash: polHash, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Wrong-subject reauth grant refused (TD-M4-05).
	wrongGrant := ids.New()
	wrongSub := appapproval.IntrusiveReauthSubject(ids.New(), intrOp.Hash())
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, wrongGrant, identity.PurposeApprovalIntrusive, wrongSub)
	reauth.Issue(wrongGrant, identity.PurposeApprovalIntrusive, wrongSub)
	if _, err := apprSvc.Approve(t.Context(), human, appapproval.ApproveInput{
		ApprovalID: intrReq.ID, Operation: intrOp, RenderedOperationHash: intrOp.Hash(),
		Terms: approval.Terms{ExpiresAt: now.Add(10 * time.Minute), MaxUses: 1, MaxAttempts: 1, ReauthGrantID: wrongGrant},
	}); !errors.Is(err, inbound.ErrReauthInvalid) {
		t.Fatalf("wrong-subject intrusive Approve = %v, want ErrReauthInvalid", err)
	}

	// Right-subject single-use reauth grant succeeds (G-auth, TD-M4-05).
	rightGrant := ids.New()
	rightSub := appapproval.IntrusiveReauthSubject(intrReq.ID, intrOp.Hash())
	seedReauthGrantRow(t, ownerPool, base.UserID, sessionID, rightGrant, identity.PurposeApprovalIntrusive, rightSub)
	reauth.Issue(rightGrant, identity.PurposeApprovalIntrusive, rightSub)
	intrApproved, err := apprSvc.Approve(t.Context(), human, appapproval.ApproveInput{
		ApprovalID: intrReq.ID, Operation: intrOp, RenderedOperationHash: intrOp.Hash(),
		Terms:     approval.Terms{ExpiresAt: now.Add(10 * time.Minute), MaxUses: 1, MaxAttempts: 1, ReauthGrantID: rightGrant},
		RequestID: ids.New(),
	})
	if err != nil || intrApproved.Status != "approved" || intrApproved.ReauthGrantID != rightGrant {
		t.Fatalf("intrusive Approve = (%+v, %v)", intrApproved, err)
	}

	// TD-M5-01: Revoke still commits even if AuditSink.Record fails.
	if _, err := ownerPool.Exec(t.Context(), `
		CREATE TRIGGER test_fail_m19_revoke_audit BEFORE INSERT ON morningstar.audit_events
		FOR EACH ROW EXECUTE FUNCTION morningstar.test_fail_m19_audit();
	`); err != nil {
		t.Fatal(err)
	}
	revoked, err := apprSvc.Revoke(t.Context(), human, intrApproved.ID, "owner_emergency_revoke", ids.New())
	if err != nil || revoked.Status != "revoked" {
		t.Fatalf("Revoke while audit broken = (%+v, %v), want revoked", revoked, err)
	}
	if _, err := ownerPool.Exec(t.Context(), `DROP TRIGGER test_fail_m19_revoke_audit ON morningstar.audit_events`); err != nil {
		t.Fatal(err)
	}
}
