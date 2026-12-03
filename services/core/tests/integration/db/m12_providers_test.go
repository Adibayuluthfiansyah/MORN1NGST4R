package db_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	appai "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/ai"
	appauth "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/auth"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

func TestM12AuditedProviderLifecyclePostgreSQL(t *testing.T) {
	c := pgtest.Get(t)
	c.Fresh(t)
	base := c.SeedBase(t)
	c.SetAssessmentStatus(t, base, "running")
	sessionID := c.SeedSession(t, base)
	owner := c.Owner(t)
	api, err := persistence.Open(t.Context(), c.SocketDir, persistence.RoleAPI, 3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	worker, err := persistence.Open(t.Context(), c.SocketDir, persistence.RoleWorker, 3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)
	apiAudit, err := api.AuditSink(audit.RetryPolicy{MaxAttempts: 1, AttemptTimeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	workerAudit, err := worker.AuditSink(audit.RetryPolicy{MaxAttempts: 1, AttemptTimeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	person, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	principal := testPrincipal{userID: base.UserID, sessionID: sessionID, act: person}
	proveLocal := func(context.Context, outbound.AIProviderConfig) bool { return true }
	admin := bootstrap.NewAIAdministration(api, apiAudit, nil, nil, proveLocal, appauth.New(appauth.Deps{Reauth: api.Reauth()}))
	executor := bootstrap.NewAIExecutor(worker, workerAudit, nil, nil, proveLocal)
	attempt := outbound.AIAttempt{JobID: ids.New(), RequestID: ids.New(), Worker: "fixture-worker", ClaimEpoch: 1, RecoveryGeneration: 1}
	var requests, audited atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		data, err := io.ReadAll(r.Body)
		if err == nil && r.Header.Get("Authorization") == "" {
			h := sha256.Sum256(data)
			var present bool
			if err := owner.QueryRow(r.Context(), `
				SELECT EXISTS (
				 SELECT 1 FROM morningstar.ai_transmissions tr JOIN morningstar.audit_events e ON e.id=tr.audit_event_id
				 WHERE tr.job_id=$1 AND tr.content_digest=$2 AND tr.bytes_sent=$3 AND e.action='ai.transmission'
				   AND NOT (e.detail ? 'content')
				)
			`, attempt.JobID, h[:], len(data)).Scan(&present); err == nil && present {
				audited.Add(1)
			}
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"kind\":\"analysis_note\",\"body\":\"fixture note\"}"}}]}`))
	}))
	defer site.Close()
	cfgIn := appai.ConfigureInput{Name: "fixture model", Adapter: "loopback", Endpoint: site.URL + "/v1/chat/completions",
		Model: "fixture", Address: netip.MustParseAddr("127.0.0.1"), RequestID: ids.New()}
	seedGrant := func(subject [32]byte) string {
		t.Helper()
		id := ids.New()
		if _, err := owner.Exec(t.Context(), `
			INSERT INTO morningstar.reauth_grants(id,user_id,session_id,purpose,subject_hash,expires_at)
			VALUES ($1,$2,$3,$4,$5,now()+interval '1 minute')
		`, id, base.UserID, sessionID, string(identity.PurposeProviderEnablement), subject[:]); err != nil {
			t.Fatal(err)
		}
		return id
	}
	t.Run("failed_configuration_rolls_back_and_removes_credential", func(t *testing.T) {
		var vault credentialFixture
		remote := bootstrap.NewAIAdministration(api, apiAudit, &vault, deniedAIAddresses{}, nil, appauth.New(appauth.Deps{Reauth: api.Reauth()}))
		input := appai.ConfigureInput{
			Name: "credential fixture", Adapter: "openai_compatible", Endpoint: "https://provider.example.test/v1/chat/completions",
			Model: "fixture", Address: netip.MustParseAddr("203.0.113.12"), RequestID: ids.New(), Key: []byte(ids.New()),
		}
		subject, err := appai.ConfigReauthSubject(input.Adapter, input.Endpoint, input.Model, input.Address)
		if err != nil {
			t.Fatal(err)
		}
		input.ReauthGrantID = seedGrant(subject)
		if _, err := owner.Exec(t.Context(), `
			CREATE FUNCTION morningstar.fixture_reject_ai_configuration() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF NEW.action='ai.provider_configured' THEN RAISE EXCEPTION 'fixture rejects configuration audit'; END IF;
				RETURN NEW;
			END;
			$$;
			CREATE TRIGGER fixture_reject_ai_configuration BEFORE INSERT ON morningstar.audit_events
			FOR EACH ROW EXECUTE FUNCTION morningstar.fixture_reject_ai_configuration()
		`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(context.Background(), `DROP TRIGGER fixture_reject_ai_configuration ON morningstar.audit_events;
				DROP FUNCTION morningstar.fixture_reject_ai_configuration()`); err != nil {
				t.Error(err)
			}
		})
		if _, err := remote.Configure(t.Context(), principal, input); !errors.Is(err, outbound.ErrAuditNotRecorded) || vault.put != 1 || vault.deleted != 1 || vault.ref != "" {
			t.Fatalf("failed configure: err=%v put=%d deleted=%d live=%t", err, vault.put, vault.deleted, vault.ref != "")
		}
		var refs, providers int
		var consumed bool
		if err := owner.QueryRow(t.Context(), `
			SELECT (SELECT count(*) FROM morningstar.credential_refs),
			       (SELECT count(*) FROM morningstar.ai_providers),
			       consumed_at IS NOT NULL FROM morningstar.reauth_grants WHERE id=$1
		`, input.ReauthGrantID).Scan(&refs, &providers, &consumed); err != nil || refs != 0 || providers != 0 || consumed {
			t.Fatalf("configuration rollback: refs=%d providers=%d consumed=%t err=%v", refs, providers, consumed, err)
		}
	})

	hash, err := appai.ConfigReauthSubject(cfgIn.Adapter, cfgIn.Endpoint, cfgIn.Model, cfgIn.Address)
	if err != nil {
		t.Fatal(err)
	}
	cfgIn.ReauthGrantID = seedGrant(hash)
	if err := api.Transactor().InTx(t.Context(), func(ctx context.Context) error {
		_, err := admin.Configure(ctx, principal, cfgIn)
		return err
	}); !errors.Is(err, outbound.ErrAIProviderDenied) {
		t.Fatalf("nested configuration = %v, want refusal before consuming the grant", err)
	}
	cfg, err := admin.Configure(t.Context(), principal, cfgIn)
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	var enabled bool
	if err := owner.QueryRow(t.Context(), `SELECT enabled FROM morningstar.ai_providers WHERE id=$1`, cfg.ID).Scan(&enabled); err != nil || enabled {
		t.Fatalf("provider default enabled=%v err=%v", enabled, err)
	}
	disclosure, err := admin.ProviderDisclosure(t.Context(), principal, base.ProgramID, cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(disclosure))
	enableHash, err := appai.EnablementReauthSubject(base.ProgramID, cfg.ID, digest)
	if err != nil {
		t.Fatal(err)
	}
	grantID := seedGrant(enableHash)
	if err := admin.Enable(t.Context(), principal, base.ProgramID, cfg.ID, ids.New(), grantID, [32]byte{}); !errors.Is(err, outbound.ErrAIProviderDenied) {
		t.Fatalf("incorrect disclosure: %v", err)
	}
	if err := admin.Enable(t.Context(), principal, base.ProgramID, cfg.ID, ids.New(), grantID, digest); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := admin.Enable(t.Context(), principal, base.ProgramID, cfg.ID, ids.New(), grantID, digest); !errors.Is(err, inbound.ErrReauthInvalid) {
		t.Fatalf("reauth replay: %v", err)
	}
	decisionID := ids.New()
	// The job creation milestone will produce this binding. Seed it here to exercise the real worker-facing boundary.
	if err := persistence.NewTransactor(owner).InTx(t.Context(), func(ctx context.Context) error {
		q := persistence.Querier(ctx, owner)
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.policy_decisions(id,program_id,assessment_id,point,outcome,scope_version_id,validation_id,policy_snapshot_hash)
			VALUES($1,$2,$3,'E1','allow',$4,$5,$6)
		`, decisionID, base.ProgramID, base.AssessmentID, base.ScopeID, base.ValidationID, base.PolicyHash); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.jobs(id,program_id,assessment_id,job_kind,risk_class,scope_version_id,validation_id,created_by)
			VALUES($1,$2,$3,'ai_task','ai',$4,$5,$6)
		`, attempt.JobID, base.ProgramID, base.AssessmentID, base.ScopeID, base.ValidationID, base.UserID); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.job_transitions(id,job_id,to_state,control_state,claim_epoch,actor_kind,actor_user_id)
			VALUES(uuidv7(),$1,'queued','none',0,'user',$2)
		`, attempt.JobID, base.UserID); err != nil {
			return err
		}
		ev, err := audit.New(ids.New(), audit.Input{Actor: mustAIUser(t, base.UserID), Action: "ai.task_requested", Outcome: audit.Success, RequestID: ids.New(),
			Subject: audit.Subject{ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, JobID: attempt.JobID, EntityType: "ai_provider", EntityID: cfg.ID, DecisionID: decisionID},
			Detail:  map[string]any{"proposalKind": "analysis_note"}})
		if err != nil {
			return err
		}
		return apiAudit.Require(ctx, ev)
	}); err != nil {
		t.Fatal(err)
	}
	workerPool := c.Pool(t, persistence.RoleWorker, 2)
	if err := persistence.NewTransactor(workerPool).InTx(t.Context(), func(ctx context.Context) error {
		return persistence.NewJobs(workerPool).Claim(ctx, outbound.ClaimJob{
			Fence: outbound.Fence{JobID: attempt.JobID, Epoch: 1, Worker: attempt.Worker}, Generation: 1, LeaseUntil: time.Now().Add(time.Minute),
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := worker.Transactor().InTx(t.Context(), func(ctx context.Context) error {
		_, err := executor.Generate(ctx, attempt)
		return err
	}); !errors.Is(err, outbound.ErrAuditNotRecorded) || requests.Load() != 0 {
		t.Fatalf("outer transaction allowed send: err=%v requests=%d", err, requests.Load())
	}
	if _, err := owner.Exec(t.Context(), `
		CREATE FUNCTION morningstar.fixture_reject_ai_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.action='ai.transmission' THEN RAISE EXCEPTION 'fixture rejects audit'; END IF;
			RETURN NEW;
		END;
		$$;
		CREATE TRIGGER fixture_reject_ai_audit BEFORE INSERT ON morningstar.audit_events
		FOR EACH ROW EXECUTE FUNCTION morningstar.fixture_reject_ai_audit()
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.Generate(t.Context(), attempt); !errors.Is(err, outbound.ErrAuditNotRecorded) || requests.Load() != 0 {
		t.Fatalf("failed audit allowed send: err=%v requests=%d", err, requests.Load())
	}
	if _, err := owner.Exec(t.Context(), `DROP TRIGGER fixture_reject_ai_audit ON morningstar.audit_events; DROP FUNCTION morningstar.fixture_reject_ai_audit()`); err != nil {
		t.Fatal(err)
	}
	proposal, err := executor.Generate(t.Context(), attempt)
	if err != nil || proposal.Origin != "ai" || proposal.ProviderID != cfg.ID || proposal.Body != "fixture note" || requests.Load() != 1 || audited.Load() != 1 {
		t.Fatalf("proposal generation: err=%v requests=%d audited=%d", err, requests.Load(), audited.Load())
	}
	if _, err := executor.Generate(t.Context(), attempt); !errors.Is(err, outbound.ErrAIProviderDenied) || requests.Load() != 1 {
		t.Fatalf("replay allowed send: err=%v requests=%d", err, requests.Load())
	}
	if err := admin.Disable(t.Context(), principal, base.ProgramID, cfg.ID, ids.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.AI(workerAudit).LoadAIGrant(t.Context(), attempt); !errors.Is(err, outbound.ErrAIProviderDenied) {
		t.Fatalf("load after revoked consent: %v", err)
	}
}

func mustAIUser(t *testing.T, id string) audit.Actor {
	t.Helper()
	who, err := audit.User(id)
	if err != nil {
		t.Fatal(err)
	}
	return who
}

type credentialFixture struct {
	ref          string
	put, deleted int
}

func (*credentialFixture) Get(context.Context, string) ([]byte, error) {
	return nil, outbound.ErrCredentialNotFound
}
func (f *credentialFixture) Put(_ context.Context, ref string, _ []byte) error {
	f.ref = ref
	f.put++
	return nil
}
func (f *credentialFixture) Delete(_ context.Context, ref string) error {
	if ref != f.ref {
		return outbound.ErrCredentialNotFound
	}
	f.ref = ""
	f.deleted++
	return nil
}

type deniedAIAddresses struct{}

func (deniedAIAddresses) Evaluate(context.Context, outbound.AddressCheckRequest) (outbound.AddressDecision, error) {
	return outbound.AddressDecision{}, nil
}
