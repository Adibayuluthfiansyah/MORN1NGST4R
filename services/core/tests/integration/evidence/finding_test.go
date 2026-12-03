package evidence_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	appauth "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/auth"
	appfinding "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type findingPrincipal struct {
	principal
	session string
}

func (p findingPrincipal) SessionID() string { return p.session }

func TestM22PostgresFindingLifecycle(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	owner := e.c.Owner(t)
	assetID := ids.New()
	if _, err := owner.Exec(ctx, `INSERT INTO morningstar.assets
		(id,program_id,kind,canonical_value,first_seen_at,last_seen_at,first_origin)
		VALUES ($1,$2,'domain','fixture.example.test',now(),now(),'observed')`, assetID, e.b.ProgramID); err != nil {
		t.Fatal(err)
	}
	p := findingPrincipal{principal: e.me, session: e.c.SeedSession(t, e.b)}
	api, err := persistence.Open(ctx, e.c.SocketDir, persistence.RoleAPI, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	svc := bootstrap.NewFindingService(api, e.sink, e.svc, appauth.New(appauth.Deps{Reauth: api.Reauth()}))
	workerPool := e.c.Pool(t, persistence.RoleWorker, 4)
	workerAudit, err := persistence.NewAuditSink(workerPool, fastPolicy, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker := appfinding.New(appfinding.Deps{
		Store: persistence.NewFindingRepo(workerPool), Tx: persistence.NewTransactor(workerPool),
		Audit: workerAudit, NewID: ids.New,
	})
	candidate := appfinding.IngestInput{
		ProgramID: e.b.ProgramID, AssessmentID: e.b.AssessmentID, AssetID: assetID,
		CanonicalTarget: "https://fixture.example.test/profile", VulnerabilityClass: "fixture-class",
		Origin: finding.OriginTool, ActorKind: finding.ActorWorker, ActorRef: "fixture-worker",
		Title: "Synthetic review fixture", RequestID: ids.New(),
	}
	type observation struct {
		value finding.Finding
		new   bool
		err   error
	}
	outcomes := make(chan observation, 2)
	for range 2 {
		go func() {
			f, created, err := worker.IngestObservation(ctx, candidate)
			outcomes <- observation{f, created, err}
		}()
	}
	one, two := <-outcomes, <-outcomes
	if one.err != nil || two.err != nil || one.value.ID != two.value.ID || one.new == two.new {
		t.Fatalf("concurrent duplicate observations = %+v, %+v", one, two)
	}
	f := one.value
	if _, err := worker.Transition(ctx, appfinding.TransitionInput{
		FindingID: f.ID, To: finding.StatusNeedsReview, ActorKind: finding.ActorWorker,
		ActorRef: "fixture-worker", RequestID: ids.New(),
	}); err != nil {
		t.Fatal(err)
	}
	_, err = workerPool.Exec(ctx, `INSERT INTO morningstar.finding_transitions
		(id,finding_id,from_status,to_status,actor_kind,actor_user_id,reason)
		VALUES ($1,$2,'needs_review','false_positive','user',$3,'fixture')`, ids.New(), f.ID, p.UserID())
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("worker impersonation = %v, want insufficient privilege", err)
	}
	if _, err := svc.Transition(ctx, appfinding.TransitionInput{
		Principal: p, FindingID: f.ID, To: finding.StatusAwaitingHumanVerification,
		ActorKind: finding.ActorUser, ActorUserID: p.UserID(), RequestID: ids.New(), Reason: "fixture review",
	}); err != nil {
		t.Fatal(err)
	}
	item := e.capture(t, "sample verification evidence")
	record, err := svc.RecordValidation(ctx, appfinding.RecordValidationInput{
		Principal: p, FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: p.UserID(),
		Kind: finding.ValidationManualReview, Origin: finding.OriginHuman, Result: finding.ResultReproduced,
		EvidenceIDs: []string{item.ID()}, RequestID: ids.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	check := appfinding.VerifyInput{
		Principal: p, FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: p.UserID(),
		ValidationID: record.ID, EvidenceIDs: []string{item.ID()}, Notes: "synthetic evidence reviewed", RequestID: ids.New(),
	}

	// A newer check committed between observation and verification denies the stale proof.
	stale := bootstrap.NewFindingService(api, e.sink, interveningCheck{e.svc}, nil)
	if result, err := stale.Verify(ctx, check); err == nil || result.VerificationID != "" {
		t.Fatalf("stale evidence returned a verification ID %q with error %v", result.VerificationID, err)
	}
	if count := e.count(t, `SELECT count(*) FROM morningstar.finding_verifications WHERE finding_id=$1`, f.ID); count != 0 {
		t.Fatalf("failed attempt left %d proof rows", count)
	}
	if count := e.events(t, "finding.verified", audit.Denied); count != 1 {
		t.Fatalf("failed verification recorded %d denied audit events, want 1", count)
	}

	if _, err := owner.Exec(ctx, `INSERT INTO morningstar.policy_settings
		(id,setting_key,version_no,value,widening,changed_by,reason)
		VALUES ($1,'verification_requires_reauth',1,'true',false,$2,'fixture policy')`, ids.New(), p.UserID()); err != nil {
		t.Fatal(err)
	}
	check.RequestID = ids.New()
	if _, err := svc.Verify(ctx, check); !errors.Is(err, inbound.ErrReauthRequired) {
		t.Fatalf("verify without required grant = %v", err)
	}
	subject, err := appfinding.VerificationReauthSubject(f.ID, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	check.ReauthGrantID = ids.New()
	if _, err := owner.Exec(ctx, `INSERT INTO morningstar.reauth_grants
		(id,user_id,session_id,purpose,subject_hash,expires_at)
		VALUES ($1,$2,$3,'verification',$4,now()+interval '1 minute')`, check.ReauthGrantID, p.UserID(), p.SessionID(), subject[:]); err != nil {
		t.Fatal(err)
	}
	check.RequestID = ids.New()
	verified, err := svc.Verify(ctx, check)
	if err != nil || verified.Status != finding.StatusVerified || verified.VerificationID == "" || verified.Version != 4 {
		t.Fatalf("verify = %+v, %v", verified, err)
	}
	if n := e.count(t, `SELECT count(*) FROM morningstar.reauth_grants WHERE id=$1 AND consumed_at IS NOT NULL`, check.ReauthGrantID); n != 1 {
		t.Fatal("grant was not consumed with the verification")
	}
	rows, err := svc.ListVerifiedForReport(ctx, e.b.AssessmentID)
	if err != nil || len(rows) != 1 || len(rows[0].Verification.Evidence) != 1 ||
		rows[0].Verification.Evidence[0].SHA256AtVerification != item.SHA256() ||
		rows[0].Verification.ReauthGrantID != check.ReauthGrantID || rows[0].ReportStatus != finding.ReportNotReported {
		t.Fatalf("report source = %+v, %v", rows, err)
	}
	t.Run("report lifecycle with verified provenance", func(t *testing.T) { testM14Report(t, e, p, f, worker, candidate) })
	if _, err := svc.Transition(ctx, appfinding.TransitionInput{
		Principal: p, FindingID: f.ID, To: finding.StatusNeedsReview,
		ActorKind: finding.ActorUser, ActorUserID: p.UserID(), RequestID: ids.New(), Reason: "fixture reopened",
	}); err != nil {
		t.Fatal(err)
	}
	rows, err = svc.ListVerifiedForReport(ctx, e.b.AssessmentID)
	if err != nil || len(rows) != 0 {
		t.Fatalf("reopened finding stayed confirmed: %+v, %v", rows, err)
	}
	if n := e.count(t, `SELECT count(*) FROM morningstar.finding_verifications WHERE id=$1 AND superseded_by_transition_id IS NOT NULL`, verified.VerificationID); n != 1 {
		t.Fatal("verification history did not preserve reopen provenance")
	}
}

type interveningCheck struct {
	svc interface {
		VerifyFresh(context.Context, inbound.Principal, string, string) (outbound.EvidenceIntegrityCheckResult, error)
	}
}

func (c interveningCheck) VerifyFresh(ctx context.Context, p inbound.Principal, requestID, id string) (outbound.EvidenceIntegrityCheckResult, error) {
	first, err := c.svc.VerifyFresh(ctx, p, requestID, id)
	if err == nil {
		_, err = c.svc.VerifyFresh(ctx, p, ids.New(), id)
	}
	return first, err
}
