package finding_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	appfinding "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const (
	testProgramID    = "01950000-0000-7000-8000-000000000001"
	testAssessmentID = "01950000-0000-7000-8000-000000000002"
	testAssetID      = "01950000-0000-7000-8000-000000000003"
	testUserID       = "01950000-0000-7000-8000-000000000004"
	testEvidenceID1  = "01950000-0000-7000-8000-000000000011"
	testEvidenceID2  = "01950000-0000-7000-8000-000000000012"
	testRequestID    = "01950000-0000-7000-8000-000000000099"
)

type memTx struct{}

func (memTx) InTx(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

type memAudit struct {
	mu      sync.Mutex
	events  []audit.Event
	gateErr error
}

func (a *memAudit) Require(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func (a *memAudit) Record(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func (a *memAudit) Gate(_ context.Context) error { return a.gateErr }

func (a *memAudit) last() (audit.Event, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.events) == 0 {
		return audit.Event{}, false
	}
	return a.events[len(a.events)-1], true
}

type memStore struct {
	mu            sync.Mutex
	findings      map[string]finding.Finding
	byKey         map[string]string
	transitions   map[string][]finding.Transition
	links         map[string][]finding.EvidenceLink
	validations   map[string]finding.ValidationRecord
	verifications map[string]finding.Verification
	reportStatus  map[string]finding.ReportStatus
}

func newMemStore() *memStore {
	return &memStore{
		findings:      map[string]finding.Finding{},
		byKey:         map[string]string{},
		transitions:   map[string][]finding.Transition{},
		links:         map[string][]finding.EvidenceLink{},
		validations:   map[string]finding.ValidationRecord{},
		verifications: map[string]finding.Verification{},
		reportStatus:  map[string]finding.ReportStatus{},
	}
}

func keyIndex(assessmentID string, k finding.Key) string {
	return fmt.Sprintf("%s:%x", assessmentID, k[:])
}

func (s *memStore) GetByKey(_ context.Context, assessmentID string, key finding.Key) (finding.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byKey[keyIndex(assessmentID, key)]
	if !ok {
		return finding.Finding{}, outbound.ErrFindingNotFound
	}
	return s.findings[id], nil
}

func (s *memStore) GetForUpdate(_ context.Context, findingID string) (finding.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[findingID]
	if !ok {
		return finding.Finding{}, outbound.ErrFindingNotFound
	}
	return f, nil
}

func (s *memStore) InsertFinding(_ context.Context, f finding.Finding, initial finding.Transition) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings[f.ID] = f
	s.byKey[keyIndex(f.AssessmentID, f.FindingKey)] = f.ID
	s.transitions[f.ID] = append(s.transitions[f.ID], initial)
	return nil
}

func (s *memStore) LinkEvidence(_ context.Context, link finding.EvidenceLink) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.links[link.FindingID] {
		if existing.EvidenceID == link.EvidenceID {
			return nil
		}
	}
	s.links[link.FindingID] = append(s.links[link.FindingID], link)
	return nil
}

func (s *memStore) ListEvidenceLinks(_ context.Context, findingID string) ([]finding.EvidenceLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]finding.EvidenceLink(nil), s.links[findingID]...), nil
}

func (s *memStore) InsertValidationRecord(_ context.Context, v finding.ValidationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.validations[v.ID] = v
	return nil
}

func (s *memStore) GetValidationRecord(_ context.Context, findingID, validationID string) (finding.ValidationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.validations[validationID]
	if !ok || v.FindingID != findingID {
		return finding.ValidationRecord{}, outbound.ErrValidationRecordNotFound
	}
	return v, nil
}

func (s *memStore) ApplyTransition(_ context.Context, findingID string, tr finding.Transition, expectedVersion int) (finding.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[findingID]
	if !ok {
		return finding.Finding{}, outbound.ErrFindingNotFound
	}
	if f.Version != expectedVersion {
		return finding.Finding{}, outbound.ErrFindingConflict
	}
	if f.Status == finding.StatusVerified && tr.ToStatus == finding.StatusNeedsReview && f.VerificationID != "" {
		v := s.verifications[f.VerificationID]
		v.SupersededByTransitionID = tr.ID
		s.verifications[f.VerificationID] = v
		f.VerificationID = ""
	}
	f.Status = tr.ToStatus
	f.Version++
	f.UpdatedAt = tr.CreatedAt
	s.findings[findingID] = f
	s.transitions[findingID] = append(s.transitions[findingID], tr)
	return f, nil
}

func (s *memStore) ApplyVerification(_ context.Context, findingID string, ver finding.Verification, tr finding.Transition, expectedVersion int) (finding.Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[findingID]
	if !ok {
		return finding.Finding{}, outbound.ErrFindingNotFound
	}
	if f.Version != expectedVersion {
		return finding.Finding{}, outbound.ErrFindingConflict
	}
	s.verifications[ver.ID] = ver
	f.Status = finding.StatusVerified
	f.VerificationID = ver.ID
	f.Version++
	f.UpdatedAt = tr.CreatedAt
	s.findings[findingID] = f
	s.transitions[findingID] = append(s.transitions[findingID], tr)
	return f, nil
}

func (s *memStore) ListVerifiedByAssessment(_ context.Context, assessmentID string) ([]outbound.VerifiedFindingRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []outbound.VerifiedFindingRecord
	for _, f := range s.findings {
		if f.AssessmentID != assessmentID || f.Status != finding.StatusVerified || f.VerificationID == "" {
			continue
		}
		ver := s.verifications[f.VerificationID]
		val := s.validations[ver.ValidationID]
		rs := s.reportStatus[f.ID]
		if rs == "" {
			rs = finding.ReportNotReported
		}
		out = append(out, outbound.VerifiedFindingRecord{
			Finding:      f,
			Verification: ver,
			Validation:   val,
			ReportStatus: rs,
		})
	}
	return out, nil
}

func (s *memStore) DerivedReportStatus(_ context.Context, findingID string) (finding.ReportStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.findings[findingID]; !ok {
		return "", outbound.ErrFindingNotFound
	}
	if rs := s.reportStatus[findingID]; rs != "" {
		return rs, nil
	}
	return finding.ReportNotReported, nil
}

type humanPrincipal struct{ who actor.Actor }

func (p humanPrincipal) UserID() string        { return p.who.ID() }
func (p humanPrincipal) SessionID() string     { return "fixture-session" }
func (p humanPrincipal) Actor() actor.Actor    { return p.who }
func (p humanPrincipal) ValidCSRF(string) bool { return false }

type fakeVerifier struct {
	results map[string]outbound.EvidenceIntegrityCheckResult
	errs    map[string]error
}

func (v *fakeVerifier) VerifyFresh(_ context.Context, _ inbound.Principal, _, evidenceID string) (outbound.EvidenceIntegrityCheckResult, error) {
	if err, ok := v.errs[evidenceID]; ok {
		return outbound.EvidenceIntegrityCheckResult{}, err
	}
	res, ok := v.results[evidenceID]
	if !ok {
		return outbound.EvidenceIntegrityCheckResult{}, outbound.ErrEvidenceNotFound
	}
	return res, nil
}

func testHuman(t *testing.T) humanPrincipal {
	t.Helper()
	who, err := actor.New(actor.KindHuman, testUserID)
	if err != nil {
		t.Fatal(err)
	}
	return humanPrincipal{who: who}
}

func newTestService() (*appfinding.Service, *memStore, *memAudit, *fakeVerifier) {
	store := newMemStore()
	aud := &memAudit{}
	ver := &fakeVerifier{
		results: map[string]outbound.EvidenceIntegrityCheckResult{
			testEvidenceID1: {
				EvidenceID:     testEvidenceID1,
				ProgramID:      testProgramID,
				AssessmentID:   testAssessmentID,
				CheckID:        "01950000-0000-7000-8000-0000000000c1",
				SHA256:         sha256.Sum256([]byte("inert-fixture-evidence-1")),
				IntegrityState: evidence.IntegrityOK,
				Result:         evidence.ResultMatch,
				CheckedAt:      time.Now().UTC(),
			},
		},
		errs: map[string]error{},
	}
	seq := 100
	svc := appfinding.New(appfinding.Deps{
		Store:            store,
		EvidenceVerifier: ver,
		Audit:            aud,
		Tx:               memTx{},
		NewID: func() string {
			seq++
			return fmt.Sprintf("01950000-0000-7000-8000-%012d", seq)
		},
		Now: func() time.Time { return time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC) },
	})
	return svc, store, aud, ver
}

func TestDuplicateObservationAddsEvidenceWithoutChangingStatus(t *testing.T) {
	svc, store, _, _ := newTestService()
	ctx := context.Background()

	// 1. Initial tool observation creates Candidate
	f1, created, err := svc.IngestObservation(ctx, appfinding.IngestInput{
		ProgramID:          testProgramID,
		AssessmentID:       testAssessmentID,
		AssetID:            testAssetID,
		CanonicalTarget:    "https://lab.example.test/api/items",
		VulnerabilityClass: "idor",
		ParameterName:      "id",
		Title:              "Possible IDOR on /api/items",
		Origin:             finding.OriginTool,
		ActorKind:          finding.ActorTool,
		ActorRef:           "tool:ffuf",
		EvidenceID:         testEvidenceID1,
		RequestID:          testRequestID,
	})
	if err != nil || !created {
		t.Fatalf("IngestObservation 1 = (%v, %v, %v), want created=true", f1.ID, created, err)
	}
	if f1.Status != finding.StatusCandidate {
		t.Fatalf("status = %q, want candidate", f1.Status)
	}

	// Move Candidate -> Needs Review -> False Positive
	if _, err := svc.Transition(ctx, appfinding.TransitionInput{
		FindingID: f1.ID, To: finding.StatusNeedsReview, ActorKind: finding.ActorWorker, ActorRef: "worker:1", RequestID: testRequestID,
	}); err != nil {
		t.Fatalf("auto submit failed: %v", err)
	}
	if _, err := svc.Transition(ctx, appfinding.TransitionInput{
		FindingID: f1.ID, To: finding.StatusFalsePositive, ActorKind: finding.ActorUser, ActorUserID: testUserID, Reason: "unbound actor", RequestID: testRequestID,
	}); !errors.Is(err, inbound.ErrUnauthenticated) {
		t.Fatalf("transition without an authenticated principal = %v, want unauthenticated", err)
	}
	if _, err := svc.Transition(ctx, appfinding.TransitionInput{
		FindingID: f1.ID, To: finding.StatusFalsePositive, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t), Reason: "benign reflection", RequestID: testRequestID,
	}); err != nil {
		t.Fatalf("human false_positive failed: %v", err)
	}

	// 2. Duplicate observation with new evidence MUST NOT change status or reopen
	f2, created2, err := svc.IngestObservation(ctx, appfinding.IngestInput{
		ProgramID:          testProgramID,
		AssessmentID:       testAssessmentID,
		AssetID:            testAssetID,
		CanonicalTarget:    "HTTPS://LAB.EXAMPLE.TEST/api/items",
		VulnerabilityClass: "IDOR",
		ParameterName:      "id",
		Title:              "Duplicate observation",
		Origin:             finding.OriginAI,
		ActorKind:          finding.ActorAI,
		ActorRef:           "ai:triage",
		EvidenceID:         testEvidenceID2,
		RequestID:          testRequestID,
	})
	if err != nil || created2 {
		t.Fatalf("duplicate ingest = (%v, %v, %v), want created=false", f2.ID, created2, err)
	}
	if f2.ID != f1.ID || f2.Status != finding.StatusFalsePositive {
		t.Fatalf("duplicate changed finding: id=%s status=%s", f2.ID, f2.Status)
	}
	links, _ := store.ListEvidenceLinks(ctx, f1.ID)
	if len(links) != 2 {
		t.Fatalf("expected 2 evidence links after duplicate observation, got %d", len(links))
	}
}

func TestNonHumanCannotSetVerifiedAndRefusalIsAudited(t *testing.T) {
	svc, store, aud, _ := newTestService()
	ctx := context.Background()

	f, _, err := svc.IngestObservation(ctx, appfinding.IngestInput{
		ProgramID: testProgramID, AssessmentID: testAssessmentID, AssetID: testAssetID,
		CanonicalTarget: "https://lab.example.test/login", VulnerabilityClass: "sqli",
		Title: "Candidate SQLi", Origin: finding.OriginTool, ActorKind: finding.ActorTool, ActorRef: "tool:scanner",
		EvidenceID: testEvidenceID1, RequestID: testRequestID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = svc.Transition(ctx, appfinding.TransitionInput{
		FindingID: f.ID, To: finding.StatusNeedsReview, ActorKind: finding.ActorWorker, ActorRef: "worker:1", RequestID: testRequestID,
	})
	_, _ = svc.Transition(ctx, appfinding.TransitionInput{
		FindingID: f.ID, To: finding.StatusAwaitingHumanVerification, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t), Reason: "ready for verify", RequestID: testRequestID,
	})
	val, err := svc.RecordValidation(ctx, appfinding.RecordValidationInput{
		FindingID: f.ID, Kind: finding.ValidationManualReview, Result: finding.ResultReproduced,
		Origin: finding.OriginHuman, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t),
		Notes: "reproduced in lab", EvidenceIDs: []string{testEvidenceID1}, RequestID: testRequestID,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, actorKind := range []finding.ActorKind{finding.ActorAI, finding.ActorWorker, finding.ActorTool} {
		t.Run("Verify denied for "+string(actorKind), func(t *testing.T) {
			before := len(aud.events)
			_, err := svc.Verify(ctx, appfinding.VerifyInput{
				FindingID:    f.ID,
				ActorKind:    actorKind,
				ActorRef:     string(actorKind) + ":bot",
				ValidationID: val.ID,
				EvidenceIDs:  []string{testEvidenceID1},
				Notes:        "automated claim",
				RequestID:    testRequestID,
			})
			if !errors.Is(err, finding.ErrActorForbidden) {
				t.Fatalf("Verify(%s) err = %v, want ErrActorForbidden", actorKind, err)
			}
			if len(aud.events) != before+1 {
				t.Fatalf("expected 1 audit event for refused %s Verify, got %d", actorKind, len(aud.events)-before)
			}
			ev, _ := aud.last()
			if ev.Action() != "finding.verified" || ev.Outcome() != audit.Denied {
				t.Fatalf("audit event = (%s, %s), want (finding.verified, denied)", ev.Action(), ev.Outcome())
			}
			got, _ := store.GetForUpdate(ctx, f.ID)
			if got.Status != finding.StatusAwaitingHumanVerification {
				t.Fatalf("status mutated on refused Verify: %s", got.Status)
			}
		})

		t.Run("Transition to Verified denied for "+string(actorKind), func(t *testing.T) {
			before := len(aud.events)
			_, err := svc.Transition(ctx, appfinding.TransitionInput{
				FindingID:    f.ID,
				To:           finding.StatusVerified,
				ActorKind:    actorKind,
				ActorRef:     string(actorKind) + ":bot",
				ValidationID: val.ID,
				Reason:       "automated verify",
				RequestID:    testRequestID,
			})
			if !errors.Is(err, finding.ErrActorForbidden) {
				t.Fatalf("Transition(%s -> verified) err = %v, want ErrActorForbidden", actorKind, err)
			}
			if len(aud.events) != before+1 {
				t.Fatalf("expected audit event on refused Transition -> verified")
			}
			ev, _ := aud.last()
			if ev.Action() != "finding.verified" || ev.Outcome() != audit.Denied {
				t.Fatalf("audit event = (%s, %s), want (finding.verified, denied)", ev.Action(), ev.Outcome())
			}
		})
	}
}

func TestHumanVerificationRequiresValidationAndIntactEvidence(t *testing.T) {
	svc, store, aud, ver := newTestService()
	ctx := context.Background()
	who, err := actor.New(actor.KindHuman, testUserID)
	if err != nil {
		t.Fatal(err)
	}
	principal := humanPrincipal{who: who}

	f, _, _ := svc.IngestObservation(ctx, appfinding.IngestInput{
		ProgramID: testProgramID, AssessmentID: testAssessmentID, AssetID: testAssetID,
		CanonicalTarget: "https://lab.example.test/profile", VulnerabilityClass: "xss",
		Title: "Reflected XSS", Origin: finding.OriginHuman, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t),
		RequestID: testRequestID,
	})
	_, _ = svc.Transition(ctx, appfinding.TransitionInput{
		FindingID: f.ID, To: finding.StatusNeedsReview, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t), Reason: "triage", RequestID: testRequestID,
	})
	_, _ = svc.Transition(ctx, appfinding.TransitionInput{
		FindingID: f.ID, To: finding.StatusAwaitingHumanVerification, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t), Reason: "reproduced", RequestID: testRequestID,
	})

	// 1. Missing validation record refused
	if _, err := svc.Verify(ctx, appfinding.VerifyInput{
		Principal: principal,
		FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
		ValidationID: "", EvidenceIDs: []string{testEvidenceID1}, Notes: "no validation", RequestID: testRequestID,
	}); !errors.Is(err, finding.ErrValidationRequired) {
		t.Fatalf("Verify without validation = %v, want ErrValidationRequired", err)
	}

	// Record valid validation
	val, err := svc.RecordValidation(ctx, appfinding.RecordValidationInput{
		FindingID: f.ID, Kind: finding.ValidationManualReview, Result: finding.ResultReproduced,
		Origin: finding.OriginHuman, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t),
		Notes: "confirmed manually", EvidenceIDs: []string{testEvidenceID1}, RequestID: testRequestID,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a legacy recommendation with linked evidence cannot verify", func(t *testing.T) {
		legacy := val
		legacy.IsRecommendation = true
		store.validations[val.ID] = legacy
		t.Cleanup(func() { store.validations[val.ID] = val })
		if _, err := svc.Verify(ctx, appfinding.VerifyInput{
			Principal: principal, FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
			ValidationID: val.ID, EvidenceIDs: []string{testEvidenceID1}, Notes: "review fixture", RequestID: testRequestID,
		}); !errors.Is(err, finding.ErrValidationRequired) {
			t.Fatalf("recommendation accepted as verification basis: %v", err)
		}
	})

	// 2. Missing evidence file refused
	ver.errs[testEvidenceID1] = outbound.ErrEvidenceNotFound
	if _, err := svc.Verify(ctx, appfinding.VerifyInput{
		Principal: principal,
		FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
		ValidationID: val.ID, EvidenceIDs: []string{testEvidenceID1}, Notes: "missing file", RequestID: testRequestID,
	}); !errors.Is(err, appfinding.ErrEvidenceIntegrityFailed) {
		t.Fatalf("Verify with missing evidence = %v, want ErrEvidenceIntegrityFailed", err)
	}
	delete(ver.errs, testEvidenceID1)

	// 3. Corrupted evidence (hash mismatch / compromised) refused
	orig := ver.results[testEvidenceID1]
	corrupted := orig
	corrupted.Result = evidence.ResultHashMismatch
	corrupted.IntegrityState = evidence.Compromised
	ver.results[testEvidenceID1] = corrupted
	if _, err := svc.Verify(ctx, appfinding.VerifyInput{
		Principal: principal,
		FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
		ValidationID: val.ID, EvidenceIDs: []string{testEvidenceID1}, Notes: "corrupted file", RequestID: testRequestID,
	}); !errors.Is(err, appfinding.ErrEvidenceIntegrityFailed) {
		t.Fatalf("Verify with corrupted evidence = %v, want ErrEvidenceIntegrityFailed", err)
	}
	ver.results[testEvidenceID1] = orig
	t.Run("user ID alone cannot authorize verification", func(t *testing.T) {
		if _, err := svc.Verify(ctx, appfinding.VerifyInput{
			FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
			ValidationID: val.ID, EvidenceIDs: []string{testEvidenceID1}, Notes: "untrusted identity", RequestID: testRequestID,
		}); err == nil {
			t.Fatal("verification accepted a user ID without an authenticated principal")
		}
	})
	t.Run("unlinked evidence cannot support this validation", func(t *testing.T) {
		unlinked := orig
		unlinked.EvidenceID = testEvidenceID2
		ver.results[testEvidenceID2] = unlinked
		if _, err := svc.Verify(ctx, appfinding.VerifyInput{
			Principal: principal,
			FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
			ValidationID: val.ID, EvidenceIDs: []string{testEvidenceID2}, Notes: "unlinked fixture", RequestID: testRequestID,
		}); err == nil {
			t.Fatal("verification accepted evidence unlinked to the selected validation")
		}
	})
	t.Run("cannot omit a second item linked to the validation", func(t *testing.T) {
		originalLinks := store.links[f.ID]
		t.Cleanup(func() { store.links[f.ID] = originalLinks })
		if err := store.LinkEvidence(ctx, finding.EvidenceLink{
			FindingID: f.ID, EvidenceID: testEvidenceID2, ProgramID: testProgramID, ValidationID: val.ID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Verify(ctx, appfinding.VerifyInput{
			Principal: principal, FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
			ValidationID: val.ID, EvidenceIDs: []string{testEvidenceID1}, Notes: "partial review", RequestID: testRequestID,
		}); !errors.Is(err, appfinding.ErrEvidenceValidationLink) {
			t.Fatalf("verification with omitted evidence = %v, want evidence-link denial", err)
		}
	})

	// 4. Positive path: intact evidence + human actor + validation record -> Verified!
	verified, err := svc.Verify(ctx, appfinding.VerifyInput{
		Principal: principal,
		FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
		ValidationID: val.ID, EvidenceIDs: []string{testEvidenceID1}, Notes: "verified by researcher", RequestID: testRequestID,
	})
	if err != nil {
		t.Fatalf("Verify positive path failed: %v", err)
	}
	if verified.Status != finding.StatusVerified || verified.VerificationID == "" {
		t.Fatalf("verified finding = (%s, %q)", verified.Status, verified.VerificationID)
	}
	ev, _ := aud.last()
	if ev.Action() != "finding.verified" || ev.Outcome() != audit.Success {
		t.Fatalf("last audit = (%s, %s), want (finding.verified, success)", ev.Action(), ev.Outcome())
	}

	// 5. M14 read contract returns Verified finding with provenance & separate ReportStatus
	forReport, err := svc.ListVerifiedForReport(ctx, testAssessmentID)
	if err != nil || len(forReport) != 1 {
		t.Fatalf("ListVerifiedForReport = (%d, %v), want 1", len(forReport), err)
	}
	if forReport[0].ReportStatus != finding.ReportNotReported {
		t.Fatalf("ReportStatus = %q, want not_reported", forReport[0].ReportStatus)
	}
	if len(forReport[0].Verification.Evidence) != 1 || forReport[0].Verification.Evidence[0].IntegrityCheckID != orig.CheckID {
		t.Fatalf("missing evidence provenance in M14 read contract: %+v", forReport[0].Verification.Evidence)
	}

	// 6. Reopening removes finding from Verified report contract and supersedes verification
	reopened, err := svc.Transition(ctx, appfinding.TransitionInput{
		FindingID: f.ID, To: finding.StatusNeedsReview, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t),
		Reason: "recheck after evidence update", RequestID: testRequestID,
	})
	if err != nil || reopened.Status != finding.StatusNeedsReview || reopened.VerificationID != "" {
		t.Fatalf("reopen = (%s, %q, %v)", reopened.Status, reopened.VerificationID, err)
	}
	afterReopen, _ := svc.ListVerifiedForReport(ctx, testAssessmentID)
	if len(afterReopen) != 0 {
		t.Fatalf("expected 0 verified findings after reopen, got %d", len(afterReopen))
	}
	if store.verifications[verified.VerificationID].SupersededByTransitionID == "" {
		t.Fatal("expected verification to record superseded_by_transition_id on reopen")
	}
}

// A recommendation must never consume the evidence link, so the same evidence
// stays available for a separate authoritative human review (D-75). A crafted
// kind=automated_recommendation + evidenceIds request must not, by itself,
// leave the finding verifiable.
func TestRecommendationDoesNotConsumeEvidenceLink(t *testing.T) {
	svc, store, _, _ := newTestService()
	ctx := context.Background()

	f, _, err := svc.IngestObservation(ctx, appfinding.IngestInput{
		ProgramID: testProgramID, AssessmentID: testAssessmentID, AssetID: testAssetID,
		CanonicalTarget: "https://lab.example.test/profile", VulnerabilityClass: "xss",
		Title: "Reflected XSS", Origin: finding.OriginHuman, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t),
		RequestID: testRequestID,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, to := range []finding.Status{finding.StatusNeedsReview, finding.StatusAwaitingHumanVerification} {
		if _, err := svc.Transition(ctx, appfinding.TransitionInput{
			FindingID: f.ID, To: to, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t), Reason: "triage", RequestID: testRequestID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	rec, err := svc.RecordValidation(ctx, appfinding.RecordValidationInput{
		FindingID: f.ID, Kind: finding.ValidationAutomatedRecommendation, Result: finding.ResultInconclusive,
		Origin: finding.OriginAI, ActorKind: finding.ActorAI, ActorRef: "ai:triage",
		Notes: "automated candidate", EvidenceIDs: []string{testEvidenceID1}, RequestID: testRequestID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rec.IsRecommendation {
		t.Fatal("automated recommendation record not marked IsRecommendation")
	}
	links, _ := store.ListEvidenceLinks(ctx, f.ID)
	if len(links) != 0 {
		t.Fatalf("recommendation consumed %d evidence link(s), want 0", len(links))
	}
	if _, err := svc.Verify(ctx, appfinding.VerifyInput{
		Principal: testHuman(t), FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
		ValidationID: rec.ID, EvidenceIDs: []string{testEvidenceID1}, Notes: "review", RequestID: testRequestID,
	}); !errors.Is(err, finding.ErrValidationRequired) {
		t.Fatalf("recommendation accepted as verification basis: %v", err)
	}

	// The same evidence is still free for a human review that reaches Verified.
	human, err := svc.RecordValidation(ctx, appfinding.RecordValidationInput{
		FindingID: f.ID, Kind: finding.ValidationManualReview, Result: finding.ResultReproduced,
		Origin: finding.OriginHuman, ActorKind: finding.ActorUser, ActorUserID: testUserID, Principal: testHuman(t),
		Notes: "human review", EvidenceIDs: []string{testEvidenceID1}, RequestID: testRequestID,
	})
	if err != nil {
		t.Fatalf("human review after recommendation was blocked: %v", err)
	}
	if human.IsRecommendation {
		t.Fatal("human manual review marked as recommendation")
	}
	verified, err := svc.Verify(ctx, appfinding.VerifyInput{
		Principal: testHuman(t), FindingID: f.ID, ActorKind: finding.ActorUser, ActorUserID: testUserID,
		ValidationID: human.ID, EvidenceIDs: []string{testEvidenceID1}, Notes: "verified", RequestID: testRequestID,
	})
	if err != nil || verified.Status != finding.StatusVerified {
		t.Fatalf("human review after recommendation did not reach verified: (%s, %v)", verified.Status, err)
	}
}
