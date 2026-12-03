package finding_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	appfinding "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
)

type fakeReplayAuth struct {
	validationCurrent bool
	approvalValid     bool
	approvedOpHash    operation.Hash
}

func (a *fakeReplayAuth) CheckValidationCurrent(_ context.Context, _, _ string) (bool, error) {
	return a.validationCurrent, nil
}

func (a *fakeReplayAuth) CheckApprovalForOperation(_ context.Context, _, _ string, opHash operation.Hash) (bool, error) {
	return a.approvalValid && a.approvedOpHash == opHash, nil
}

func TestM22bOfflineReplayAuthorizationAuditAndClassification(t *testing.T) {
	svc, store, aud, _ := newTestService()
	ctx := context.Background()

	f, _, err := svc.IngestObservation(ctx, appfinding.IngestInput{
		ProgramID: testProgramID, AssessmentID: testAssessmentID, AssetID: testAssetID,
		CanonicalTarget: "https://lab.example.test/api/status", VulnerabilityClass: "header_check",
		Title: "Inert header check candidate", Origin: finding.OriginTool, ActorKind: finding.ActorTool, ActorRef: "tool:inert",
		EvidenceID: testEvidenceID1, RequestID: testRequestID,
	})
	if err != nil {
		t.Fatal(err)
	}

	opHash := operation.Hash(sha256.Sum256([]byte("inert-replay-op-v1")))
	auth := &fakeReplayAuth{validationCurrent: true, approvalValid: true, approvedOpHash: opHash}
	runner := appfinding.NewReplayRunner(appfinding.ReplayDeps{
		Findings: svc,
		Auth:     auth,
		Audit:    aud,
		NewID:    func() string { return "01950000-0000-7000-8000-000000000777" },
	})

	baseIn := appfinding.ReplayInput{
		FindingID:      f.ID,
		AssessmentID:   testAssessmentID,
		ProgramID:      testProgramID,
		Principal:      testHuman(t),
		ActorKind:      finding.ActorUser,
		ActorUserID:    testUserID,
		ApprovalID:     "01950000-0000-7000-8000-000000000501",
		OperationHash:  opHash,
		ExpectedMarker: "INERT_MARKER_OK",
		RequestID:      testRequestID,
	}

	// 1. Stale validation denies replay before recording a recommendation and audits denial
	auth.validationCurrent = false
	if _, err := runner.Run(ctx, baseIn); !errors.Is(err, appfinding.ErrReplayValidationStale) {
		t.Fatalf("stale validation replay = %v, want ErrReplayValidationStale", err)
	}
	if ev, ok := aud.last(); !ok || ev.Action() != "finding.replay_requested" || ev.Outcome() != audit.Denied {
		t.Fatalf("expected denied audit for stale validation, got (%v, %v)", ev.Action(), ev.Outcome())
	}
	auth.validationCurrent = true

	// 2. Missing or mismatched approval denies replay before recording a recommendation
	auth.approvalValid = false
	if _, err := runner.Run(ctx, baseIn); !errors.Is(err, appfinding.ErrReplayApprovalRequired) {
		t.Fatalf("invalid approval replay = %v, want ErrReplayApprovalRequired", err)
	}
	auth.approvalValid = true

	// 3. Non-human actor denied
	aiIn := baseIn
	aiIn.ActorKind = finding.ActorAI
	aiIn.ActorUserID = ""
	aiIn.ActorRef = "ai:bot"
	if _, err := runner.Run(ctx, aiIn); !errors.Is(err, finding.ErrActorForbidden) {
		t.Fatalf("AI replay = %v, want ErrActorForbidden", err)
	}

	// 4. Failed reproduction (deterministic synthetic 200 without marker) -> ResultNotReproduced
	baseIn.Response = appfinding.SyntheticReplayResponse{StatusCode: 200, Body: "normal benign response"}
	baseIn.ResponseError = nil
	notRepro, err := runner.Run(ctx, baseIn)
	if err != nil {
		t.Fatalf("failed reproduction run error: %v", err)
	}
	if notRepro.Result != finding.ResultNotReproduced || notRepro.Kind != finding.ValidationReproductionReplay {
		t.Fatalf("failed reproduction = (%s, %s), want (not_reproduced, reproduction_replay)", notRepro.Result, notRepro.Kind)
	}

	// 5. Inconclusive (transport error or 5xx/truncated synthetic response) -> ResultInconclusive (distinct from not_reproduced!)
	baseIn.ResponseError = errors.New("synthetic timeout")
	inc1, err := runner.Run(ctx, baseIn)
	if err != nil {
		t.Fatalf("inconclusive transport err run error: %v", err)
	}
	if inc1.Result != finding.ResultInconclusive {
		t.Fatalf("transport error result = %s, want inconclusive", inc1.Result)
	}

	baseIn.ResponseError = nil
	baseIn.Response = appfinding.SyntheticReplayResponse{StatusCode: 503, Body: "service unavailable"}
	inc2, err := runner.Run(ctx, baseIn)
	if err != nil {
		t.Fatalf("inconclusive 503 run error: %v", err)
	}
	if inc2.Result != finding.ResultInconclusive {
		t.Fatalf("503 result = %s, want inconclusive", inc2.Result)
	}
	if notRepro.Result == inc1.Result {
		t.Fatal("failed reproduction must be distinct from inconclusive")
	}

	// 6. Inert marker match -> ResultReproduced, and finding status NEVER becomes Verified!
	baseIn.Response = appfinding.SyntheticReplayResponse{StatusCode: 200, Body: "synthetic header INERT_MARKER_OK"}
	repro, err := runner.Run(ctx, baseIn)
	if err != nil {
		t.Fatalf("reproduced run error: %v", err)
	}
	if repro.Result != finding.ResultReproduced {
		t.Fatalf("marker match result = %s, want reproduced", repro.Result)
	}
	if !repro.IsRecommendation {
		t.Fatal("a synthetic result must not be a verification basis")
	}
	got, _ := store.GetForUpdate(ctx, f.ID)
	if got.Status == finding.StatusVerified {
		t.Fatal("replay must NEVER transition a finding to Verified")
	}
}
