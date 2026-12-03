package finding_test

import (
	"bytes"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
)

func TestAllSevenStatusesOfD75AreValid(t *testing.T) {
	want := []finding.Status{
		finding.StatusCandidate,
		finding.StatusNeedsReview,
		finding.StatusInconclusive,
		finding.StatusFalsePositive,
		finding.StatusNotReproducible,
		finding.StatusAwaitingHumanVerification,
		finding.StatusVerified,
	}
	if len(want) != 7 {
		t.Fatalf("expected 7 statuses, got %d", len(want))
	}
	for _, s := range want {
		got, err := finding.ParseStatus(string(s))
		if err != nil || got != s {
			t.Fatalf("ParseStatus(%q) = (%q, %v), want (%q, nil)", s, got, err, s)
		}
	}
	for _, bad := range []string{"", "validated", "confirmed", "closed", "VERIFIED"} {
		if _, err := finding.ParseStatus(bad); err == nil {
			t.Fatalf("ParseStatus(%q) succeeded, want error", bad)
		}
	}
}

func TestReportStatusIsSeparateFromLifecycleStatus(t *testing.T) {
	for _, rs := range []finding.ReportStatus{
		finding.ReportNotReported,
		finding.ReportInDraft,
		finding.ReportInFinal,
	} {
		got, err := finding.ParseReportStatus(string(rs))
		if err != nil || got != rs {
			t.Fatalf("ParseReportStatus(%q) = (%q, %v)", rs, got, err)
		}
		if _, err := finding.ParseStatus(string(rs)); err == nil {
			t.Fatalf("report status %q must not be a lifecycle status", rs)
		}
	}
	if _, err := finding.ParseReportStatus("verified"); err == nil {
		t.Fatal("lifecycle status 'verified' must not be a valid report status")
	}
}

func TestTransitionTableFollowsD75(t *testing.T) {
	type tc struct {
		name         string
		from         finding.Status // empty means creation
		to           finding.Status
		actorKind    finding.ActorKind
		reason       string
		validationID string
		wantErr      bool
	}
	cases := []tc{
		// Automation: create -> candidate, candidate -> needs_review ONLY
		{"ai create candidate", "", finding.StatusCandidate, finding.ActorAI, "", "", false},
		{"worker create candidate", "", finding.StatusCandidate, finding.ActorWorker, "", "", false},
		{"tool create candidate", "", finding.StatusCandidate, finding.ActorTool, "", "", false},
		{"user create candidate", "", finding.StatusCandidate, finding.ActorUser, "", "", false},
		{"ai candidate to needs_review", finding.StatusCandidate, finding.StatusNeedsReview, finding.ActorAI, "", "", false},
		{"worker candidate to needs_review", finding.StatusCandidate, finding.StatusNeedsReview, finding.ActorWorker, "", "", false},
		{"tool candidate to needs_review", finding.StatusCandidate, finding.StatusNeedsReview, finding.ActorTool, "", "", false},

		// Automation CANNOT verify or perform human transitions
		{"ai cannot create verified", "", finding.StatusVerified, finding.ActorAI, "x", "val-1", true},
		{"ai cannot verify", finding.StatusAwaitingHumanVerification, finding.StatusVerified, finding.ActorAI, "x", "val-1", true},
		{"worker cannot verify", finding.StatusAwaitingHumanVerification, finding.StatusVerified, finding.ActorWorker, "x", "val-1", true},
		{"tool cannot verify", finding.StatusAwaitingHumanVerification, finding.StatusVerified, finding.ActorTool, "x", "val-1", true},
		{"ai cannot move needs_review to awaiting", finding.StatusNeedsReview, finding.StatusAwaitingHumanVerification, finding.ActorAI, "x", "", true},
		{"worker cannot mark false_positive", finding.StatusNeedsReview, finding.StatusFalsePositive, finding.ActorWorker, "x", "", true},
		{"tool cannot reopen verified", finding.StatusVerified, finding.StatusNeedsReview, finding.ActorTool, "x", "", true},

		// Human transitions (require non-empty reason when from != "")
		{"user needs_review to inconclusive", finding.StatusNeedsReview, finding.StatusInconclusive, finding.ActorUser, "needs more proof", "", false},
		{"user needs_review to false_positive", finding.StatusNeedsReview, finding.StatusFalsePositive, finding.ActorUser, "waf block", "", false},
		{"user needs_review to not_reproducible", finding.StatusNeedsReview, finding.StatusNotReproducible, finding.ActorUser, "cannot reproduce", "", false},
		{"user needs_review to awaiting", finding.StatusNeedsReview, finding.StatusAwaitingHumanVerification, finding.ActorUser, "reproduced in lab", "", false},
		{"user awaiting to needs_review", finding.StatusAwaitingHumanVerification, finding.StatusNeedsReview, finding.ActorUser, "needs rework", "", false},
		{"user awaiting to verified with validation", finding.StatusAwaitingHumanVerification, finding.StatusVerified, finding.ActorUser, "confirmed manually", "01950000-0000-7000-8000-000000000001", false},
		{"user awaiting to verified without validation fails", finding.StatusAwaitingHumanVerification, finding.StatusVerified, finding.ActorUser, "confirmed manually", "", true},
		{"user cannot jump needs_review to verified", finding.StatusNeedsReview, finding.StatusVerified, finding.ActorUser, "shortcut", "01950000-0000-7000-8000-000000000001", true},
		{"user cannot transition without reason", finding.StatusNeedsReview, finding.StatusFalsePositive, finding.ActorUser, "", "", true},

		// Reopening back to needs_review (human only, with reason)
		{"user reopens inconclusive", finding.StatusInconclusive, finding.StatusNeedsReview, finding.ActorUser, "new evidence", "", false},
		{"user reopens false_positive", finding.StatusFalsePositive, finding.StatusNeedsReview, finding.ActorUser, "retested", "", false},
		{"user reopens not_reproducible", finding.StatusNotReproducible, finding.StatusNeedsReview, finding.ActorUser, "env fixed", "", false},
		{"user reopens verified", finding.StatusVerified, finding.StatusNeedsReview, finding.ActorUser, "evidence compromised", "", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := finding.ValidateTransition(finding.TransitionRequest{
				From:         c.from,
				To:           c.to,
				ActorKind:    c.actorKind,
				Reason:       c.reason,
				ValidationID: c.validationID,
			})
			if (err != nil) != c.wantErr {
				t.Fatalf("ValidateTransition() err = %v, wantErr = %v", err, c.wantErr)
			}
		})
	}
}

func TestComputeKeyIsDeterministicAndCanonical(t *testing.T) {
	k1, err := finding.ComputeKey(finding.KeyInput{
		AssessmentID:       "01950000-0000-7000-8000-000000000010",
		CanonicalTarget:    "HTTPS://API.EXAMPLE.TEST:443/v1/users",
		VulnerabilityClass: " IDOR ",
		ParameterName:      "user_id",
	})
	if err != nil {
		t.Fatalf("ComputeKey failed: %v", err)
	}
	if len(k1) != 32 {
		t.Fatalf("key len = %d, want 32", len(k1))
	}

	k2, err := finding.ComputeKey(finding.KeyInput{
		AssessmentID:       "01950000-0000-7000-8000-000000000010",
		CanonicalTarget:    "https://api.example.test:443/v1/users",
		VulnerabilityClass: "idor",
		ParameterName:      "user_id",
	})
	if err != nil {
		t.Fatalf("ComputeKey 2 failed: %v", err)
	}
	if !bytes.Equal(k1[:], k2[:]) {
		t.Fatal("equivalent canonical inputs produced different finding keys")
	}

	// Different parameter must produce different key (no collision / ambiguity)
	k3, err := finding.ComputeKey(finding.KeyInput{
		AssessmentID:       "01950000-0000-7000-8000-000000000010",
		CanonicalTarget:    "https://api.example.test:443/v1/users",
		VulnerabilityClass: "idor",
		ParameterName:      "account_id",
	})
	if err != nil {
		t.Fatalf("ComputeKey 3 failed: %v", err)
	}
	if bytes.Equal(k1[:], k3[:]) {
		t.Fatal("different parameter produced identical finding key")
	}

	// Missing required fields fail closed
	if _, err := finding.ComputeKey(finding.KeyInput{AssessmentID: "", CanonicalTarget: "a", VulnerabilityClass: "xss"}); err == nil {
		t.Fatal("expected error for missing assessment ID")
	}
	if _, err := finding.ComputeKey(finding.KeyInput{AssessmentID: "a", CanonicalTarget: "", VulnerabilityClass: "xss"}); err == nil {
		t.Fatal("expected error for missing canonical target")
	}
	if _, err := finding.ComputeKey(finding.KeyInput{AssessmentID: "a", CanonicalTarget: "b", VulnerabilityClass: ""}); err == nil {
		t.Fatal("expected error for missing vulnerability class")
	}
}

func TestFindingKeyPreservesEndpointCase(t *testing.T) {
	input := finding.KeyInput{AssessmentID: "assessment", CanonicalTarget: "https://fixture.example.test/Items?type=A", VulnerabilityClass: "fixture"}
	target, err := finding.ComputeKey(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, distinct := range []string{"https://fixture.example.test/items?type=A", "https://fixture.example.test/Items?type=a"} {
		input.CanonicalTarget = distinct
		key, err := finding.ComputeKey(input)
		if err != nil || key == target {
			t.Fatalf("case-sensitive endpoint %q collapsed into another finding: %v", distinct, err)
		}
	}
}
