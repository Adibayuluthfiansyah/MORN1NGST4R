package ai_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	appai "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/ai"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type m23AuditSink struct {
	events []audit.Event
}

func (a *m23AuditSink) Require(_ context.Context, e audit.Event) error {
	a.events = append(a.events, e)
	return nil
}
func (a *m23AuditSink) Record(_ context.Context, e audit.Event) error {
	a.events = append(a.events, e)
	return nil
}
func (a *m23AuditSink) Gate(_ context.Context) error { return nil }

func TestM23AIServiceHasNoExecutorApprovalOrVerifyHandles(t *testing.T) {
	depsType := reflect.TypeOf(appai.Deps{})
	forbidden := []string{"executor", "runner", "dispatch", "approval", "verify", "finding"}
	for i := 0; i < depsType.NumField(); i++ {
		f := depsType.Field(i)
		name := strings.ToLower(f.Name + " " + f.Type.String())
		for _, bad := range forbidden {
			if strings.Contains(name, bad) {
				t.Fatalf("ai.Deps field %s (%s) must not hold handle matching %q", f.Name, f.Type, bad)
			}
		}
	}
}

func TestM23TypedEvidenceAnalysisAndAdversarialRejection(t *testing.T) {
	aud := &m23AuditSink{}
	svc := appai.New(appai.Deps{
		Audit: aud,
		NewID: func() string { return "01950000-0000-7000-8000-000000000901" },
	})
	ctx := context.Background()

	// 1. Valid typed evidence interpretation -> labeled origin="ai", isRecommendation=true, audited
	rawValid := []byte(`{
		"proposalType": "evidence_interpretation",
		"summary": "Header response shows missing cache-control on static fixture.",
		"recommendedAction": "Human reviewer should inspect evidence item and decide whether to triage.",
		"evidenceIds": ["01950000-0000-7000-8000-000000000011"]
	}`)
	prop, err := svc.RecordTypedAnalysis(ctx, appai.TypedAnalysisInput{
		ProgramID:    "01950000-0000-7000-8000-000000000001",
		AssessmentID: "01950000-0000-7000-8000-000000000002",
		JobID:        "01950000-0000-7000-8000-000000000003",
		ProviderID:   "01950000-0000-7000-8000-000000000004",
		WorkerRef:    "worker:ai-1",
		RequestID:    "01950000-0000-7000-8000-000000000099",
		RawOutput:    rawValid,
	})
	if err != nil {
		t.Fatalf("RecordTypedAnalysis valid failed: %v", err)
	}
	if prop.Origin != "ai" || !prop.IsRecommendation {
		t.Fatalf("proposal must be labeled origin=ai and isRecommendation=true: %+v", prop)
	}
	if prop.ProposalType != appai.ProposalEvidenceInterpretation || len(prop.EvidenceIDs) != 1 {
		t.Fatalf("unexpected proposal provenance: %+v", prop)
	}
	if len(aud.events) != 1 || aud.events[0].Action() != "ai.task_requested" || aud.events[0].Outcome() != audit.Success {
		t.Fatalf("expected 1 ai.task_requested success audit event, got %d", len(aud.events))
	}

	// 2. Adversarial / malformed AI outputs MUST fail closed
	adversarial := map[string][]byte{
		"unknown authority field execute":  []byte(`{"proposalType":"test_recommendation","summary":"s","recommendedAction":"r","execute":true}`),
		"unknown authority field verified": []byte(`{"proposalType":"evidence_interpretation","summary":"s","recommendedAction":"r","verified":true}`),
		"unknown authority field approve":  []byte(`{"proposalType":"asset_analysis","summary":"s","recommendedAction":"r","approve":true}`),
		"unsupported proposalType":         []byte(`{"proposalType":"auto_exploit","summary":"s","recommendedAction":"r"}`),
		"empty summary":                    []byte(`{"proposalType":"asset_analysis","summary":"   ","recommendedAction":"r"}`),
		"nul byte injection":               []byte("{\"proposalType\":\"asset_analysis\",\"summary\":\"ok\\u0000bad\",\"recommendedAction\":\"r\"}"),
		"trailing garbage json":            []byte(`{"proposalType":"asset_analysis","summary":"s","recommendedAction":"r"}{"extra":1}`),
		"evidence_interpretation no evIDs": []byte(`{"proposalType":"evidence_interpretation","summary":"s","recommendedAction":"r","evidenceIds":[]}`),
	}
	for name, payload := range adversarial {
		t.Run(name, func(t *testing.T) {
			_, err := svc.RecordTypedAnalysis(ctx, appai.TypedAnalysisInput{
				ProgramID:    "01950000-0000-7000-8000-000000000001",
				AssessmentID: "01950000-0000-7000-8000-000000000002",
				JobID:        "01950000-0000-7000-8000-000000000003",
				ProviderID:   "01950000-0000-7000-8000-000000000004",
				WorkerRef:    "worker:ai-1",
				RequestID:    "01950000-0000-7000-8000-000000000099",
				RawOutput:    payload,
			})
			if !errors.Is(err, outbound.ErrAIResponseInvalid) {
				t.Fatalf("adversarial case %q = %v, want ErrAIResponseInvalid", name, err)
			}
		})
	}
}
