package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// TypedProposalType enumerates the three bounded M23 recommendation kinds.
type TypedProposalType string

const (
	ProposalAssetAnalysis          TypedProposalType = "asset_analysis"
	ProposalTestRecommendation     TypedProposalType = "test_recommendation"
	ProposalEvidenceInterpretation TypedProposalType = "evidence_interpretation"
)

const (
	maxTypedSummaryBytes = 4096
	maxTypedActionBytes  = 2048
	maxEvidenceRefs      = 32
)

// TypedAnalysisInput carries the provenance and raw JSON emitted by a bounded
// AI worker job. It never carries tool execution, approval, or verification
// authority (M23, D-81).
type TypedAnalysisInput struct {
	ProgramID    string
	AssessmentID string
	JobID        string
	ProviderID   string
	WorkerRef    string
	RequestID    string
	RawOutput    []byte
}

// TypedProposal is a validated, provenance-bound M23 recommendation.
// Origin is always "ai" and IsRecommendation is always true.
type TypedProposal struct {
	ID                string
	ProgramID         string
	AssessmentID      string
	JobID             string
	ProviderID        string
	ProposalType      TypedProposalType
	Origin            string
	IsRecommendation  bool
	Summary           string
	RecommendedAction string
	EvidenceIDs       []string
	OutputSHA256      string
}

type rawTypedPayload struct {
	ProposalType      string   `json:"proposalType"`
	Summary           string   `json:"summary"`
	RecommendedAction string   `json:"recommendedAction"`
	EvidenceIDs       []string `json:"evidenceIds,omitempty"`
}

// RecordTypedAnalysis strictly parses and validates a bounded AI worker output
// into a typed M23 recommendation, stamps origin="ai" and isRecommendation=true,
// and audits both accepted and rejected outputs fail-closed.
func (s *Service) RecordTypedAnalysis(ctx context.Context, in TypedAnalysisInput) (TypedProposal, error) {
	if s == nil || s.d.Audit == nil || s.d.NewID == nil {
		return TypedProposal{}, outbound.ErrAIProviderDenied
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return TypedProposal{}, err
	}
	if in.ProgramID == "" || in.AssessmentID == "" || in.JobID == "" || in.ProviderID == "" || in.RequestID == "" {
		return TypedProposal{}, outbound.ErrAIProviderDenied
	}
	who, err := audit.Worker(in.WorkerRef)
	if err != nil {
		return TypedProposal{}, outbound.ErrAIProviderDenied
	}

	parsed, parseErr := parseTypedProposal(in.RawOutput)
	if parseErr != nil {
		if ev, evErr := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "ai.task_requested",
			Outcome:   audit.Denied,
			Reason:    "invalid_ai_output",
			RequestID: in.RequestID,
			Subject: audit.Subject{
				ProgramID:    in.ProgramID,
				AssessmentID: in.AssessmentID,
				JobID:        in.JobID,
				EntityType:   "ai_provider",
				EntityID:     in.ProviderID,
			},
		}); evErr == nil {
			_ = s.d.Audit.Record(ctx, ev)
		}
		return TypedProposal{}, outbound.ErrAIResponseInvalid
	}

	digest := sha256.Sum256(in.RawOutput)
	prop := TypedProposal{
		ID:                s.d.NewID(),
		ProgramID:         in.ProgramID,
		AssessmentID:      in.AssessmentID,
		JobID:             in.JobID,
		ProviderID:        in.ProviderID,
		ProposalType:      TypedProposalType(parsed.ProposalType),
		Origin:            "ai",
		IsRecommendation:  true,
		Summary:           strings.TrimSpace(parsed.Summary),
		RecommendedAction: strings.TrimSpace(parsed.RecommendedAction),
		EvidenceIDs:       append([]string(nil), parsed.EvidenceIDs...),
		OutputSHA256:      hex.EncodeToString(digest[:]),
	}

	ev, err := audit.New(s.d.NewID(), audit.Input{
		Actor:     who,
		Action:    "ai.task_requested",
		Outcome:   audit.Success,
		RequestID: in.RequestID,
		Subject: audit.Subject{
			ProgramID:    in.ProgramID,
			AssessmentID: in.AssessmentID,
			JobID:        in.JobID,
			EntityType:   "ai_provider",
			EntityID:     in.ProviderID,
		},
		Detail: map[string]any{
			"proposalId":       prop.ID,
			"proposalType":     string(prop.ProposalType),
			"origin":           prop.Origin,
			"isRecommendation": prop.IsRecommendation,
			"evidenceCount":    len(prop.EvidenceIDs),
			"outputSha256":     prop.OutputSHA256,
		},
	})
	if err != nil {
		return TypedProposal{}, err
	}
	if err := s.d.Audit.Require(ctx, ev); err != nil {
		return TypedProposal{}, err
	}
	return prop, nil
}

func parseTypedProposal(raw []byte) (rawTypedPayload, error) {
	if len(raw) == 0 || len(raw) > maxPayloadBytes || !utf8.Valid(raw) {
		return rawTypedPayload{}, outbound.ErrAIResponseInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p rawTypedPayload
	if err := dec.Decode(&p); err != nil {
		return rawTypedPayload{}, outbound.ErrAIResponseInvalid
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return rawTypedPayload{}, outbound.ErrAIResponseInvalid
	}
	switch TypedProposalType(p.ProposalType) {
	case ProposalAssetAnalysis, ProposalTestRecommendation, ProposalEvidenceInterpretation:
	default:
		return rawTypedPayload{}, outbound.ErrAIResponseInvalid
	}
	if strings.TrimSpace(p.Summary) == "" || len(p.Summary) > maxTypedSummaryBytes || strings.ContainsRune(p.Summary, 0) {
		return rawTypedPayload{}, outbound.ErrAIResponseInvalid
	}
	if strings.TrimSpace(p.RecommendedAction) == "" || len(p.RecommendedAction) > maxTypedActionBytes || strings.ContainsRune(p.RecommendedAction, 0) {
		return rawTypedPayload{}, outbound.ErrAIResponseInvalid
	}
	if len(p.EvidenceIDs) > maxEvidenceRefs {
		return rawTypedPayload{}, outbound.ErrAIResponseInvalid
	}
	if TypedProposalType(p.ProposalType) == ProposalEvidenceInterpretation && len(p.EvidenceIDs) == 0 {
		return rawTypedPayload{}, outbound.ErrAIResponseInvalid
	}
	for _, id := range p.EvidenceIDs {
		if strings.TrimSpace(id) == "" || strings.ContainsRune(id, 0) {
			return rawTypedPayload{}, outbound.ErrAIResponseInvalid
		}
	}
	return p, nil
}
