package inbound

import (
	"context"
	"errors"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
)

var ErrForbidden = errors.New("forbidden")

type ProgramView struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description,omitempty"`
	Status         string    `json:"status"`
	RulesVersionID string    `json:"rulesVersionId,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

type TargetView struct {
	ID             string    `json:"id"`
	ProgramID      string    `json:"programId"`
	Kind           string    `json:"kind"`
	CanonicalValue string    `json:"canonicalValue"`
	DisplayValue   string    `json:"displayValue"`
	CreatedAt      time.Time `json:"createdAt"`
}

type ScopeVersionView struct {
	ID             string    `json:"id"`
	ProgramID      string    `json:"programId"`
	VersionNo      int       `json:"versionNo"`
	RulesVersionID string    `json:"rulesVersionId"`
	Reason         string    `json:"reason"`
	CreatedAt      time.Time `json:"createdAt"`
}

type AssessmentView struct {
	ID                  string    `json:"id"`
	ProgramID           string    `json:"programId"`
	Name                string    `json:"name"`
	Description         string    `json:"description,omitempty"`
	Status              string    `json:"status"`
	CurrentValidationID string    `json:"currentValidationId,omitempty"`
	ValidationCurrent   bool      `json:"validationCurrent"`
	TargetCount         int       `json:"targetCount"`
	EvidenceCount       int       `json:"evidenceCount"`
	FindingCount        int       `json:"findingCount"`
	ReportCount         int       `json:"reportCount"`
	Version             int       `json:"version"`
	CreatedAt           time.Time `json:"createdAt"`
}

type AssetView struct {
	ID             string    `json:"id"`
	ProgramID      string    `json:"programId"`
	Kind           string    `json:"kind"`
	CanonicalValue string    `json:"canonicalValue"`
	ScopeDecision  string    `json:"scopeDecision"`
	Origin         string    `json:"origin"`
	LastSeenAt     time.Time `json:"lastSeenAt"`
}

type FindingView struct {
	ID                 string    `json:"id"`
	ProgramID          string    `json:"programId"`
	AssessmentID       string    `json:"assessmentId"`
	Title              string    `json:"title"`
	VulnerabilityClass string    `json:"vulnerabilityClass"`
	AssetID            string    `json:"assetId,omitempty"`
	EndpointID         string    `json:"endpointId,omitempty"`
	ParameterName      string    `json:"parameterName,omitempty"`
	Description        string    `json:"description,omitempty"`
	Origin             string    `json:"origin"`
	Status             string    `json:"status"`
	VerificationID     string    `json:"verificationId,omitempty"`
	ReportStatus       string    `json:"reportStatus"`
	Version            int       `json:"version"`
	CreatedAt          time.Time `json:"createdAt"`
}

// InventorySourceView reports whether a prepared offline inventory source
// exists for the assessment's program, and its raw content when it does.
type InventorySourceView struct {
	Available bool   `json:"available"`
	ProgramID string `json:"programId,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Content   string `json:"content,omitempty"`
}

type FindingValidationView struct {
	ID               string    `json:"id"`
	FindingID        string    `json:"findingId"`
	Kind             string    `json:"kind"`
	Result           string    `json:"result"`
	IsRecommendation bool      `json:"isRecommendation"`
	Origin           string    `json:"origin"`
	Notes            string    `json:"notes,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
}

type AIProviderView struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Adapter    string `json:"adapter"`
	Endpoint   string `json:"endpoint"`
	Model      string `json:"model"`
	Locality   string `json:"locality"`
	Disclosure string `json:"disclosure"`
	Enabled    bool   `json:"enabled"`
}

type AIOutputView struct {
	ID                string    `json:"id"`
	AssessmentID      string    `json:"assessmentId"`
	ProviderID        string    `json:"providerId"`
	Kind              string    `json:"kind"`
	Origin            string    `json:"origin"`
	IsRecommendation  bool      `json:"isRecommendation"`
	Summary           string    `json:"summary"`
	RecommendedAction string    `json:"recommendedAction"`
	EvidenceIDs       []string  `json:"evidenceIds,omitempty"`
	CreatedAt         time.Time `json:"createdAt"`
}

type CreateProgramReq struct {
	Name         string `json:"name"`
	Description  string `json:"description"`
	ReferenceURL string `json:"referenceUrl"`
	RulesText    string `json:"rulesText"`
}

type CreateTargetReq struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type ScopeRuleReq struct {
	Kind    string `json:"kind"`
	Exclude bool   `json:"exclude"`
	Value   string `json:"value"`
	Ports   string `json:"ports"`
}

type PublishScopeReq struct {
	RulesVersionID string         `json:"rulesVersionId"`
	Rules          []ScopeRuleReq `json:"rules"`
	Reason         string         `json:"reason"`
}

type CreateAssessmentReq struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	TargetIDs   []string `json:"targetIds"`
}

type RecordTargetValidationReq struct {
	AttestationKind string `json:"attestationKind"`
	Port            uint16 `json:"port"`
}

type CreateFindingReq struct {
	Title              string `json:"title"`
	VulnerabilityClass string `json:"vulnerabilityClass"`
	CanonicalTarget    string `json:"canonicalTarget"`
	ParameterName      string `json:"parameterName"`
	Description        string `json:"description"`
	AssetID            string `json:"assetId"`
	EvidenceID         string `json:"evidenceId"`
}

type FindingReviewOutcomeReq struct {
	Outcome string `json:"outcome"` // inconclusive, false_positive, not_reproducible, awaiting_human_verification
	Reason  string `json:"reason"`
}

type FindingValidationReq struct {
	Kind           string   `json:"kind"` // manual_review, reproduction_replay
	Result         string   `json:"result"`
	Notes          string   `json:"notes"`
	EvidenceIDs    []string `json:"evidenceIds"`
	ExpectedMarker string   `json:"expectedMarker"` // optional: triggers M22b stored-evidence classification
}

type VerifyFindingReq struct {
	ValidationID string   `json:"validationId"`
	EvidenceIDs  []string `json:"evidenceIds"`
	Notes        string   `json:"notes"`
}

type CreateAIProviderReq struct {
	Label    string `json:"label"`
	Adapter  string `json:"adapter"`
	Endpoint string `json:"endpoint"`
	Model    string `json:"model"`
	Locality string `json:"locality"`
}

type RequestAIAnalysisReq struct {
	ProviderID   string   `json:"providerId"`
	ProposalType string   `json:"proposalType"` // asset_analysis, test_recommendation, evidence_interpretation
	EvidenceIDs  []string `json:"evidenceIds"`
}

// Workflow is the inbound application port connecting the M24 browser UI to
// the existing M16/M18/M20/M21/M22/M22b/M23 use cases over existing OpenAPI routes.
type CaptureWorkflowEvidenceReq struct {
	Content string `json:"content"`
}

type ImportWorkflowObservationsReq struct {
	RootDomain string   `json:"rootDomain"`
	Hosts      []string `json:"hosts"`
}

type Workflow interface {
	CaptureWorkflowEvidence(context.Context, Principal, string, CaptureWorkflowEvidenceReq, string) (evidence.Record, error)
	ImportWorkflowObservations(context.Context, Principal, string, ImportWorkflowObservationsReq, string) (int, error)
	ReadInventorySource(context.Context, Principal, string) (InventorySourceView, error)

	ListPrograms(ctx context.Context, p Principal) ([]ProgramView, error)
	CreateProgram(ctx context.Context, p Principal, in CreateProgramReq, requestID string) (ProgramView, error)

	ListTargets(ctx context.Context, p Principal, programID string) ([]TargetView, error)
	CreateTarget(ctx context.Context, p Principal, programID string, in CreateTargetReq, requestID string) (TargetView, error)

	ListScopeVersions(ctx context.Context, p Principal, programID string) ([]ScopeVersionView, error)
	PublishScopeVersion(ctx context.Context, p Principal, programID string, in PublishScopeReq, requestID string) (ScopeVersionView, error)

	ListAssessments(ctx context.Context, p Principal, programID string) ([]AssessmentView, error)
	CreateAssessment(ctx context.Context, p Principal, programID string, in CreateAssessmentReq, requestID string) (AssessmentView, error)
	GetAssessmentStatus(ctx context.Context, p Principal, assessmentID string) (AssessmentView, error)
	RecordTargetValidation(ctx context.Context, p Principal, assessmentID string, in RecordTargetValidationReq, requestID string) (string, error)
	TransitionAssessment(ctx context.Context, p Principal, assessmentID, action, reason, requestID string) (AssessmentView, error)

	ListAssets(ctx context.Context, p Principal, programID string) ([]AssetView, error)
	PromoteAsset(ctx context.Context, p Principal, assetID, assessmentID, requestID string) (AssetView, error)

	ListFindings(ctx context.Context, p Principal, assessmentID string) ([]FindingView, error)
	CreateFinding(ctx context.Context, p Principal, assessmentID string, in CreateFindingReq, requestID string) (FindingView, error)
	SubmitFindingForReview(ctx context.Context, p Principal, findingID, reason, requestID string) (FindingView, error)
	ReviewFindingOutcome(ctx context.Context, p Principal, findingID string, in FindingReviewOutcomeReq, requestID string) (FindingView, error)
	ListFindingValidations(ctx context.Context, p Principal, findingID string) ([]FindingValidationView, error)
	RecordFindingValidation(ctx context.Context, p Principal, findingID string, in FindingValidationReq, requestID string) (FindingValidationView, error)
	VerifyFinding(ctx context.Context, p Principal, findingID string, in VerifyFindingReq, requestID string) (FindingView, error)
	ReopenFinding(ctx context.Context, p Principal, findingID, reason, requestID string) (FindingView, error)

	ListAIProviders(ctx context.Context, p Principal, programID string) ([]AIProviderView, error)
	CreateAIProvider(ctx context.Context, p Principal, in CreateAIProviderReq, requestID string) (AIProviderView, error)
	EnableAIProvider(ctx context.Context, p Principal, programID, providerID, requestID string) (AIProviderView, error)
	RequestAIAnalysis(ctx context.Context, p Principal, assessmentID string, in RequestAIAnalysisReq, requestID string) (AIOutputView, error)
	ListAIOutputs(ctx context.Context, p Principal, assessmentID string) ([]AIOutputView, error)
}
