package outbound

import (
	"context"
	"time"
)

type ProgramListRow struct {
	ID             string
	Name           string
	Description    string
	Status         string
	RulesVersionID string
	CreatedAt      time.Time
}

type TargetListRow struct {
	ID             string
	ProgramID      string
	Kind           string
	CanonicalValue string
	DisplayValue   string
	CreatedAt      time.Time
}

type ScopeVersionListRow struct {
	ID             string
	ProgramID      string
	VersionNo      int
	RulesVersionID string
	Reason         string
	CreatedAt      time.Time
}

type AssessmentListRow struct {
	ID                  string
	ProgramID           string
	Name                string
	Description         string
	Status              string
	CurrentValidationID string
	TargetCount         int
	EvidenceCount       int
	FindingCount        int
	ReportCount         int
	Version             int
	CreatedAt           time.Time
}

type AssetListRow struct {
	ID             string
	ProgramID      string
	Kind           string
	CanonicalValue string
	ScopeDecision  string
	Origin         string
	LastSeenAt     time.Time
}

type FindingListRow struct {
	ID                 string
	ProgramID          string
	AssessmentID       string
	Title              string
	VulnerabilityClass string
	AssetID            string
	EndpointID         string
	ParameterName      string
	Description        string
	Origin             string
	Status             string
	VerificationID     string
	ReportStatus       string
	Version            int
	CreatedAt          time.Time
}

type FindingValidationListRow struct {
	ID               string
	FindingID        string
	Kind             string
	Result           string
	IsRecommendation bool
	Origin           string
	Notes            string
	CreatedAt        time.Time
}

type AIProviderListRow struct {
	ID         string
	Label      string
	Adapter    string
	Endpoint   string
	Model      string
	Locality   string
	Disclosure string
	Enabled    bool
}

type AIOutputListRow struct {
	ID                string
	AssessmentID      string
	ProviderID        string
	Kind              string
	Origin            string
	IsRecommendation  bool
	Summary           string
	RecommendedAction string
	EvidenceIDs       []string
	CreatedAt         time.Time
}

// WorkflowReadStore provides BOLA-safe owner-scoped list/read queries for the
// M24 workflow UI without modifying existing domain persistence ports.
type WorkflowReadStore interface {
	ListProgramsByOwner(ctx context.Context, ownerUserID string) ([]ProgramListRow, error)
	ProgramOwnedBy(ctx context.Context, ownerUserID, programID string) (bool, string, error)
	ListTargetsByProgram(ctx context.Context, ownerUserID, programID string) ([]TargetListRow, error)
	ListScopeVersionsByProgram(ctx context.Context, ownerUserID, programID string) ([]ScopeVersionListRow, error)
	ListAssessmentsByProgram(ctx context.Context, ownerUserID, programID string) ([]AssessmentListRow, error)
	ListAssessmentTargets(ctx context.Context, ownerUserID, assessmentID string) ([]TargetListRow, error)
	ListAssetsByProgram(ctx context.Context, ownerUserID, programID string) ([]AssetListRow, error)
	EnsureDefaultAssetForTarget(ctx context.Context, ownerUserID, programID, assessmentID, targetID string) (string, error)
	AssetBoundToAssessment(ctx context.Context, ownerUserID, programID, assessmentID, assetID string) (bool, error)
	ListFindingsByAssessment(ctx context.Context, ownerUserID, assessmentID string) ([]FindingListRow, error)
	FindingOwnedBy(ctx context.Context, ownerUserID, findingID string) (programID, assessmentID string, ok bool, err error)
	ListValidationsByFinding(ctx context.Context, ownerUserID, findingID string) ([]FindingValidationListRow, error)
	ListAIProvidersByOwner(ctx context.Context, ownerUserID, programID string) ([]AIProviderListRow, error)
	ListAIOutputsByAssessment(ctx context.Context, ownerUserID, assessmentID string) ([]AIOutputListRow, error)
}
