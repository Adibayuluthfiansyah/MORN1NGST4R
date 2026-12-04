package outbound

import (
	"context"
	"errors"
	"time"
)

var (
	ErrAssessmentNotFound        = errors.New("assessment not found")
	ErrAssessmentTransition      = errors.New("illegal assessment transition")
	ErrAssessmentConflict        = errors.New("assessment version conflict")
	ErrPlanItemNotFound          = errors.New("plan item not found")
	ErrPlanItemNotAccepted       = errors.New("plan item must be accepted before job creation")
	ErrValidationRequired        = errors.New("current target authorization validation is required")
	ErrAddressPolicyRequired     = errors.New("address policy is unavailable")
	ErrJobApprovalRequired       = errors.New("approved approval matching the operation hash is required")
	ErrJobPolicyDenied           = errors.New("scope and policy evaluation denied job creation")
	ErrAssessmentProgramArchived = errors.New("program is archived and read-only")
	ErrAssessmentJobsRunning     = errors.New("assessment cannot complete while jobs are running")
)

// AssessmentDetail is the full persisted state of an assessment (morningstar.assessments).
type AssessmentDetail struct {
	ID                  string
	ProgramID           string
	ProgramStatus       string // active, archived
	OwnerUserID         string
	Name                string
	Description         string
	Status              string // draft, ready, running, paused, completed, cancelled
	ControlState        string // none, stop_requested
	RawEvidenceCapture  bool
	CurrentValidationID string
	CreatedBy           string
	StartedAt           *time.Time
	CompletedAt         *time.Time
	CancelledAt         *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
	Version             int
}

// AssessmentStatusSummary aggregates assessment status and entity counts (M21).
type AssessmentStatusSummary struct {
	AssessmentID        string         `json:"assessmentId"`
	ProgramID           string         `json:"programId"`
	Name                string         `json:"name"`
	Status              string         `json:"status"`
	ControlState        string         `json:"controlState"`
	CurrentValidationID string         `json:"currentValidationId,omitempty"`
	ValidationCurrent   bool           `json:"validationCurrent"`
	TargetCount         int            `json:"targetCount"`
	PlanItemsByStatus   map[string]int `json:"planItemsByStatus"`
	ApprovalsByStatus   map[string]int `json:"approvalsByStatus"`
	JobsByState         map[string]int `json:"jobsByState"`
	FindingsByStatus    map[string]int `json:"findingsByStatus"`
	EvidenceCount       int            `json:"evidenceCount"`
	ReportCount         int            `json:"reportCount"`
	Version             int            `json:"version"`
	CreatedAt           time.Time      `json:"createdAt"`
}

// CreateJobRecord carries the fields written when converting an accepted plan
// item into a queued job at E1 (M21).
type CreateJobRecord struct {
	ID                   string
	ProgramID            string
	AssessmentID         string
	JobKind              string // "tool_operation"
	OperationID          string
	PlanItemID           string
	RiskClass            string // "passive", "low_impact", "intrusive"
	State                string // "queued"
	ApprovalID           string
	ScopeVersionID       string
	ValidationID         string
	MaxExecutionAttempts int
	CreatedBy            string
}

// AssessmentStore persists M21 assessment lifecycle transitions, status
// summaries, plan item acceptance/conversion, and E1 job creation.
type AssessmentStore interface {
	GetAssessment(ctx context.Context, assessmentID string) (AssessmentDetail, error)
	GetAssessmentForUpdate(ctx context.Context, assessmentID string) (AssessmentDetail, error)
	UpdateAssessmentStatus(ctx context.Context, assessmentID, fromStatus, toStatus, currentValidationID, actorUserID, reason, transitionID, requestID string, expectedVersion int, at time.Time) (AssessmentDetail, error)
	GetAssessmentSummary(ctx context.Context, assessmentID string) (AssessmentStatusSummary, error)
	GetPlanItemForUpdate(ctx context.Context, planItemID string) (PlanItemRecord, error)
	AcceptPlanItem(ctx context.Context, planItemID, decidedBy string, at time.Time) (PlanItemRecord, error)
	InsertJobAndConvertPlanItem(ctx context.Context, job CreateJobRecord, transitionID, actorUserID string) error
	CountRunningJobs(ctx context.Context, assessmentID string) (int, error)
}
