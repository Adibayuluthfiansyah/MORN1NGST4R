package outbound

import (
	"context"
	"errors"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
)

var (
	ErrOperationNotFound     = errors.New("operation not found")
	ErrApprovalNotFound      = errors.New("approval not found")
	ErrApprovalHashMismatch  = errors.New("rendered operation hash disagrees with stored operation")
	ErrApprovalPolicyStale   = errors.New("approval policy snapshot is stale")
	ErrApprovalInvalidState  = errors.New("approval is not in a valid state for this transition")
)

// OperationRecord mirrors morningstar.operations (M19).
type OperationRecord struct {
	ID                   string
	ProgramID            string
	AssessmentID         string
	OperationHash        operation.Hash
	ToolKey              string
	OperationKind        string
	RiskClass            string // "passive", "low_impact", "intrusive"
	CanonicalTarget      string
	Parameters           map[string]string
	DeclaredDestinations []string
	Limits               operation.Limits
	ManifestDigest       [32]byte
}

// PlanItemRecord mirrors morningstar.plan_items (M19).
type PlanItemRecord struct {
	ID           string
	ProgramID    string
	AssessmentID string
	TargetID     string
	OperationID  string
	Origin       string // "human" or "ai"
	AIJobID      string
	Status       string // "proposed", "accepted", "rejected", "converted", "superseded"
	Rationale    string
	DecidedBy    string
	DecidedAt    *time.Time
}

// ApprovalRecord mirrors morningstar.approvals (M19).
type ApprovalRecord struct {
	ID                 string
	ProgramID          string
	AssessmentID       string
	OperationID        string
	RiskClass          string // "low_impact", "intrusive"
	Status             string // "pending", "approved", "rejected", "revoked"
	RequestedByUserID  string
	DecidedBy          string
	DecidedAt          *time.Time
	ExpiresAt          *time.Time
	MaxUses            int
	UsesConsumed       int
	MaxAttempts        int
	ValidationID       string
	ScopeVersionID     string
	PolicySnapshotHash [32]byte
	ReauthGrantID      string
	RevokedAt          *time.Time
	RevokedBy          string
	RevokeReason       string
	Version            int
}

// ApprovalEventRecord mirrors morningstar.approval_events (M19).
type ApprovalEventRecord struct {
	ID          string
	ApprovalID  string
	EventType   string
	ActorKind   string // "user", "worker", "system"
	ActorUserID string
	JobID       string
	ReasonCode  string
	RequestID   string
}

// ApprovalLifecycleStore persists M19 operations, plan items, approvals, and approval events.
type ApprovalLifecycleStore interface {
	InsertOperation(ctx context.Context, rec OperationRecord) error
	GetOperation(ctx context.Context, operationID string) (OperationRecord, error)
	InsertPlanItem(ctx context.Context, rec PlanItemRecord) error
	InsertApproval(ctx context.Context, rec ApprovalRecord) error
	GetApprovalForUpdate(ctx context.Context, approvalID string) (ApprovalRecord, error)
	ApproveApproval(ctx context.Context, approvalID, decidedBy string, decidedAt, expiresAt time.Time, maxUses, maxAttempts int, reauthGrantID string) (ApprovalRecord, error)
	RevokeApproval(ctx context.Context, approvalID, revokedBy, reason string, revokedAt time.Time) (ApprovalRecord, error)
	InsertApprovalEvent(ctx context.Context, ev ApprovalEventRecord) error
}
