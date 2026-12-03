package outbound

import (
	"context"
	"errors"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
)

var (
	ErrValidationNotFound          = errors.New("target validation not found")
	ErrValidationTargetSetMismatch = errors.New("validation targets do not match the assessment")
)

// TargetValidationRecord mirrors morningstar.target_validations (M18).
type TargetValidationRecord struct {
	ID                     string
	ProgramID              string
	AssessmentID           string
	ScopeVersionID         string
	RulesVersionID         string
	TargetSetHash          [32]byte
	AttestationKind        string // "standard" or "lab"
	AttestationTextVersion string
	AttestedBy             string
	AttestedAt             time.Time
	Status                 string // "current", "stale", "expired", "invalidated"
	InvalidatedAt          *time.Time
	InvalidationReason     string
	PolicySnapshotHash     [32]byte
	ExpiresAt              time.Time
}

// TargetValidationItemRecord mirrors morningstar.target_validation_targets (M18, D-89, D-91).
type TargetValidationItemRecord struct {
	ID                 string
	ValidationID       string
	TargetID           string
	CanonicalValue     string
	Port               uint16
	Decision           string // "allow" or "deny"
	ScopeReason        string
	AddressReason      string
	Reasons            []string
	MatchedScopeRuleID string
	LabRegistrationID  string
}

// ValidationStore persists M18 target authorization validation records.
type ValidationStore interface {
	LoadValidationRules(ctx context.Context, programID, scopeVersionID, rulesVersionID string) (scope.RuleSet, error)
	CheckAssessmentTargets(ctx context.Context, programID, assessmentID string, items []TargetValidationItemRecord) error
	InsertValidation(ctx context.Context, rec TargetValidationRecord, items []TargetValidationItemRecord) error
	GetValidation(ctx context.Context, validationID string) (TargetValidationRecord, []TargetValidationItemRecord, error)
	LatestValidationForAssessment(ctx context.Context, assessmentID string) (TargetValidationRecord, bool, error)
	InvalidateValidationsForProgram(ctx context.Context, programID, reason string, at time.Time) (int, error)
	InvalidateValidationsForAssessment(ctx context.Context, assessmentID, reason string, at time.Time) (int, error)
}
