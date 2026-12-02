package outbound

import (
	"context"
	"errors"
	"time"
)

var (
	ErrRefusedExclusionsOpen   = errors.New("open refused exclusions block readiness")
	ErrActorForbidden          = errors.New("actor is not permitted for this operation")
	ErrPolicyInvalid           = errors.New("invalid policy setting or value")
	ErrPassiveSourceNotEnabled = errors.New("passive source destination is not enabled for program")
)

type ProgramRecord struct {
	ID          string
	OwnerUserID string
	Name        string
	Description string
	Status      string
	CreatedAt   time.Time
}

type RulesVersionRecord struct {
	ID            string
	ProgramID     string
	VersionNo     int
	ReferenceURL  string
	RulesText     string
	ContentSHA256 [32]byte
	RecordedBy    string
	CreatedAt     time.Time
}

type TargetRecord struct {
	ID             string
	ProgramID      string
	Kind           string // "hostname", "ip", "cidr"
	CanonicalValue string
	DisplayValue   string
	CreatedBy      string
	CreatedAt      time.Time
}

type ScopeVersionRecord struct {
	ID                  string
	ProgramID           string
	VersionNo           int
	RulesVersionID      string
	ContentHash         [32]byte
	Widening            bool
	SupersedesVersionID string
	CreatedBy           string
	Reason              string
	ReauthGrantID       string
	CreatedAt           time.Time
}

type ScopeRuleRecord struct {
	ID             string
	ProgramID      string
	ScopeVersionID string
	Kind           string
	Exclude        bool
	CanonicalValue string
	PortsCanonical string
}

type RefusedExclusionRecord struct {
	ID             string
	ProgramID      string
	ScopeVersionID string
	OriginalText   string
	RefusalReason  string
	Status         string
}

type AssessmentRecord struct {
	ID          string
	ProgramID   string
	Name        string
	Description string
	Status      string
	CreatedBy   string
	CreatedAt   time.Time
}

type PolicySettingRecord struct {
	ID            string
	SettingKey    string
	VersionNo     int
	ValueJSON     []byte
	Widening      bool
	ChangedBy     string
	Reason        string
	ReauthGrantID string
	CreatedAt     time.Time
}

// ProgramStore is the M16 persistence port for programs, rules versions,
// targets, scope versions, refused exclusions, draft assessments, and the
// versioned policy store.
type ProgramStore interface {
	InsertProgram(ctx context.Context, p ProgramRecord, rules RulesVersionRecord) error
	InsertTarget(ctx context.Context, t TargetRecord) error
	NextScopeVersionNo(ctx context.Context, programID string) (int, string, error)
	InsertScopeVersion(ctx context.Context, sv ScopeVersionRecord, rules []ScopeRuleRecord, refused []RefusedExclusionRecord) error
	CountOpenRefusedExclusions(ctx context.Context, programID string) (int, error)
	AcknowledgeRefusedExclusion(ctx context.Context, exclusionID, userID, reauthGrantID string, targetSetHash [32]byte, now time.Time) (programID string, err error)
	InsertDraftAssessment(ctx context.Context, a AssessmentRecord, targetIDs []string, transitionID, requestID string) error
	GetCurrentPolicySetting(ctx context.Context, key string) (PolicySettingRecord, bool, error)
	ListCurrentPolicySettings(ctx context.Context) ([]PolicySettingRecord, error)
	GetLatestScopeVersionID(ctx context.Context, programID string) (string, error)
	InsertPolicySetting(ctx context.Context, rec PolicySettingRecord, supersedeID string) error
	InvalidateOnPolicyChange(ctx context.Context, reason string, now time.Time) (staleValidations int, revokedApprovals int, err error)
}
