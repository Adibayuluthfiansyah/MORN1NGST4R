package outbound

import (
	"context"
	"errors"
	"time"
)

var (
	ErrAssetNotFound = errors.New("asset not found")
)

// AssetKind names the inventory entity kinds of M20 (D-76).
type AssetKind string

const (
	AssetDomain      AssetKind = "domain"
	AssetAddress     AssetKind = "address"
	AssetService     AssetKind = "service"
	AssetHTTPService AssetKind = "http_service"
	AssetTechnology  AssetKind = "technology"
	AssetEndpoint    AssetKind = "endpoint"
	AssetParameter   AssetKind = "parameter"
)

// AssetStatus distinguishes unpromoted observations from promoted testable targets.
type AssetStatus string

const (
	AssetStatusObservation AssetStatus = "observation"
	AssetStatusPromoted    AssetStatus = "promoted"
)

// AssetRecord is the current projection of one discovered asset or endpoint (M20).
type AssetRecord struct {
	ID              string
	ProgramID       string
	AssessmentID    string
	Kind            AssetKind
	CanonicalKey    string
	Origin          string // e.g. "tool:subfinder", "human", "import"
	Status          AssetStatus
	Metadata        map[string]any
	FirstObservedAt time.Time
	LastObservedAt  time.Time
	PromotedAt      *time.Time
	PromotedBy      string
}

// AssetObservationRecord is one immutable, append-only observation row (D-76).
type AssetObservationRecord struct {
	ID             string
	AssetID        string
	ProgramID      string
	AssessmentID   string
	Origin         string
	EvidenceID     string
	JobID          string
	AttemptID      string
	ScopeVersionID string
	Metadata       map[string]any
	ObservedAt     time.Time
}

// InventoryStore persists M20 assets/endpoints and append-only observations
// (migration 00024_asset_intelligence.sql).
type InventoryStore interface {
	UpsertAssetAndAppendObservation(ctx context.Context, asset AssetRecord, obs AssetObservationRecord) (AssetRecord, error)
	GetAsset(ctx context.Context, assetID string) (AssetRecord, error)
	ListObservations(ctx context.Context, assetID string) ([]AssetObservationRecord, error)
	// MarkPromoted uses the evaluated scope version and participates in the caller transaction.
	MarkPromoted(ctx context.Context, assetID, scopeVersionID, promotedBy string, at time.Time) (AssetRecord, error)
}

// ErrPromotionScopeChanged means the E4 scope version is no longer active.
var ErrPromotionScopeChanged = errors.New("inventory: evaluated scope version is no longer active")

var ErrSubdomainImportDenied = errors.New("inventory: subdomain import is outside the assessment")

// SubdomainImportScope checks that the actor owns the program and that the root
// is a registered hostname attached to the assessment.
type SubdomainImportScope interface {
	CheckSubdomainImportScope(ctx context.Context, userID, programID, assessmentID, root string) error
}

// InventorySourceReader reads a prepared, program-scoped offline inventory
// snapshot from an operator-configured location. It never discovers hosts and
// never contacts a target. available is false when no source is prepared.
type InventorySourceReader interface {
	ReadProgramInventory(ctx context.Context, programID string) (content string, available bool, err error)
}
