package outbound

import (
	"context"
	"errors"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
)

var (
	ErrFindingNotFound          = errors.New("finding: not found")
	ErrValidationRecordNotFound = errors.New("finding: validation record not found")
	ErrFindingConflict          = errors.New("finding: version conflict")
)

// FindingStore persists M22 findings, append-only transitions, evidence links,
// validation records, and human verification records. Inside Transactor.InTx,
// calls participate in the caller's transaction.
type FindingStore interface {
	// GetByKey returns the existing finding for (assessmentID, findingKey), or
	// ErrFindingNotFound.
	GetByKey(ctx context.Context, assessmentID string, key finding.Key) (finding.Finding, error)
	// GetForUpdate locks and returns the finding row inside a transaction, or
	// ErrFindingNotFound.
	GetForUpdate(ctx context.Context, findingID string) (finding.Finding, error)
	// InsertFinding inserts a new Candidate finding and its initial transition
	// (NULL -> candidate).
	InsertFinding(ctx context.Context, f finding.Finding, initial finding.Transition) error
	// LinkEvidence appends an idempotent finding_evidence link (duplicate
	// (finding_id, evidence_id) is a no-op and never changes finding status).
	LinkEvidence(ctx context.Context, link finding.EvidenceLink) error
	// ListEvidenceLinks returns all evidence links attached to a finding.
	ListEvidenceLinks(ctx context.Context, findingID string) ([]finding.EvidenceLink, error)
	// InsertValidationRecord appends a validation_records row.
	InsertValidationRecord(ctx context.Context, v finding.ValidationRecord) error
	// GetValidationRecord returns a validation record belonging to findingID,
	// or ErrValidationNotFound.
	GetValidationRecord(ctx context.Context, findingID, validationID string) (finding.ValidationRecord, error)
	// ApplyTransition appends a finding_transitions row and updates
	// findings.status (and clears verification_id on reopen, marking any active
	// verification superseded by the transition ID).
	ApplyTransition(ctx context.Context, findingID string, tr finding.Transition, expectedVersion int) (finding.Finding, error)
	// ApplyVerification atomically inserts finding_verifications,
	// finding_verification_evidence, finding_transitions (awaiting -> verified),
	// and sets findings.status='verified' and verification_id.
	ApplyVerification(ctx context.Context, findingID string, ver finding.Verification, tr finding.Transition, expectedVersion int) (finding.Finding, error)
	// ListVerifiedByAssessment returns only findings currently in status=verified
	// along with their active Verification and linked ValidationRecord for M14
	// reporting (D-75).
	ListVerifiedByAssessment(ctx context.Context, assessmentID string) ([]VerifiedFindingRecord, error)
	// DerivedReportStatus returns the finding's report status derived from
	// reports (never stored on findings, DB-18, D-75).
	DerivedReportStatus(ctx context.Context, findingID string) (finding.ReportStatus, error)
}

// EvidenceIntegrityCheckResult is the fresh integrity check result required
// before a finding can transition to Verified (DB-11, DB-23).
type EvidenceIntegrityCheckResult struct {
	EvidenceID     string
	ProgramID      string
	AssessmentID   string
	CheckID        string
	SHA256         [32]byte
	IntegrityState evidence.IntegrityState
	Result         evidence.CheckResult
	CheckedAt      time.Time
}

// VerifiedFindingRecord is the M22 -> M14 read contract for confirmed report
// sections (D-75). Only findings in status=verified with an active human
// verification record and verified evidence provenance may appear here.
type VerifiedFindingRecord struct {
	Finding      finding.Finding
	Verification finding.Verification
	Validation   finding.ValidationRecord
	ReportStatus finding.ReportStatus
}
