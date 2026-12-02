package outbound

import (
	"context"
	"errors"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"time"
)

var (
	// ErrContainerJournalRejected indicates a journal CAS write was rejected
	// by authority, identity, version, or terminal-state invariants.
	ErrContainerJournalRejected = errors.New("outbound: container attempt journal write rejected")
	// ErrContainerEvidenceConflict indicates a conflicting evidence payload or
	// ownership was submitted for an existing logical container evidence key.
	ErrContainerEvidenceConflict = errors.New("outbound: container attempt evidence conflict")
)

// ContainerJournalRecord is the persistence-layer representation of one
// versioned container attempt journal row (migration 00021).
type ContainerJournalRecord struct {
	AttemptID                 string
	JobID                     string
	ClaimEpoch                int
	OperationDigest           [32]byte
	BackendKey                string
	BackendGeneration         uint64
	Version                   uint64
	State                     string
	InstanceRef               string
	AnchorInvocationRef       string
	LastIntent                string
	LastOperationKey          string
	LastDispatch              string
	LastSettledNoEffect       bool
	NotDispatchedIntent       string
	NotDispatchedOperationKey string
	DesiredPolicyJSON         []byte
	ExitCode                  *int
	TimedOut                  bool
	RetryBlockReason          job.RetryBlockReason
	NoLaunchProof             bool
	NoLaunchReceipt           string
	PolicyDrift               bool
	EvidenceRetained          bool
	EvidenceKey               string
	EvidenceDigest            string
	EvidenceProofRef          string
	CleanupVerified           bool
	CleanupReceipt            string
	TerminalProof             bool
	LastError                 string
	// WallDeadlineRFC3339Nano preserves exact nanosecond precision required by
	// Stage 1 cleanup receipt digest verification across restarts.
	WallDeadlineRFC3339Nano string
	UpdatedAt               time.Time
}

// ContainerJournalStore persists versioned container attempt journals with
// strict compare-and-swap semantics bound to 00020 attempt authority.
type ContainerJournalStore interface {
	GetContainerJournal(ctx context.Context, attemptID string) (ContainerJournalRecord, bool, error)
	CompareAndSwapContainerJournal(ctx context.Context, expectedVersion uint64, next ContainerJournalRecord) (bool, error)
}

// ContainerEvidenceContext supplies the owning program, assessment, and
// optional provenance links needed to record a container evidence item in
// morningstar.evidence_items.
type ContainerEvidenceContext struct {
	ProgramID    string
	AssessmentID string
	JobID        string
	AttemptID    string
	TargetID     string
	DecisionID   string
	ToolKey      string
}

// ContainerEvidenceRecord is the append-only metadata binding a Stage 1
// logical evidence key to an evidence_items row and filesystem storage key.
// Raw bytes never live in PostgreSQL (D-62).
type ContainerEvidenceRecord struct {
	EvidenceKey       string
	EvidenceItemID    string
	AttemptID         string
	JobID             string
	ClaimEpoch        int
	OperationDigest   [32]byte
	BackendKey        string
	BackendGeneration uint64
	InstanceRef       string
	ExitCode          int
	OutputBytes       int64
	Truncated         bool
	Redacted          bool
	ContentDigest     string
	PayloadSHA256     [32]byte
	PayloadSizeBytes  int64
	StorageKey        string
	ProofRef          string
	CapturedAt        time.Time
}

// ContainerEvidenceStore persists container evidence metadata alongside
// morningstar.evidence_items and morningstar.evidence_status in one transaction.
type ContainerEvidenceStore interface {
	GetContainerEvidence(ctx context.Context, evidenceKey string) (ContainerEvidenceRecord, bool, error)
	RecordContainerEvidence(ctx context.Context, rec ContainerEvidenceRecord, ctxInfo ContainerEvidenceContext) error
	ResolveContainerEvidenceContext(ctx context.Context, attemptID string) (ContainerEvidenceContext, error)
}
