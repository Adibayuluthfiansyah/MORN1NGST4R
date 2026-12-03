package finding

import (
	"errors"
	"time"
)

var (
	ErrConflict     = errors.New("report: invalid state")
	ErrNotVerified  = errors.New("report: finding does not support its report section")
	ErrNotGenerated = errors.New("report: Markdown has not been generated")
	ErrIdempotency  = errors.New("report: idempotency key was reused with different input")
)

const (
	Draft     = "draft"
	Final     = "final"
	Confirmed = "confirmed"
	Candidate = "unverified_candidates"
)

type Selection struct {
	FindingID string `json:"findingId"`
	Section   string `json:"section"`
}

type Member struct {
	Selection
	Status                                                   Status `json:"findingStatusAtInclusion"`
	VerificationID                                           string `json:"-"`
	Title, Class, Parameter, Description, EvidenceReferences string
}

type Report struct {
	ID, ProgramID, AssessmentID, Title, State, StorageKey string
	SHA256                                                []byte
	Size                                                  *int64
	CreatedAt                                             time.Time
	FinalizedAt                                           *time.Time
	Members                                               []Member
}
