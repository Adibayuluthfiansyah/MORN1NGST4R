// Package finding implements the M22 finding lifecycle, D-75 transition table,
// canonical deduplication key, validation records, human verification rules,
// and separate report status values. It depends only on the standard library.
package finding

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidStatus       = errors.New("finding: invalid lifecycle status")
	ErrInvalidReportStatus = errors.New("finding: invalid report status")
	ErrInvalidActor        = errors.New("finding: invalid actor kind")
	ErrInvalidOrigin       = errors.New("finding: invalid origin")
	ErrInvalidRelation     = errors.New("finding: invalid evidence relation")
	ErrInvalidValidation   = errors.New("finding: invalid validation record")
	ErrInvalidKeyInput     = errors.New("finding: invalid deduplication key input")
	ErrInvalidTransition   = errors.New("finding: illegal status transition")
	ErrActorForbidden      = errors.New("finding: actor is not permitted to perform this transition")
	ErrReasonRequired      = errors.New("finding: human transition requires a reason")
	ErrValidationRequired  = errors.New("finding: verified transition requires a validation record")
)

// Status is one of the seven lifecycle states of D-75 (product.md section 7).
type Status string

const (
	StatusCandidate                 Status = "candidate"
	StatusNeedsReview               Status = "needs_review"
	StatusInconclusive              Status = "inconclusive"
	StatusFalsePositive             Status = "false_positive"
	StatusNotReproducible           Status = "not_reproducible"
	StatusAwaitingHumanVerification Status = "awaiting_human_verification"
	StatusVerified                  Status = "verified"
)

func ParseStatus(s string) (Status, error) {
	switch Status(s) {
	case StatusCandidate,
		StatusNeedsReview,
		StatusInconclusive,
		StatusFalsePositive,
		StatusNotReproducible,
		StatusAwaitingHumanVerification,
		StatusVerified:
		return Status(s), nil
	default:
		return "", ErrInvalidStatus
	}
}

// ReportStatus is derived from reports and kept strictly separate from finding
// lifecycle/validation status (D-75, DB-18).
type ReportStatus string

const (
	ReportNotReported ReportStatus = "not_reported"
	ReportInDraft     ReportStatus = "in_draft"
	ReportInFinal     ReportStatus = "in_final"
)

func ParseReportStatus(s string) (ReportStatus, error) {
	switch ReportStatus(s) {
	case ReportNotReported, ReportInDraft, ReportInFinal:
		return ReportStatus(s), nil
	default:
		return "", ErrInvalidReportStatus
	}
}

// ActorKind identifies who initiated a finding action (matching DB CHECK c1).
type ActorKind string

const (
	ActorUser   ActorKind = "user"
	ActorAI     ActorKind = "ai"
	ActorWorker ActorKind = "worker"
	ActorTool   ActorKind = "tool"
)

func ParseActorKind(s string) (ActorKind, error) {
	switch ActorKind(s) {
	case ActorUser, ActorAI, ActorWorker, ActorTool:
		return ActorKind(s), nil
	default:
		return "", ErrInvalidActor
	}
}

func (k ActorKind) IsHuman() bool { return k == ActorUser }

// Origin identifies the source of a finding or validation record (P-09).
type Origin string

const (
	OriginHuman Origin = "human"
	OriginAI    Origin = "ai"
	OriginTool  Origin = "tool"
)

func ParseOrigin(s string) (Origin, error) {
	switch Origin(s) {
	case OriginHuman, OriginAI, OriginTool:
		return Origin(s), nil
	default:
		return "", ErrInvalidOrigin
	}
}

// EvidenceRelation classifies how an evidence item relates to a finding.
type EvidenceRelation string

const (
	RelationSupports     EvidenceRelation = "supports"
	RelationReproduction EvidenceRelation = "reproduction"
	RelationContext      EvidenceRelation = "context"
)

func ParseEvidenceRelation(s string) (EvidenceRelation, error) {
	switch EvidenceRelation(s) {
	case RelationSupports, RelationReproduction, RelationContext:
		return EvidenceRelation(s), nil
	default:
		return "", ErrInvalidRelation
	}
}

// ValidationKind classifies a validation_records row.
type ValidationKind string

const (
	ValidationManualReview            ValidationKind = "manual_review"
	ValidationReproductionReplay      ValidationKind = "reproduction_replay"
	ValidationAutomatedRecommendation ValidationKind = "automated_recommendation"
)

// ValidationResult classifies the outcome recorded in validation_records.
type ValidationResult string

const (
	ResultReproduced             ValidationResult = "reproduced"
	ResultNotReproduced          ValidationResult = "not_reproduced"
	ResultInconclusive           ValidationResult = "inconclusive"
	ResultFalsePositiveSuspected ValidationResult = "false_positive_suspected"
)

// ValidateValidationRecord enforces the DB constraints c1-c6 on validation_records.
func ValidateValidationRecord(v ValidationRecord) error {
	switch v.Kind {
	case ValidationManualReview, ValidationReproductionReplay, ValidationAutomatedRecommendation:
	default:
		return ErrInvalidValidation
	}
	switch v.Result {
	case ResultReproduced, ResultNotReproduced, ResultInconclusive, ResultFalsePositiveSuspected:
	default:
		return ErrInvalidValidation
	}
	if _, err := ParseOrigin(string(v.Origin)); err != nil {
		return ErrInvalidValidation
	}
	if (v.Origin == OriginHuman) != (strings.TrimSpace(v.RecordedByUserID) != "") {
		return ErrInvalidValidation
	}
	if v.Origin != OriginHuman && !v.IsRecommendation {
		return ErrInvalidValidation
	}
	if v.Kind == ValidationAutomatedRecommendation && !v.IsRecommendation {
		return ErrInvalidValidation
	}
	return nil
}

// Key is the 32-byte SHA-256 deduplication key of D-75.
type Key [32]byte

// KeyInput holds the four canonical fields hashed into a deduplication key.
type KeyInput struct {
	AssessmentID       string
	CanonicalTarget    string // canonical asset or endpoint key
	VulnerabilityClass string
	ParameterName      string // optional
}

// ComputeKey computes the D-75 deduplication SHA-256 key using length-prefixed
// canonical fields so distinct inputs cannot collide across field boundaries.
func ComputeKey(in KeyInput) (Key, error) {
	assessment := strings.TrimSpace(in.AssessmentID)
	target := strings.TrimSpace(in.CanonicalTarget)
	// Endpoint paths and query values can be case-sensitive. Normalize only
	// the scheme and host of a URL; other canonical identifiers stay intact.
	if scheme, afterScheme, ok := strings.Cut(target, "://"); ok && scheme != "" {
		end := strings.IndexAny(afterScheme, "/?#")
		if end == -1 {
			end = len(afterScheme)
		}
		authority := afterScheme[:end]
		hostStart := strings.LastIndexByte(authority, '@') + 1
		target = strings.ToLower(scheme) + "://" + authority[:hostStart] + strings.ToLower(authority[hostStart:]) + afterScheme[end:]
	}
	vulnClass := strings.ToLower(strings.TrimSpace(in.VulnerabilityClass))
	param := strings.TrimSpace(in.ParameterName)
	if assessment == "" || target == "" || vulnClass == "" {
		return Key{}, ErrInvalidKeyInput
	}

	h := sha256.New()
	writeField := func(s string) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	writeField("m22-finding-key-v1")
	writeField(assessment)
	writeField(target)
	writeField(vulnClass)
	writeField(param)

	var out Key
	copy(out[:], h.Sum(nil))
	return out, nil
}

// TransitionRequest captures one proposed lifecycle transition under D-75.
type TransitionRequest struct {
	From         Status // empty string represents initial creation
	To           Status
	ActorKind    ActorKind
	Reason       string
	ValidationID string
}

type transitionPair struct {
	from Status
	to   Status
}

var legalTransitions = map[transitionPair]bool{
	{"", StatusCandidate}:                                true,
	{StatusCandidate, StatusNeedsReview}:                 true,
	{StatusNeedsReview, StatusInconclusive}:              true,
	{StatusNeedsReview, StatusFalsePositive}:             true,
	{StatusNeedsReview, StatusNotReproducible}:           true,
	{StatusNeedsReview, StatusAwaitingHumanVerification}: true,
	{StatusAwaitingHumanVerification, StatusVerified}:    true,
	{StatusAwaitingHumanVerification, StatusNeedsReview}: true,
	{StatusInconclusive, StatusNeedsReview}:              true,
	{StatusFalsePositive, StatusNeedsReview}:             true,
	{StatusNotReproducible, StatusNeedsReview}:           true,
	{StatusVerified, StatusNeedsReview}:                  true,
}

// ValidateTransition enforces the complete D-75 transition table and actor rules
// (constraints-and-indexes.md finding_transitions c1-c6).
func ValidateTransition(req TransitionRequest) error {
	if _, err := ParseActorKind(string(req.ActorKind)); err != nil {
		return err
	}
	if _, err := ParseStatus(string(req.To)); err != nil {
		return err
	}
	if req.From != "" {
		if _, err := ParseStatus(string(req.From)); err != nil {
			return err
		}
	}

	// Automated actors (AI, worker, tool) may only create a Candidate or move
	// Candidate -> Needs Review. Check actor authority before pair legality on
	// Verified so any automated Verified attempt returns ErrActorForbidden.
	if req.ActorKind != ActorUser {
		isAutoCreate := req.From == "" && req.To == StatusCandidate
		isAutoSubmit := req.From == StatusCandidate && req.To == StatusNeedsReview
		if !isAutoCreate && !isAutoSubmit {
			return ErrActorForbidden
		}
	}

	if !legalTransitions[transitionPair{req.From, req.To}] {
		return ErrInvalidTransition
	}

	if req.To == StatusVerified {
		if req.ActorKind != ActorUser {
			return ErrActorForbidden
		}
		if req.From != StatusAwaitingHumanVerification {
			return ErrInvalidTransition
		}
		if strings.TrimSpace(req.ValidationID) == "" {
			return ErrValidationRequired
		}
	}

	// Human transitions after creation must carry a non-empty reason (c6).
	if req.From != "" && req.ActorKind == ActorUser && strings.TrimSpace(req.Reason) == "" {
		return ErrReasonRequired
	}
	return nil
}

// Finding is the core finding entity (findings table). ReportStatus is derived
// externally from reports and never stored as a lifecycle state.
type Finding struct {
	ID                 string
	ProgramID          string
	AssessmentID       string
	FindingKey         Key
	Title              string
	VulnerabilityClass string
	AssetID            string
	EndpointID         string
	ParameterName      string
	Description        string
	Origin             Origin
	Status             Status
	VerificationID     string
	CreatedByKind      ActorKind
	CreatedByUserID    string
	CreatedAt          time.Time
	UpdatedAt          time.Time
	Version            int
}

// Transition is one append-only row in finding_transitions.
type Transition struct {
	ID           string
	FindingID    string
	FromStatus   Status
	ToStatus     Status
	ActorKind    ActorKind
	ActorUserID  string
	Reason       string
	ValidationID string
	RequestID    string
	CreatedAt    time.Time
}

// EvidenceLink is one append-only row in finding_evidence.
type EvidenceLink struct {
	FindingID      string
	EvidenceID     string
	ProgramID      string
	Relation       EvidenceRelation
	ValidationID   string
	LinkedByKind   ActorKind
	LinkedByUserID string
	LinkedAt       time.Time
}

// ValidationRecord is one append-only row in validation_records.
type ValidationRecord struct {
	ID               string
	FindingID        string
	Kind             ValidationKind
	Result           ValidationResult
	IsRecommendation bool
	Origin           Origin
	ReplayJobID      string
	Notes            string
	RecordedByUserID string
	CreatedAt        time.Time
}

// Verification is one human verification record (finding_verifications).
// Only a human user ID may be stored in VerifiedBy (SEC 5, D-09).
type Verification struct {
	ID                       string
	FindingID                string
	VerifiedBy               string
	VerifiedAt               time.Time
	ValidationID             string
	Notes                    string
	ReauthGrantID            string
	SupersededByTransitionID string
	Evidence                 []VerificationEvidence
}

// VerificationEvidence binds a verified finding to an evidence item and the
// passing integrity check (match) + SHA-256 recorded at verification time.
type VerificationEvidence struct {
	VerificationID       string
	EvidenceID           string
	SHA256AtVerification [32]byte
	IntegrityCheckID     string
}
