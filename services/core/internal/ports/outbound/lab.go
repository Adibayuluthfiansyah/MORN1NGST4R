package outbound

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

var (
	ErrLabForbiddenClass = errors.New("lab range falls in a forbidden address class")
	ErrLabPortsRequired  = errors.New("explicit ports are required for loopback or local-interface lab targets")
	ErrLabNotFound       = errors.New("lab registration not found")
)

type LabRegistrationRecord struct {
	ID                     string
	ProgramID              string
	AssessmentID           string
	TargetID               string
	Kind                   string // "address", "cidr", "hostname"
	PortsCanonical         string
	PortsRequired          bool
	ScopeVersionID         string
	AttestationTextVersion string
	RegisteredBy           string
	ReauthGrantID          string
	ExpiresAt              time.Time
	Status                 string
}

type LabRangeRecord struct {
	ID                string
	LabRegistrationID string
	RangeCIDR         netip.Prefix
	PortsCanonical    string
}

type ExpiredLabRecord struct {
	LabID        string
	ProgramID    string
	AssessmentID string
}

// LabStore is the M17 persistence port for lab registrations and lifecycle.
type LabStore interface {
	InsertLabRegistration(ctx context.Context, reg LabRegistrationRecord, ranges []LabRangeRecord) error
	RevokeLabRegistration(ctx context.Context, labID, revokedBy, reason string, now time.Time) (assessmentID string, programID string, err error)
	ExpireDueLabs(ctx context.Context, now time.Time) ([]ExpiredLabRecord, error)
	InvalidateJobsForAssessment(ctx context.Context, assessmentID, reason string, now time.Time) (int, error)
	ListAssessmentsNeedingLabInvalidation(ctx context.Context) ([]string, error)
}
