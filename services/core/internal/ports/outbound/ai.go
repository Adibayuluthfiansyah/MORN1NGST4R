package outbound

import (
	"context"
	"errors"
	"net/netip"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
)

var (
	ErrAIProviderDenied  = errors.New("AI provider is unavailable or not enabled for this job")
	ErrAIResponseInvalid = errors.New("AI provider returned an invalid proposal")
)

type AIProposalKind string

const (
	AIAnalysisNote AIProposalKind = "analysis_note"
	AIReportDraft  AIProposalKind = "report_draft"
)

// AIAttempt identifies an already claimed AI job. It does not grant authority.
type AIAttempt struct {
	JobID, RequestID, Worker string
	ClaimEpoch               int
	RecoveryGeneration       uint64
}

type AIProviderConfig struct {
	ID, Adapter, Endpoint, Model, CredentialRef string
	Locality                                    string
	Address                                     netip.Addr
	Version                                     int
}

type AIGrant struct {
	Provider                AIProviderConfig
	ProgramID, AssessmentID string
	Kind                    AIProposalKind
	Disclosure              [32]byte
	Assets, Observations    int64
}

type AIProviderRequest struct {
	Kind                 AIProposalKind
	Assets, Observations int64
}

type AIPreparedRequest struct {
	Body     []byte
	Locality string
	Binding  [32]byte
}

type AIProposal struct {
	ID, ProgramID, AssessmentID, JobID, ProviderID string
	Kind                                           AIProposalKind
	Origin, Body                                   string
}

// AIProvider has no tool or policy handles. Prepare does not send the
// payload. Send checks the connected endpoint and invokes beforeWire before
// sending the request body or credentials.
type AIProvider interface {
	Prepare(context.Context, AIProviderConfig, AIProviderRequest) (AIPreparedRequest, error)
	Send(ctx context.Context, cfg AIProviderConfig, prepared AIPreparedRequest, key []byte, beforeWire func(context.Context) error) ([]byte, error)
}

type AITransmission struct {
	ID       string
	Bytes    int64
	Digest   [32]byte
	Locality string
}

// AIExecutionStore loads and rechecks durable job authority. RecordAITransmission
// returns success only after the required audit and metadata are committed.
type AIExecutionStore interface {
	LoadAIGrant(context.Context, AIAttempt) (AIGrant, error)
	RecordAITransmission(context.Context, AIAttempt, AIGrant, AITransmission, audit.Event) error
	SaveAIProposal(context.Context, AIAttempt, AIGrant, AIProposal) error
}

// AIAdminStore stores provider configuration and per-program consent.
type AIAdminStore interface {
	// InAIConfigTx rejects nested transactions because registration also writes
	// to Secret Service and needs an independent database commit boundary.
	InAIConfigTx(context.Context, func(context.Context) error) error
	AddAIProvider(context.Context, AIProviderConfig, string, string) error
	AIProviderForProgramOwner(context.Context, string, string, string) (AIProviderConfig, error)
	SetAIProviderConsent(context.Context, string, string, AIProviderConfig, [32]byte, string) error
	RevokeAIProviderConsent(context.Context, string, string, string) error
}
