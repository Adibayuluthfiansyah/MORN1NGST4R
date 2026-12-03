package finding

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

var (
	ErrReplayValidationStale  = errors.New("finding replay: current target validation is required")
	ErrReplayApprovalRequired = errors.New("finding replay: valid approval for operation hash is required")
	ErrReplayUnavailable      = errors.New("finding replay: offline recorder is not configured")
)

// SyntheticReplayResponse represents the observed response from a replay
// transport for deterministic result classification.
type SyntheticReplayResponse struct {
	StatusCode int
	Body       string
	Truncated  bool
}

// ReplayAuthorizer checks ownership, current target validation,
// and that the named approval authorizes the exact replay operation hash.
type ReplayAuthorizer interface {
	CheckValidationCurrent(ctx context.Context, ownerID, assessmentID string) (bool, error)
	CheckApprovalForOperation(ctx context.Context, assessmentID, approvalID string, opHash operation.Hash) (bool, error)
}

type ReplayDeps struct {
	Findings *Service
	Auth     ReplayAuthorizer
	Audit    outbound.AuditSink
	NewID    func() string
}

type ReplayRunner struct {
	d ReplayDeps
}

func NewReplayRunner(d ReplayDeps) *ReplayRunner {
	return &ReplayRunner{d: d}
}

type ReplayInput struct {
	FindingID      string
	AssessmentID   string
	ProgramID      string
	Principal      inbound.Principal
	ActorKind      finding.ActorKind
	ActorUserID    string
	ActorRef       string
	ApprovalID     string
	OperationHash  operation.Hash
	ExpectedMarker string
	Response       SyntheticReplayResponse
	ResponseError  error
	RequestID      string
}

// ClassifyReplayResult cleanly separates a failed reproduction (deterministic
// target response without the expected marker -> ResultNotReproduced) from an
// inconclusive run (transport error, 5xx, missing status, or truncated body ->
// ResultInconclusive) and a reproduced match (ResultReproduced).
func ClassifyReplayResult(resp SyntheticReplayResponse, transportErr error, expectedMarker string) (finding.ValidationResult, string) {
	if transportErr != nil {
		return finding.ResultInconclusive, "transport_error"
	}
	if resp.Truncated || resp.StatusCode == 0 || resp.StatusCode >= 500 {
		return finding.ResultInconclusive, fmt.Sprintf("inconclusive_http_%d", resp.StatusCode)
	}
	marker := strings.TrimSpace(expectedMarker)
	if marker != "" && resp.StatusCode >= 200 && resp.StatusCode < 300 && strings.Contains(resp.Body, marker) {
		return finding.ResultReproduced, fmt.Sprintf("marker_matched_http_%d", resp.StatusCode)
	}
	return finding.ResultNotReproduced, fmt.Sprintf("not_reproduced_http_%d", resp.StatusCode)
}

// Run enforces human authority, audit gate, current validation, and matching
// approval before recording a synthetic response as a recommendation.
func (r *ReplayRunner) Run(ctx context.Context, in ReplayInput) (finding.ValidationRecord, error) {
	if r == nil || r.d.Findings == nil || r.d.Auth == nil || r.d.Audit == nil || r.d.NewID == nil {
		return finding.ValidationRecord{}, ErrReplayUnavailable
	}
	if err := r.d.Audit.Gate(ctx); err != nil {
		return finding.ValidationRecord{}, err
	}
	who, err := toAuditActor(in.ActorKind, in.ActorUserID, in.ActorRef)
	if err != nil {
		return finding.ValidationRecord{}, err
	}

	deny := func(reason string, ret error) (finding.ValidationRecord, error) {
		if ev, evErr := audit.New(r.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "finding.replay_requested",
			Outcome:   audit.Denied,
			Reason:    reason,
			RequestID: in.RequestID,
			Subject: audit.Subject{
				ProgramID:    in.ProgramID,
				AssessmentID: in.AssessmentID,
				EntityType:   "finding",
				EntityID:     in.FindingID,
			},
		}); evErr == nil {
			_ = r.d.Audit.Record(ctx, ev)
		}
		return finding.ValidationRecord{}, ret
	}

	if in.ActorKind != finding.ActorUser || in.Principal == nil || !authenticatedHuman(in.Principal, in.ActorUserID) {
		return deny("non_human_actor", finding.ErrActorForbidden)
	}
	f, err := r.d.Findings.Store.GetForUpdate(ctx, in.FindingID)
	if err != nil || f.ProgramID != in.ProgramID || f.AssessmentID != in.AssessmentID {
		return deny("finding_scope_mismatch", outbound.ErrFindingNotFound)
	}
	valOK, err := r.d.Auth.CheckValidationCurrent(ctx, in.Principal.UserID(), in.AssessmentID)
	if err != nil || !valOK {
		return deny("validation_stale", ErrReplayValidationStale)
	}
	if strings.TrimSpace(in.ApprovalID) == "" || in.OperationHash.IsZero() {
		return deny("approval_required", ErrReplayApprovalRequired)
	}
	apOK, err := r.d.Auth.CheckApprovalForOperation(ctx, in.AssessmentID, in.ApprovalID, in.OperationHash)
	if err != nil || !apOK {
		return deny("approval_mismatch", ErrReplayApprovalRequired)
	}
	reqEv, err := audit.New(r.d.NewID(), audit.Input{
		Actor:     who,
		Action:    "finding.replay_requested",
		Outcome:   audit.Success,
		RequestID: in.RequestID,
		Subject: audit.Subject{
			ProgramID:    in.ProgramID,
			AssessmentID: in.AssessmentID,
			EntityType:   "finding",
			EntityID:     in.FindingID,
		},
		Detail: map[string]any{"approvalId": in.ApprovalID},
	})
	if err != nil {
		return finding.ValidationRecord{}, err
	}
	if err := r.d.Audit.Require(ctx, reqEv); err != nil {
		return finding.ValidationRecord{}, err
	}

	result, note := ClassifyReplayResult(in.Response, in.ResponseError, in.ExpectedMarker)

	return r.d.Findings.RecordValidation(ctx, RecordValidationInput{
		FindingID:        in.FindingID,
		Kind:             finding.ValidationReproductionReplay,
		Result:           result,
		Origin:           finding.OriginHuman,
		IsRecommendation: true,
		Notes:            note,
		Principal:        in.Principal,
		ActorKind:        finding.ActorUser,
		ActorUserID:      in.Principal.UserID(),
		RequestID:        in.RequestID,
	})
}
