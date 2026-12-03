// Package approval implements M19 canonical operations, plan items, and the
// approval application lifecycle (request, approve with policy-store ceilings
// and single-use intrusive re-authentication, revoke, and transactional consume
// via G-consume). Closes TD-M2-08, TD-M4-05, and TD-M5-01 (for approval.*).
// Scoped strictly to state, authorization, and audit (no tool dispatch).
package approval

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// CeilingProvider supplies current M16 policy-store approval ceilings (TD-M2-02).
type CeilingProvider interface {
	ApprovalCeilings(ctx context.Context, class operation.RiskClass) (approval.Ceilings, error)
	EvaluatorPolicyState(ctx context.Context, programID string) (scope.PolicyState, error)
}

type Deps struct {
	Store    outbound.ApprovalLifecycleStore
	Uses     outbound.ApprovalUses
	Ceilings CeilingProvider
	Tx       outbound.Transactor
	Reauth   inbound.Reauth
	Audit    outbound.AuditSink
	NewID    func() string
	Now      func() time.Time
}

type Service struct {
	d Deps
}

func New(d Deps) *Service {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Service{d: d}
}

// IntrusiveReauthSubject builds the canonical subject map for PurposeApprovalIntrusive
// used identically when issuing and consuming a re-authentication grant (TD-M4-05).
func IntrusiveReauthSubject(approvalID string, opHash operation.Hash) map[string]any {
	return map[string]any{
		"approvalId":    approvalID,
		"operationHash": opHash.String(),
	}
}

type CreatePlanItemInput struct {
	ProgramID    string
	AssessmentID string
	TargetID     string
	Operation    operation.Operation
	Rationale    string
	RequestID    string
}

// CreateOperationAndPlanItem persists a canonical operation and a human plan
// item bound to it in one audited transaction (M19).
func (s *Service) CreateOperationAndPlanItem(ctx context.Context, p inbound.Principal, in CreatePlanItemInput) (outbound.OperationRecord, outbound.PlanItemRecord, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.OperationRecord{}, outbound.PlanItemRecord{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return outbound.OperationRecord{}, outbound.PlanItemRecord{}, err
	}
	if in.ProgramID == "" || in.AssessmentID == "" || in.TargetID == "" || in.Operation.Hash().IsZero() {
		return outbound.OperationRecord{}, outbound.PlanItemRecord{}, errors.New("approval: program, assessment, target, and canonical operation are required")
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.OperationRecord{}, outbound.PlanItemRecord{}, err
	}

	opID := s.d.NewID()
	planID := s.d.NewID()
	opRec := outbound.OperationRecord{
		ID:                   opID,
		ProgramID:            in.ProgramID,
		AssessmentID:         in.AssessmentID,
		OperationHash:        in.Operation.Hash(),
		ToolKey:              in.Operation.ToolKey(),
		OperationKind:        in.Operation.Kind(),
		RiskClass:            riskClassSQL(in.Operation.Class()),
		CanonicalTarget:      in.Operation.Target(),
		Parameters:           in.Operation.Params(),
		DeclaredDestinations: in.Operation.Destinations(),
		Limits:               in.Operation.Limits(),
		ManifestDigest:       in.Operation.ManifestDigest(),
	}
	planRec := outbound.PlanItemRecord{
		ID:           planID,
		ProgramID:    in.ProgramID,
		AssessmentID: in.AssessmentID,
		TargetID:     in.TargetID,
		OperationID:  opID,
		Origin:       "human",
		Status:       "proposed",
		Rationale:    strings.TrimSpace(in.Rationale),
	}

	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		if err := s.d.Store.InsertOperation(txCtx, opRec); err != nil {
			return err
		}
		if err := s.d.Store.InsertPlanItem(txCtx, planRec); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "plan_item.created",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject: audit.Subject{
				ProgramID:    in.ProgramID,
				AssessmentID: in.AssessmentID,
				EntityType:   "plan_item",
				EntityID:     planID,
			},
			Detail: map[string]any{"operationId": opID, "riskClass": opRec.RiskClass},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return outbound.OperationRecord{}, outbound.PlanItemRecord{}, err
	}
	return opRec, planRec, nil
}

type RequestApprovalInput struct {
	ProgramID          string
	AssessmentID       string
	OperationID        string
	Operation          operation.Operation
	ValidationID       string
	ScopeVersionID     string
	PolicySnapshotHash [32]byte
	RequestID          string
}

// RequestApproval creates a pending approval bound to one canonical operation,
// validation, scope version, and policy snapshot (TD-M2-08, TD-M5-01).
func (s *Service) RequestApproval(ctx context.Context, p inbound.Principal, in RequestApprovalInput) (outbound.ApprovalRecord, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.ApprovalRecord{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return outbound.ApprovalRecord{}, err
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.ApprovalRecord{}, err
	}
	apprID := s.d.NewID()
	bind := approval.Binding{
		ScopeVersionID: in.ScopeVersionID,
		ValidationID:   in.ValidationID,
		PolicySnapshot: in.PolicySnapshotHash,
	}
	now := s.d.Now().UTC()
	if _, err := approval.Request(apprID, in.Operation, p.Actor(), bind, now); err != nil {
		return outbound.ApprovalRecord{}, err
	}
	maxUses, maxAttempts := 1, 1
	rec := outbound.ApprovalRecord{
		ID:                 apprID,
		ProgramID:          in.ProgramID,
		AssessmentID:       in.AssessmentID,
		OperationID:        in.OperationID,
		RiskClass:          riskClassSQL(in.Operation.Class()),
		Status:             "pending",
		RequestedByUserID:  p.UserID(),
		MaxUses:            maxUses,
		MaxAttempts:        maxAttempts,
		ValidationID:       in.ValidationID,
		ScopeVersionID:     in.ScopeVersionID,
		PolicySnapshotHash: in.PolicySnapshotHash,
	}

	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		storedOp, err := s.d.Store.GetOperation(txCtx, in.OperationID)
		if err != nil {
			return err
		}
		if storedOp.OperationHash != in.Operation.Hash() {
			return outbound.ErrApprovalHashMismatch
		}
		if err := s.d.Store.InsertApproval(txCtx, rec); err != nil {
			return err
		}
		if err := s.d.Store.InsertApprovalEvent(txCtx, outbound.ApprovalEventRecord{
			ID: s.d.NewID(), ApprovalID: apprID, EventType: "requested",
			ActorKind: "user", ActorUserID: p.UserID(), RequestID: in.RequestID,
		}); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "approval.requested",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject: audit.Subject{
				ProgramID:      in.ProgramID,
				AssessmentID:   in.AssessmentID,
				ScopeVersionID: in.ScopeVersionID,
				ApprovalID:     apprID,
				EntityType:     "approval",
				EntityID:       apprID,
			},
			Detail: map[string]any{"operationId": in.OperationID, "riskClass": rec.RiskClass},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return outbound.ApprovalRecord{}, err
	}
	return rec, nil
}

type ApproveInput struct {
	ApprovalID            string
	Operation             operation.Operation
	RenderedOperationHash operation.Hash // Hash of canonical op rendered to researcher (TD-M2-08)
	Terms                 approval.Terms
	RequestID             string
}

// Approve transitions a pending approval to approved inside one transaction:
// checks human actor, rendered operation hash parity, current policy snapshot,
// M16 policy-store ceilings via domain/approval.Approve, single-use intrusive
// re-authentication grant (TD-M4-05), and fail-closed AuditSink.Require (TD-M5-01).
func (s *Service) Approve(ctx context.Context, p inbound.Principal, in ApproveInput) (outbound.ApprovalRecord, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.ApprovalRecord{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return outbound.ApprovalRecord{}, err
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.ApprovalRecord{}, err
	}
	if s.d.Ceilings == nil {
		return outbound.ApprovalRecord{}, errors.New("approval: policy ceiling provider unavailable")
	}

	now := s.d.Now().UTC()
	var approved outbound.ApprovalRecord
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		rec, err := s.d.Store.GetApprovalForUpdate(txCtx, in.ApprovalID)
		if err != nil {
			return err
		}
		if rec.Status != "pending" {
			return outbound.ErrApprovalInvalidState
		}
		storedOp, err := s.d.Store.GetOperation(txCtx, rec.OperationID)
		if err != nil {
			return err
		}
		// Verify canonical operation rendered to human matches stored operation (TD-M2-08).
		if in.Operation.Hash() != storedOp.OperationHash || in.RenderedOperationHash != storedOp.OperationHash {
			return outbound.ErrApprovalHashMismatch
		}
		// Refuse approval against a stale policy snapshot (D-90).
		policy, err := s.d.Ceilings.EvaluatorPolicyState(txCtx, rec.ProgramID)
		if err != nil {
			return err
		}
		if policy.PolicySnapshot == [32]byte{} || policy.PolicySnapshot != rec.PolicySnapshotHash || policy.ScopeVersionID != rec.ScopeVersionID {
			return outbound.ErrApprovalPolicyStale
		}
		ceilings, err := s.d.Ceilings.ApprovalCeilings(txCtx, in.Operation.Class())
		if err != nil {
			return err
		}
		bind := approval.Binding{
			ScopeVersionID: rec.ScopeVersionID,
			ValidationID:   rec.ValidationID,
			PolicySnapshot: rec.PolicySnapshotHash,
		}
		domainReq, err := approval.Request(rec.ID, in.Operation, p.Actor(), bind, now.Add(-time.Second))
		if err != nil {
			return err
		}
		if _, err := domainReq.Approve(p.Actor(), in.Terms, now, ceilings); err != nil {
			return err
		}
		// Intrusive operations require a fresh single-use re-authentication grant
		// bound to (approvalId, operationHash) consumed in the same transaction (TD-M4-05).
		if in.Operation.Class() == operation.ClassIntrusive {
			if s.d.Reauth == nil {
				return inbound.ErrReauthRequired
			}
			subHash, err := identity.SubjectHash(identity.PurposeApprovalIntrusive, IntrusiveReauthSubject(rec.ID, storedOp.OperationHash))
			if err != nil {
				return err
			}
			if err := s.d.Reauth.Consume(txCtx, p, inbound.ReauthUse{
				GrantID:     in.Terms.ReauthGrantID,
				Purpose:     identity.PurposeApprovalIntrusive,
				SubjectHash: subHash,
			}); err != nil {
				return err
			}
		}

		updated, err := s.d.Store.ApproveApproval(txCtx, rec.ID, p.UserID(), now, in.Terms.ExpiresAt, in.Terms.MaxUses, in.Terms.MaxAttempts, in.Terms.ReauthGrantID)
		if err != nil {
			return err
		}
		if err := s.d.Store.InsertApprovalEvent(txCtx, outbound.ApprovalEventRecord{
			ID: s.d.NewID(), ApprovalID: rec.ID, EventType: "approved",
			ActorKind: "user", ActorUserID: p.UserID(), RequestID: in.RequestID,
		}); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "approval.approved",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject: audit.Subject{
				ProgramID:      rec.ProgramID,
				AssessmentID:   rec.AssessmentID,
				ScopeVersionID: rec.ScopeVersionID,
				ApprovalID:     rec.ID,
				EntityType:     "approval",
				EntityID:       rec.ID,
			},
			Detail: map[string]any{"maxUses": in.Terms.MaxUses, "maxAttempts": in.Terms.MaxAttempts},
		})
		if err != nil {
			return err
		}
		if err := s.d.Audit.Require(txCtx, ev); err != nil {
			return err
		}
		approved = updated
		return nil
	})
	if err != nil {
		return outbound.ApprovalRecord{}, err
	}
	return approved, nil
}

// Revoke revokes an approval inside a transaction and records approval.revoked
// through AuditSink.Record so revocation still takes effect even if audit fails (TD-M5-01).
func (s *Service) Revoke(ctx context.Context, p inbound.Principal, approvalID, reason, requestID string) (outbound.ApprovalRecord, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.ApprovalRecord{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return outbound.ApprovalRecord{}, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return outbound.ApprovalRecord{}, errors.New("approval: revoke reason is required")
	}
	now := s.d.Now().UTC()
	var revoked outbound.ApprovalRecord
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		rec, err := s.d.Store.GetApprovalForUpdate(txCtx, approvalID)
		if err != nil {
			return err
		}
		if rec.Status != "pending" && rec.Status != "approved" {
			return outbound.ErrApprovalInvalidState
		}
		updated, err := s.d.Store.RevokeApproval(txCtx, approvalID, p.UserID(), reason, now)
		if err != nil {
			return err
		}
		if err := s.d.Store.InsertApprovalEvent(txCtx, outbound.ApprovalEventRecord{
			ID: s.d.NewID(), ApprovalID: approvalID, EventType: "revoked",
			ActorKind: "user", ActorUserID: p.UserID(), ReasonCode: "manual_revoke", RequestID: requestID,
		}); err != nil {
			return err
		}
		revoked = updated
		return nil
	})
	if err != nil {
		return outbound.ApprovalRecord{}, err
	}
	// TD-M5-01: revocation takes effect even if audit Record fails.
	if ev, aerr := audit.New(s.d.NewID(), audit.Input{
		Actor:     who,
		Action:    "approval.revoked",
		Outcome:   audit.Success,
		RequestID: requestID,
		Subject: audit.Subject{
			ProgramID:      revoked.ProgramID,
			AssessmentID:   revoked.AssessmentID,
			ScopeVersionID: revoked.ScopeVersionID,
			ApprovalID:     revoked.ID,
			EntityType:     "approval",
			EntityID:       revoked.ID,
		},
		Detail: map[string]any{"note": reason},
	}); aerr == nil {
		_ = s.d.Audit.Record(ctx, ev)
	}
	return revoked, nil
}

// Consume atomically consumes one approval use for a job through the existing
// PostgreSQL consume_approval_use function (G-consume, D-90).
func (s *Service) Consume(ctx context.Context, req outbound.ApprovalClaim) (outbound.ClaimResult, error) {
	if s.d.Uses == nil {
		return outbound.ClaimResult{}, errors.New("approval: ApprovalUses store unavailable")
	}
	return s.d.Uses.Claim(ctx, req)
}

func riskClassSQL(c operation.RiskClass) string {
	switch c {
	case operation.ClassPassive:
		return "passive"
	case operation.ClassLowImpact:
		return "low_impact"
	case operation.ClassIntrusive:
		return "intrusive"
	default:
		return fmt.Sprintf("unknown_%d", c)
	}
}
