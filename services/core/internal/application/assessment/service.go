// Package assessment implements M21: assessment lifecycle transitions (ready,
// start, pause, resume, complete, cancel), status summary, and E1 job creation
// from accepted plan items through the single M7 application/scope evaluator
// (TD-M2-09) with fail-closed audit gating (TD-M5-01) and D-89 address policy
// availability checks.
package assessment

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type ReadinessChecker interface {
	CheckAssessmentReadiness(ctx context.Context, programID string) error
	EvaluatorPolicyState(ctx context.Context, programID string) (scope.PolicyState, error)
}

type Deps struct {
	Store         outbound.AssessmentStore
	Validations   outbound.ValidationStore
	Approvals     outbound.ApprovalLifecycleStore
	Readiness     ReadinessChecker
	AddressPolicy outbound.AddressPolicy
	Resolver      outbound.DNSResolver
	ScopeEval     inbound.ScopeEvaluator
	Audit         outbound.AuditSink
	Tx            outbound.Transactor
	NewID         func() string
	Now           func() time.Time
}

type Service struct {
	d Deps
}

func New(d Deps) *Service {
	if d.Now == nil {
		d.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Service{d: d}
}

type TransitionInput struct {
	AssessmentID string
	Action       string // ready, start, pause, resume, complete, cancel
	Reason       string
	RequestID    string
}

var allowedAssessmentTransitions = map[string]map[string]string{
	"ready":    {"draft": "ready"},
	"start":    {"ready": "running"},
	"pause":    {"running": "paused"},
	"resume":   {"paused": "running"},
	"complete": {"running": "completed", "paused": "completed"},
	"cancel":   {"draft": "cancelled", "ready": "cancelled", "running": "cancelled", "paused": "cancelled"},
}

var transitionAuditActions = map[string]string{
	"ready":    "assessment.ready",
	"start":    "assessment.started",
	"pause":    "assessment.paused",
	"resume":   "assessment.resumed",
	"complete": "assessment.completed",
	"cancel":   "assessment.cancelled",
}

func requireHumanOwner(p inbound.Principal, ownerUserID string) (audit.Actor, error) {
	if p == nil || !p.Actor().IsHuman() {
		return audit.Actor{}, outbound.ErrActorForbidden
	}
	if ownerUserID != "" && p.UserID() != ownerUserID {
		return audit.Actor{}, outbound.ErrAssessmentNotFound
	}
	return audit.FromActor(p.Actor())
}

// Get returns the assessment for its human owner (BOLA-safe).
func (s *Service) Get(ctx context.Context, p inbound.Principal, assessmentID string) (outbound.AssessmentDetail, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.AssessmentDetail{}, outbound.ErrActorForbidden
	}
	a, err := s.d.Store.GetAssessment(ctx, assessmentID)
	if err != nil {
		return outbound.AssessmentDetail{}, err
	}
	if a.OwnerUserID != p.UserID() {
		return outbound.AssessmentDetail{}, outbound.ErrAssessmentNotFound
	}
	return a, nil
}

// StatusSummary returns the assessment status and entity counts (M21).
func (s *Service) StatusSummary(ctx context.Context, p inbound.Principal, assessmentID string) (outbound.AssessmentStatusSummary, error) {
	a, err := s.Get(ctx, p, assessmentID)
	if err != nil {
		return outbound.AssessmentStatusSummary{}, err
	}
	sum, err := s.d.Store.GetAssessmentSummary(ctx, a.ID)
	if err != nil {
		return outbound.AssessmentStatusSummary{}, err
	}
	if s.d.Validations != nil && s.d.Readiness != nil {
		_, _, ok, _ := s.currentValidation(ctx, a)
		sum.ValidationCurrent = ok
	}
	return sum, nil
}

// Transition applies one human assessment lifecycle action (ready, start,
// pause, resume, complete, cancel). Ready, start, and resume fail closed when
// the target validation is stale/expired or AddressPolicy is unavailable (D-89).
func (s *Service) Transition(ctx context.Context, p inbound.Principal, in TransitionInput) (outbound.AssessmentDetail, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.AssessmentDetail{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return outbound.AssessmentDetail{}, err
	}
	targets, ok := allowedAssessmentTransitions[in.Action]
	if !ok {
		return outbound.AssessmentDetail{}, outbound.ErrAssessmentTransition
	}
	// Cancellation takes effect even when audit is degraded (D-48 / TD-M5-01);
	// all other starts/transitions require healthy AuditSink.Gate.
	if in.Action != "cancel" {
		if err := s.d.Audit.Gate(ctx); err != nil {
			return outbound.AssessmentDetail{}, err
		}
	}

	reqID := in.RequestID
	if reqID == "" {
		reqID = s.d.NewID()
	}
	needsValidation := in.Action == "ready" || in.Action == "start" || in.Action == "resume"

	var updated outbound.AssessmentDetail
	var deniedReason string
	var deniedAssessment outbound.AssessmentDetail
	now := s.d.Now().UTC()

	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		a, err := s.d.Store.GetAssessmentForUpdate(txCtx, in.AssessmentID)
		if err != nil {
			return err
		}
		if a.OwnerUserID != p.UserID() {
			return outbound.ErrAssessmentNotFound
		}
		if a.ProgramStatus == "archived" {
			deniedReason = "program_archived"
			deniedAssessment = a
			return outbound.ErrAssessmentProgramArchived
		}
		toStatus, legal := targets[a.Status]
		if !legal {
			return outbound.ErrAssessmentTransition
		}
		if in.Action == "complete" {
			running, rErr := s.d.Store.CountRunningJobs(txCtx, a.ID)
			if rErr != nil {
				return rErr
			}
			if running > 0 {
				deniedReason = "jobs_running"
				deniedAssessment = a
				return outbound.ErrAssessmentJobsRunning
			}
		}

		validationID := a.CurrentValidationID
		if needsValidation {
			if err := s.checkAddressPolicyAvailable(txCtx); err != nil {
				deniedReason = "address_policy_unavailable"
				deniedAssessment = a
				return err
			}
			if s.d.Readiness != nil {
				if err := s.d.Readiness.CheckAssessmentReadiness(txCtx, a.ProgramID); err != nil {
					deniedReason = "refused_exclusions_open"
					deniedAssessment = a
					return err
				}
			}
			val, targets, valid, vErr := s.currentValidation(txCtx, a)
			if vErr != nil || !valid {
				deniedReason = "validation_stale"
				deniedAssessment = a
				return outbound.ErrValidationRequired
			}
			if err := s.recheckTargetsAddressPolicy(txCtx, a, val, targets, now); err != nil {
				deniedReason = "address_policy_denied"
				deniedAssessment = a
				return err
			}
			validationID = val.ID
		}

		next, err := s.d.Store.UpdateAssessmentStatus(
			txCtx, a.ID, a.Status, toStatus, validationID, p.UserID(),
			strings.TrimSpace(in.Reason), s.d.NewID(), reqID, a.Version, now,
		)
		if err != nil {
			return err
		}

		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    transitionAuditActions[in.Action],
			Outcome:   audit.Success,
			RequestID: reqID,
			Subject:   audit.Subject{ProgramID: a.ProgramID, AssessmentID: a.ID, EntityType: "assessment", EntityID: a.ID},
			Detail:    map[string]any{"fromStatus": a.Status, "toStatus": toStatus},
		})
		if err != nil {
			return err
		}
		if in.Action != "cancel" {
			if err := s.d.Audit.Require(txCtx, ev); err != nil {
				return err
			}
		}
		updated = next
		return nil
	})
	if err != nil {
		if deniedReason != "" {
			s.recordDenied(ctx, who, transitionAuditActions[in.Action], deniedReason, reqID, deniedAssessment)
		}
		return outbound.AssessmentDetail{}, err
	}
	if in.Action == "cancel" {
		// Cancellation takes effect even if audit write fails (TD-M5-01); record
		// after Tx commits so the row lock on assessments is already released.
		if ev, evErr := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    transitionAuditActions[in.Action],
			Outcome:   audit.Success,
			RequestID: reqID,
			Subject:   audit.Subject{ProgramID: updated.ProgramID, AssessmentID: updated.ID, EntityType: "assessment", EntityID: updated.ID},
			Detail:    map[string]any{"toStatus": updated.Status},
		}); evErr == nil {
			_ = s.d.Audit.Record(ctx, ev)
		}
	}
	return updated, nil
}

// AcceptPlanItem marks a proposed plan item accepted by the human researcher.
func (s *Service) AcceptPlanItem(ctx context.Context, p inbound.Principal, planItemID string) (outbound.PlanItemRecord, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.PlanItemRecord{}, outbound.ErrActorForbidden
	}
	var out outbound.PlanItemRecord
	err := s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		pi, err := s.d.Store.GetPlanItemForUpdate(txCtx, planItemID)
		if err != nil {
			return err
		}
		a, err := s.d.Store.GetAssessment(txCtx, pi.AssessmentID)
		if err != nil {
			return err
		}
		if a.OwnerUserID != p.UserID() {
			return outbound.ErrPlanItemNotFound
		}
		if a.ProgramStatus == "archived" {
			return outbound.ErrAssessmentProgramArchived
		}
		accepted, err := s.d.Store.AcceptPlanItem(txCtx, pi.ID, p.UserID(), s.d.Now().UTC())
		if err != nil {
			return err
		}
		out = accepted
		return nil
	})
	return out, err
}

type CreateJobInput struct {
	PlanItemID string
	ApprovalID string // required for low_impact and intrusive operations
	RequestID  string
}

// CreateJobFromPlanItem converts an accepted plan item into a queued job at E1
// using the single M7 application/scope evaluator (TD-M2-09) and fail-closed
// audit gating (TD-M5-01).
func (s *Service) CreateJobFromPlanItem(ctx context.Context, p inbound.Principal, in CreateJobInput) (outbound.CreateJobRecord, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.CreateJobRecord{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return outbound.CreateJobRecord{}, err
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.CreateJobRecord{}, err
	}
	if s.d.ScopeEval == nil {
		return outbound.CreateJobRecord{}, outbound.ErrJobPolicyDenied
	}
	if err := s.checkAddressPolicyAvailable(ctx); err != nil {
		return outbound.CreateJobRecord{}, err
	}

	reqID := in.RequestID
	if reqID == "" {
		reqID = s.d.NewID()
	}

	var created outbound.CreateJobRecord
	var deniedReason string
	var deniedAssessment outbound.AssessmentDetail
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		pi, err := s.d.Store.GetPlanItemForUpdate(txCtx, in.PlanItemID)
		if err != nil {
			return err
		}
		if pi.Status != "accepted" {
			return outbound.ErrPlanItemNotAccepted
		}
		a, err := s.d.Store.GetAssessmentForUpdate(txCtx, pi.AssessmentID)
		if err != nil {
			return err
		}
		if a.OwnerUserID != p.UserID() {
			return outbound.ErrAssessmentNotFound
		}
		if a.ProgramStatus == "archived" {
			deniedReason, deniedAssessment = "program_archived", a
			return outbound.ErrAssessmentProgramArchived
		}
		if a.Status != "ready" && a.Status != "running" {
			deniedReason, deniedAssessment = "assessment_not_active", a
			return outbound.ErrAssessmentTransition
		}

		val, targets, valid, vErr := s.currentValidation(txCtx, a)
		if vErr != nil || !valid {
			deniedReason, deniedAssessment = "validation_stale", a
			return outbound.ErrValidationRequired
		}
		if err := s.recheckTargetsAddressPolicy(txCtx, a, val, targets, s.d.Now().UTC()); err != nil {
			deniedReason, deniedAssessment = "address_policy_denied", a
			return err
		}

		op, err := s.d.Approvals.GetOperation(txCtx, pi.OperationID)
		if err != nil {
			return err
		}
		risk := job.Risk(op.RiskClass)
		if risk.NeedsApproval() {
			if strings.TrimSpace(in.ApprovalID) == "" {
				deniedReason, deniedAssessment = "approval_required", a
				return outbound.ErrJobApprovalRequired
			}
			ap, err := s.d.Approvals.GetApprovalForUpdate(txCtx, in.ApprovalID)
			if err != nil {
				deniedReason, deniedAssessment = "approval_not_found", a
				return outbound.ErrJobApprovalRequired
			}
			apOp, err := s.d.Approvals.GetOperation(txCtx, ap.OperationID)
			if err != nil || ap.Status != "approved" || ap.AssessmentID != a.ID || apOp.OperationHash != op.OperationHash {
				deniedReason, deniedAssessment = "approval_operation_mismatch", a
				return outbound.ErrJobApprovalRequired
			}
			if ap.ExpiresAt != nil && !s.d.Now().UTC().Before(*ap.ExpiresAt) {
				deniedReason, deniedAssessment = "approval_expired", a
				return outbound.ErrJobApprovalRequired
			}
		}

		jobID := s.d.NewID()
		maxAttempts := 1
		if risk == job.Passive {
			maxAttempts = 3
		}
		rec := outbound.CreateJobRecord{
			ID:                   jobID,
			ProgramID:            a.ProgramID,
			AssessmentID:         a.ID,
			JobKind:              "tool_operation",
			OperationID:          op.ID,
			PlanItemID:           pi.ID,
			RiskClass:            op.RiskClass,
			State:                "queued",
			ApprovalID:           in.ApprovalID,
			ScopeVersionID:       val.ScopeVersionID,
			ValidationID:         val.ID,
			MaxExecutionAttempts: maxAttempts,
			CreatedBy:            p.UserID(),
		}

		if err := s.d.Store.InsertJobAndConvertPlanItem(txCtx, rec, s.d.NewID(), p.UserID()); err != nil {
			return err
		}

		evalRes, evalErr := s.d.ScopeEval.Evaluate(txCtx, inbound.ScopeRequest{
			Point: scope.PointE1,
			Job: outbound.JobRecord{
				ID:             jobID,
				ProgramID:      a.ProgramID,
				AssessmentID:   a.ID,
				OperationID:    op.ID,
				Risk:           risk,
				ApprovalID:     in.ApprovalID,
				ScopeVersionID: val.ScopeVersionID,
				ValidationID:   val.ID,
			},
		})
		if evalErr != nil || evalRes.Verdict.Outcome != scope.OutcomeAllow {
			deniedReason, deniedAssessment = "policy_denied", a
			return outbound.ErrJobPolicyDenied
		}

		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "job.created",
			Outcome:   audit.Success,
			RequestID: reqID,
			Subject:   audit.Subject{ProgramID: a.ProgramID, AssessmentID: a.ID, JobID: jobID, EntityType: "job", EntityID: jobID},
			Detail:    map[string]any{"planItemId": pi.ID, "decisionId": evalRes.DecisionID, "riskClass": op.RiskClass},
		})
		if err != nil {
			return err
		}
		if err := s.d.Audit.Require(txCtx, ev); err != nil {
			return err
		}
		created = rec
		return nil
	})
	if err != nil && deniedReason != "" {
		s.recordDenied(ctx, who, "job.created", deniedReason, reqID, deniedAssessment)
	}
	return created, err
}

func (s *Service) checkAddressPolicyAvailable(ctx context.Context) error {
	if s.d.AddressPolicy == nil {
		return outbound.ErrAddressPolicyRequired
	}
	// The documentation prefix must be denied by the special-purpose table.
	// A missing endpoint snapshot prevents the policy from reaching that table.
	decision, err := s.d.AddressPolicy.Evaluate(ctx, outbound.AddressCheckRequest{
		Addr: netip.MustParseAddr("192.0.2.1"),
		Port: 443,
	})
	if err != nil || decision.Allowed || decision.Reason != outbound.DenyIANASpecialPurpose {
		return outbound.ErrAddressPolicyRequired
	}
	return nil
}

func (s *Service) currentValidation(ctx context.Context, a outbound.AssessmentDetail) (outbound.TargetValidationRecord, []outbound.TargetValidationItemRecord, bool, error) {
	if s.d.Validations == nil || s.d.Readiness == nil {
		return outbound.TargetValidationRecord{}, nil, false, outbound.ErrValidationRequired
	}
	val, found, err := s.d.Validations.LatestValidationForAssessment(ctx, a.ID)
	if err != nil || !found {
		return outbound.TargetValidationRecord{}, nil, false, err
	}
	now := s.d.Now().UTC()
	if val.Status != "current" || val.InvalidatedAt != nil || !now.Before(val.ExpiresAt) {
		return val, nil, false, nil
	}
	ps, err := s.d.Readiness.EvaluatorPolicyState(ctx, a.ProgramID)
	if err != nil {
		return val, nil, false, err
	}
	if ps.ScopeVersionID != val.ScopeVersionID || ps.PolicySnapshot != val.PolicySnapshotHash {
		return val, nil, false, nil
	}
	verified, targets, err := s.d.Validations.GetValidation(ctx, val.ID)
	if err != nil {
		return val, nil, false, err
	}
	if verified.Status != "current" || len(targets) == 0 {
		return val, nil, false, nil
	}
	for _, target := range targets {
		if target.Decision != "allow" {
			return val, nil, false, nil
		}
	}
	if err := s.d.Validations.CheckAssessmentTargets(ctx, a.ProgramID, a.ID, targets); err != nil {
		return val, nil, false, err
	}
	return val, targets, true, nil
}

// recheckTargetsAddressPolicy enforces D-89 by freshly evaluating every real
// assessment target's resolved address(es) against the shared AddressPolicy
// using the exact validated port (never guessing ports; legacy records without
// a persisted port or with a target-set hash mismatch fail closed).
func (s *Service) recheckTargetsAddressPolicy(ctx context.Context, a outbound.AssessmentDetail, val outbound.TargetValidationRecord, targets []outbound.TargetValidationItemRecord, now time.Time) error {
	if s.d.AddressPolicy == nil {
		return outbound.ErrAddressPolicyRequired
	}
	// Verify every target carries its recorded port and matches val.TargetSetHash.
	vals := make([]string, len(targets))
	for i, tgt := range targets {
		if tgt.Port == 0 {
			return outbound.ErrValidationRequired
		}
		vals[i] = fmt.Sprintf("%q:%q:%d", tgt.TargetID, strings.ToLower(strings.TrimSpace(tgt.CanonicalValue)), tgt.Port)
	}
	slices.Sort(vals)
	h := sha256.New()
	for _, v := range vals {
		h.Write([]byte(v))
		h.Write([]byte{'\n'})
	}
	var computed [32]byte
	copy(computed[:], h.Sum(nil))
	if computed != val.TargetSetHash {
		return outbound.ErrValidationRequired
	}

	origin := outbound.OriginValidation
	if val.AttestationKind == "lab" {
		origin = outbound.OriginInitialTarget
	}
	for _, tgt := range targets {
		addrs, wasLiteral, err := s.resolveTargetAddrs(ctx, tgt.CanonicalValue)
		if err != nil || len(addrs) == 0 {
			return outbound.ErrAddressPolicyRequired
		}
		for _, ip := range addrs {
			dec, err := s.d.AddressPolicy.Evaluate(ctx, outbound.AddressCheckRequest{
				ProgramID:    a.ProgramID,
				AssessmentID: a.ID,
				Origin:       origin,
				Addr:         ip,
				Port:         tgt.Port,
				WasLiteralIP: wasLiteral,
				Now:          now,
			})
			if err != nil || !dec.Allowed {
				return outbound.ErrAddressPolicyRequired
			}
		}
	}
	return nil
}

func (s *Service) resolveTargetAddrs(ctx context.Context, canonical string) ([]netip.Addr, bool, error) {
	if ip, err := netip.ParseAddr(canonical); err == nil {
		return []netip.Addr{ip}, true, nil
	}
	if pfx, err := netip.ParsePrefix(canonical); err == nil {
		if pfx.Bits() == pfx.Addr().BitLen() {
			return []netip.Addr{pfx.Addr()}, true, nil
		}
		// The policy verifies individual addresses. Two addresses cannot
		// establish that every address in a range is permitted.
		return nil, false, outbound.ErrAddressPolicyRequired
	}
	if s.d.Resolver == nil {
		return nil, false, outbound.ErrAddressPolicyRequired
	}
	addrs, err := s.d.Resolver.LookupNetIP(ctx, canonical)
	return addrs, false, err
}

func (s *Service) recordDenied(ctx context.Context, who audit.Actor, action, reason, reqID string, a outbound.AssessmentDetail) {
	ev, err := audit.New(s.d.NewID(), audit.Input{
		Actor:     who,
		Action:    action,
		Outcome:   audit.Denied,
		Reason:    reason,
		RequestID: reqID,
		Subject:   audit.Subject{ProgramID: a.ProgramID, AssessmentID: a.ID, EntityType: "assessment", EntityID: a.ID},
	})
	if err == nil {
		_ = s.d.Audit.Record(ctx, ev)
	}
}
