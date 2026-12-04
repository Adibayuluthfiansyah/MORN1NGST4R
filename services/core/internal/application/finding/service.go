// Package finding implements the M22 finding lifecycle, deduplication,
// validation records, human-only verification, and M14 reporting read contract.
package finding

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

var (
	ErrInvalidInput            = errors.New("finding: invalid input")
	ErrEvidenceRequired        = errors.New("finding: at least one evidence item is required for verification")
	ErrEvidenceIntegrityFailed = errors.New("finding: evidence failed integrity check or is unavailable")
	ErrEvidenceProgramMismatch = errors.New("finding: evidence does not belong to finding program and assessment")
	ErrEvidenceValidationLink  = errors.New("finding: evidence is not linked to the selected validation")
	ErrNotesRequired           = errors.New("finding: human verification notes are required")
)

type EvidenceIntegrityVerifier interface {
	VerifyFresh(ctx context.Context, p inbound.Principal, requestID, evidenceID string) (outbound.EvidenceIntegrityCheckResult, error)
}

type VerificationPolicy interface {
	GetCurrentPolicySetting(context.Context, string) (outbound.PolicySettingRecord, bool, error)
}

type Deps struct {
	Store            outbound.FindingStore
	EvidenceVerifier EvidenceIntegrityVerifier
	Audit            outbound.AuditSink
	Tx               outbound.Transactor
	Policy           VerificationPolicy
	Reauth           inbound.Reauth
	NewID            func() string
	Now              func() time.Time
}

type Service struct{ Deps }

func New(d Deps) *Service {
	if d.Now == nil {
		d.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Service{Deps: d}
}

type IngestInput struct {
	Principal          inbound.Principal
	ProgramID          string
	AssessmentID       string
	AssetID            string
	EndpointID         string
	CanonicalTarget    string
	VulnerabilityClass string
	ParameterName      string
	Title              string
	Description        string
	Origin             finding.Origin
	ActorKind          finding.ActorKind
	ActorUserID        string
	ActorRef           string
	EvidenceID         string
	EvidenceRelation   finding.EvidenceRelation
	RequestID          string
}

// IngestObservation creates a new Candidate finding or, when an observation
// matches an existing (assessment_id, finding_key), attaches the new evidence
// without altering or reopening the existing finding's status (D-75).
func (s *Service) IngestObservation(ctx context.Context, in IngestInput) (finding.Finding, bool, error) {
	if err := s.Audit.Gate(ctx); err != nil {
		return finding.Finding{}, false, err
	}
	if strings.TrimSpace(in.ProgramID) == "" || strings.TrimSpace(in.AssessmentID) == "" || strings.TrimSpace(in.Title) == "" {
		return finding.Finding{}, false, ErrInvalidInput
	}
	if strings.TrimSpace(in.AssetID) == "" && strings.TrimSpace(in.EndpointID) == "" {
		return finding.Finding{}, false, ErrInvalidInput
	}
	if _, err := finding.ParseOrigin(string(in.Origin)); err != nil {
		return finding.Finding{}, false, err
	}
	if _, err := finding.ParseActorKind(string(in.ActorKind)); err != nil {
		return finding.Finding{}, false, err
	}
	if (in.ActorKind == finding.ActorUser) != (strings.TrimSpace(in.ActorUserID) != "") {
		return finding.Finding{}, false, ErrInvalidInput
	}
	if in.ActorKind == finding.ActorUser && !authenticatedHuman(in.Principal, in.ActorUserID) {
		return finding.Finding{}, false, inbound.ErrUnauthenticated
	}
	if (in.ActorKind == finding.ActorUser) != (in.Origin == finding.OriginHuman) {
		return finding.Finding{}, false, ErrInvalidInput
	}
	key, err := finding.ComputeKey(finding.KeyInput{
		AssessmentID:       in.AssessmentID,
		CanonicalTarget:    in.CanonicalTarget,
		VulnerabilityClass: in.VulnerabilityClass,
		ParameterName:      in.ParameterName,
	})
	if err != nil {
		return finding.Finding{}, false, err
	}
	rel := in.EvidenceRelation
	if rel == "" {
		rel = finding.RelationSupports
	}
	if _, err := finding.ParseEvidenceRelation(string(rel)); err != nil {
		return finding.Finding{}, false, err
	}
	who, err := toAuditActor(in.ActorKind, in.ActorUserID, in.ActorRef)
	if err != nil {
		return finding.Finding{}, false, err
	}

	var result finding.Finding
	var created bool
	now := s.Now().UTC()

	err = s.Tx.InTx(ctx, func(txCtx context.Context) error {
		existing, getErr := s.Store.GetByKey(txCtx, in.AssessmentID, key)
		if getErr == nil {
			if existing.ProgramID != in.ProgramID {
				return ErrInvalidInput
			}
			// Duplicate observation: attach evidence only, NEVER change status (D-75).
			if strings.TrimSpace(in.EvidenceID) != "" {
				link := finding.EvidenceLink{
					FindingID:      existing.ID,
					EvidenceID:     in.EvidenceID,
					ProgramID:      existing.ProgramID,
					Relation:       rel,
					LinkedByKind:   in.ActorKind,
					LinkedByUserID: in.ActorUserID,
					LinkedAt:       now,
				}
				if err := s.Store.LinkEvidence(txCtx, link); err != nil {
					return err
				}
				if err := s.requireAudit(txCtx, who, "finding.evidence_linked", in.RequestID, existing, map[string]any{
					"evidenceId": in.EvidenceID,
					"duplicate":  true,
				}); err != nil {
					return err
				}
			}
			result = existing
			created = false
			return nil
		}
		if !errors.Is(getErr, outbound.ErrFindingNotFound) {
			return getErr
		}

		if err := finding.ValidateTransition(finding.TransitionRequest{
			From:      "",
			To:        finding.StatusCandidate,
			ActorKind: in.ActorKind,
		}); err != nil {
			return err
		}

		f := finding.Finding{
			ID:                 s.NewID(),
			ProgramID:          in.ProgramID,
			AssessmentID:       in.AssessmentID,
			FindingKey:         key,
			Title:              in.Title,
			VulnerabilityClass: in.VulnerabilityClass,
			AssetID:            in.AssetID,
			EndpointID:         in.EndpointID,
			ParameterName:      in.ParameterName,
			Description:        in.Description,
			Origin:             in.Origin,
			Status:             finding.StatusCandidate,
			CreatedByKind:      in.ActorKind,
			CreatedByUserID:    in.ActorUserID,
			CreatedAt:          now,
			UpdatedAt:          now,
			Version:            1,
		}
		initial := finding.Transition{
			ID:          s.NewID(),
			FindingID:   f.ID,
			FromStatus:  "",
			ToStatus:    finding.StatusCandidate,
			ActorKind:   in.ActorKind,
			ActorUserID: in.ActorUserID,
			RequestID:   in.RequestID,
			CreatedAt:   now,
		}
		if err := s.Store.InsertFinding(txCtx, f, initial); err != nil {
			return err
		}
		if strings.TrimSpace(in.EvidenceID) != "" {
			if err := s.Store.LinkEvidence(txCtx, finding.EvidenceLink{
				FindingID:      f.ID,
				EvidenceID:     in.EvidenceID,
				ProgramID:      f.ProgramID,
				Relation:       rel,
				LinkedByKind:   in.ActorKind,
				LinkedByUserID: in.ActorUserID,
				LinkedAt:       now,
			}); err != nil {
				return err
			}
		}

		action := "finding.auto_created"
		if in.ActorKind == finding.ActorUser {
			action = "finding.created"
		}
		if err := s.requireAudit(txCtx, who, action, in.RequestID, f, map[string]any{
			"origin": string(f.Origin),
		}); err != nil {
			return err
		}
		result = f
		created = true
		return nil
	})
	if err != nil {
		return finding.Finding{}, false, err
	}
	return result, created, nil
}

type TransitionInput struct {
	Principal    inbound.Principal
	FindingID    string
	To           finding.Status
	ActorKind    finding.ActorKind
	ActorUserID  string
	ActorRef     string
	Reason       string
	ValidationID string
	RequestID    string
}

// Transition applies any non-Verified lifecycle transition under D-75. Direct
// transitions to Verified are refused here: callers must use Verify() so human
// authority, validation records, and live evidence integrity are enforced.
func (s *Service) Transition(ctx context.Context, in TransitionInput) (finding.Finding, error) {
	if err := s.Audit.Gate(ctx); err != nil {
		return finding.Finding{}, err
	}
	if in.ActorKind == finding.ActorUser && !authenticatedHuman(in.Principal, in.ActorUserID) {
		return finding.Finding{}, inbound.ErrUnauthenticated
	}
	who, err := toAuditActor(in.ActorKind, in.ActorUserID, in.ActorRef)
	if err != nil {
		return finding.Finding{}, err
	}

	if in.To == finding.StatusVerified {
		// Any attempt to reach Verified via Transition is refused and audited.
		reason := "use_verify_action"
		retErr := finding.ErrInvalidTransition
		if in.ActorKind != finding.ActorUser {
			reason = "non_human_actor"
			retErr = finding.ErrActorForbidden
		}
		f, _ := s.Store.GetForUpdate(ctx, in.FindingID)
		_ = s.recordDenied(ctx, who, "finding.verified", reason, in.RequestID, f, in.FindingID)
		return finding.Finding{}, retErr
	}

	if (in.ActorKind == finding.ActorUser) != (strings.TrimSpace(in.ActorUserID) != "") {
		return finding.Finding{}, ErrInvalidInput
	}

	var updated finding.Finding
	now := s.Now().UTC()
	err = s.Tx.InTx(ctx, func(txCtx context.Context) error {
		f, err := s.Store.GetForUpdate(txCtx, in.FindingID)
		if err != nil {
			return err
		}
		if err := finding.ValidateTransition(finding.TransitionRequest{
			From:         f.Status,
			To:           in.To,
			ActorKind:    in.ActorKind,
			Reason:       in.Reason,
			ValidationID: in.ValidationID,
		}); err != nil {
			if errors.Is(err, finding.ErrActorForbidden) {
				_ = s.recordDenied(ctx, who, "policy.decision_denied", "actor_forbidden", in.RequestID, f, f.ID)
			}
			return err
		}

		tr := finding.Transition{
			ID:           s.NewID(),
			FindingID:    f.ID,
			FromStatus:   f.Status,
			ToStatus:     in.To,
			ActorKind:    in.ActorKind,
			ActorUserID:  in.ActorUserID,
			Reason:       in.Reason,
			ValidationID: in.ValidationID,
			RequestID:    in.RequestID,
			CreatedAt:    now,
		}
		next, err := s.Store.ApplyTransition(txCtx, f.ID, tr, f.Version)
		if err != nil {
			return err
		}

		action := transitionAuditAction(f.Status, in.To, in.ActorKind)
		if err := s.requireAudit(txCtx, who, action, in.RequestID, next, map[string]any{
			"fromStatus": string(f.Status),
			"toStatus":   string(in.To),
		}); err != nil {
			return err
		}
		updated = next
		return nil
	})
	if err != nil {
		return finding.Finding{}, err
	}
	return updated, nil
}

type RecordValidationInput struct {
	Principal        inbound.Principal
	FindingID        string
	Kind             finding.ValidationKind
	Result           finding.ValidationResult
	Origin           finding.Origin
	IsRecommendation bool
	ReplayJobID      string
	Notes            string
	ActorKind        finding.ActorKind
	ActorUserID      string
	ActorRef         string
	EvidenceIDs      []string
	RequestID        string
}

// RecordValidation appends a validation_records row and links its supporting
// evidence items. Non-human records are strictly marked IsRecommendation=true
// and never alter finding status (D-09, D-75).
func (s *Service) RecordValidation(ctx context.Context, in RecordValidationInput) (finding.ValidationRecord, error) {
	if err := s.Audit.Gate(ctx); err != nil {
		return finding.ValidationRecord{}, err
	}
	if in.ActorKind == finding.ActorUser && !authenticatedHuman(in.Principal, in.ActorUserID) {
		return finding.ValidationRecord{}, inbound.ErrUnauthenticated
	}
	who, err := toAuditActor(in.ActorKind, in.ActorUserID, in.ActorRef)
	if err != nil {
		return finding.ValidationRecord{}, err
	}

	isRec := in.IsRecommendation
	if in.ActorKind != finding.ActorUser || in.Origin != finding.OriginHuman || in.Kind == finding.ValidationAutomatedRecommendation {
		isRec = true
	}
	if (in.ActorKind == finding.ActorUser) != (in.Origin == finding.OriginHuman) {
		return finding.ValidationRecord{}, ErrInvalidInput
	}
	now := s.Now().UTC()
	rec := finding.ValidationRecord{
		ID:               s.NewID(),
		FindingID:        in.FindingID,
		Kind:             in.Kind,
		Result:           in.Result,
		IsRecommendation: isRec,
		Origin:           in.Origin,
		ReplayJobID:      in.ReplayJobID,
		Notes:            in.Notes,
		RecordedByUserID: in.ActorUserID,
		CreatedAt:        now,
	}
	if err := finding.ValidateValidationRecord(rec); err != nil {
		return finding.ValidationRecord{}, err
	}

	err = s.Tx.InTx(ctx, func(txCtx context.Context) error {
		f, err := s.Store.GetForUpdate(txCtx, in.FindingID)
		if err != nil {
			return err
		}
		if err := s.Store.InsertValidationRecord(txCtx, rec); err != nil {
			return err
		}
		// A recommendation is never an authoritative review basis, so it must
		// not consume an evidence link (mirrors the stored-marker path). The
		// same evidence stays free for a later human validation (D-75).
		if !isRec {
			for _, evID := range in.EvidenceIDs {
				if strings.TrimSpace(evID) == "" {
					continue
				}
				if err := s.Store.LinkEvidence(txCtx, finding.EvidenceLink{
					FindingID:      f.ID,
					EvidenceID:     evID,
					ProgramID:      f.ProgramID,
					Relation:       finding.RelationReproduction,
					ValidationID:   rec.ID,
					LinkedByKind:   in.ActorKind,
					LinkedByUserID: in.ActorUserID,
					LinkedAt:       now,
				}); err != nil {
					return err
				}
			}
		}
		return s.requireAudit(txCtx, who, "finding.validation_recorded", in.RequestID, f, map[string]any{
			"validationId":     rec.ID,
			"kind":             string(rec.Kind),
			"result":           string(rec.Result),
			"isRecommendation": rec.IsRecommendation,
		})
	})
	if err != nil {
		return finding.ValidationRecord{}, err
	}
	return rec, nil
}

type VerifyInput struct {
	FindingID     string
	Principal     inbound.Principal
	ActorKind     finding.ActorKind
	ActorUserID   string
	ActorRef      string
	ValidationID  string
	EvidenceIDs   []string
	Notes         string
	ReauthGrantID string
	RequestID     string
}

// Verify performs the human-only transition awaiting_human_verification ->
// verified (DB-11, D-75). Any attempt by AI, worker, or tool is refused and
// audited. Missing validation records or evidence that fails a fresh integrity
// check are refused fail-closed and audited.
func (s *Service) Verify(ctx context.Context, in VerifyInput) (finding.Finding, error) {
	if err := s.Audit.Gate(ctx); err != nil {
		return finding.Finding{}, err
	}
	who, err := toAuditActor(in.ActorKind, in.ActorUserID, in.ActorRef)
	if err != nil {
		return finding.Finding{}, err
	}

	// 1. Human-only guard BEFORE anything else; always audit refused attempts.
	if in.ActorKind != finding.ActorUser || strings.TrimSpace(in.ActorUserID) == "" {
		f, _ := s.Store.GetForUpdate(ctx, in.FindingID)
		_ = s.recordDenied(ctx, who, "finding.verified", "non_human_actor", in.RequestID, f, in.FindingID)
		return finding.Finding{}, finding.ErrActorForbidden
	}
	if !authenticatedHuman(in.Principal, in.ActorUserID) {
		return finding.Finding{}, inbound.ErrUnauthenticated
	}
	if strings.TrimSpace(in.Notes) == "" {
		f, _ := s.Store.GetForUpdate(ctx, in.FindingID)
		_ = s.recordDenied(ctx, who, "finding.verified", "notes_required", in.RequestID, f, in.FindingID)
		return finding.Finding{}, ErrNotesRequired
	}
	if strings.TrimSpace(in.ValidationID) == "" {
		f, _ := s.Store.GetForUpdate(ctx, in.FindingID)
		_ = s.recordDenied(ctx, who, "finding.verified", "validation_required", in.RequestID, f, in.FindingID)
		return finding.Finding{}, finding.ErrValidationRequired
	}
	if len(in.EvidenceIDs) == 0 {
		f, _ := s.Store.GetForUpdate(ctx, in.FindingID)
		_ = s.recordDenied(ctx, who, "finding.verified", "evidence_required", in.RequestID, f, in.FindingID)
		return finding.Finding{}, ErrEvidenceRequired
	}

	// 2. Fresh integrity verification of every evidence item before committing.
	checkedEvidence := make([]outbound.EvidenceIntegrityCheckResult, 0, len(in.EvidenceIDs))
	seenEvidence := make(map[string]struct{}, len(in.EvidenceIDs))
	for _, evID := range in.EvidenceIDs {
		if _, dup := seenEvidence[evID]; dup {
			continue
		}
		seenEvidence[evID] = struct{}{}
		res, checkErr := s.EvidenceVerifier.VerifyFresh(ctx, in.Principal, in.RequestID, evID)
		if checkErr != nil || res.EvidenceID != evID || res.Result != evidence.ResultMatch || !res.IntegrityState.SupportsVerification() || strings.TrimSpace(res.CheckID) == "" {
			f, _ := s.Store.GetForUpdate(ctx, in.FindingID)
			_ = s.recordDenied(ctx, who, "finding.verified", "evidence_integrity_failed", in.RequestID, f, in.FindingID)
			return finding.Finding{}, ErrEvidenceIntegrityFailed
		}
		checkedEvidence = append(checkedEvidence, res)
	}

	var verified, attempted finding.Finding
	now := s.Now().UTC()
	err = s.Tx.InTx(ctx, func(txCtx context.Context) error {
		f, err := s.Store.GetForUpdate(txCtx, in.FindingID)
		if err != nil {
			return err
		}
		if err := finding.ValidateTransition(finding.TransitionRequest{
			From:         f.Status,
			To:           finding.StatusVerified,
			ActorKind:    finding.ActorUser,
			Reason:       in.Notes,
			ValidationID: in.ValidationID,
		}); err != nil {
			_ = s.recordDenied(ctx, who, "finding.verified", "invalid_transition", in.RequestID, f, f.ID)
			return err
		}
		rec, err := s.Store.GetValidationRecord(txCtx, f.ID, in.ValidationID)
		if err != nil {
			_ = s.recordDenied(ctx, who, "finding.verified", "validation_not_found", in.RequestID, f, f.ID)
			return err
		}
		// A recommendation (including a legacy record that linked evidence) is
		// never an authoritative verification basis (D-09, D-75).
		if rec.IsRecommendation {
			_ = s.recordDenied(ctx, who, "finding.verified", "validation_is_recommendation", in.RequestID, f, f.ID)
			return finding.ErrValidationRequired
		}
		links, err := s.Store.ListEvidenceLinks(txCtx, f.ID)
		if err != nil {
			return err
		}
		linked := make(map[string]bool, len(links))
		for _, link := range links {
			if link.FindingID == f.ID && link.ProgramID == f.ProgramID && link.ValidationID == in.ValidationID {
				linked[link.EvidenceID] = true
			}
		}
		if len(checkedEvidence) != len(linked) {
			_ = s.recordDenied(ctx, who, "finding.verified", "evidence_validation_set_mismatch", in.RequestID, f, f.ID)
			return ErrEvidenceValidationLink
		}
		for _, res := range checkedEvidence {
			if res.ProgramID != f.ProgramID || res.AssessmentID != f.AssessmentID {
				_ = s.recordDenied(ctx, who, "finding.verified", "evidence_scope_mismatch", in.RequestID, f, f.ID)
				return ErrEvidenceProgramMismatch
			}
			if !linked[res.EvidenceID] {
				_ = s.recordDenied(ctx, who, "finding.verified", "evidence_validation_link_missing", in.RequestID, f, f.ID)
				return ErrEvidenceValidationLink
			}
		}
		if err := s.authorizeVerification(txCtx, in); err != nil {
			_ = s.recordDenied(ctx, who, "finding.verified", "reauth_denied", in.RequestID, f, f.ID)
			return err
		}

		verID := s.NewID()
		verEv := make([]finding.VerificationEvidence, 0, len(checkedEvidence))
		for _, res := range checkedEvidence {
			verEv = append(verEv, finding.VerificationEvidence{
				VerificationID:       verID,
				EvidenceID:           res.EvidenceID,
				SHA256AtVerification: res.SHA256,
				IntegrityCheckID:     res.CheckID,
			})
		}
		ver := finding.Verification{
			ID:            verID,
			FindingID:     f.ID,
			VerifiedBy:    in.ActorUserID,
			VerifiedAt:    now,
			ValidationID:  in.ValidationID,
			Notes:         in.Notes,
			ReauthGrantID: in.ReauthGrantID,
			Evidence:      verEv,
		}
		tr := finding.Transition{
			ID:           s.NewID(),
			FindingID:    f.ID,
			FromStatus:   f.Status,
			ToStatus:     finding.StatusVerified,
			ActorKind:    finding.ActorUser,
			ActorUserID:  in.ActorUserID,
			Reason:       in.Notes,
			ValidationID: in.ValidationID,
			RequestID:    in.RequestID,
			CreatedAt:    now,
		}
		attempted = f
		next, err := s.Store.ApplyVerification(txCtx, f.ID, ver, tr, f.Version)
		if err != nil {
			return err
		}
		if err := s.requireAudit(txCtx, who, "finding.verified", in.RequestID, next, map[string]any{
			"verificationId": ver.ID,
			"validationId":   in.ValidationID,
			"evidenceCount":  len(verEv),
		}); err != nil {
			return err
		}
		verified = next
		return nil
	})
	if err != nil {
		if attempted.ID != "" {
			_ = s.recordDenied(ctx, who, "finding.verified", "verification_not_confirmed", in.RequestID, attempted, attempted.ID)
		}
		return finding.Finding{}, err
	}
	return verified, nil
}

func VerificationReauthSubject(findingID, validationID string) ([32]byte, error) {
	return identity.SubjectHash(identity.PurposeVerification, map[string]any{"findingId": findingID, "validationId": validationID})
}

func (s *Service) authorizeVerification(ctx context.Context, in VerifyInput) error {
	var required bool
	if s.Policy != nil {
		setting, found, err := s.Policy.GetCurrentPolicySetting(ctx, "verification_requires_reauth")
		if err != nil {
			return err
		}
		if found {
			var value *bool
			if err := json.Unmarshal(setting.ValueJSON, &value); err != nil || value == nil {
				return ErrInvalidInput
			}
			required = *value
		}
	}
	if !required && in.ReauthGrantID == "" {
		return nil
	}
	if s.Reauth == nil || in.ReauthGrantID == "" {
		return inbound.ErrReauthRequired
	}
	subject, err := VerificationReauthSubject(in.FindingID, in.ValidationID)
	if err != nil {
		return err
	}
	return s.Reauth.Consume(ctx, in.Principal, inbound.ReauthUse{GrantID: in.ReauthGrantID, Purpose: identity.PurposeVerification, SubjectHash: subject})
}

// ReportStatus returns the finding's report status derived from the stored
// report items (M14). Callers must not fabricate it.
func (s *Service) ReportStatus(ctx context.Context, findingID string) (finding.ReportStatus, error) {
	return s.Store.DerivedReportStatus(ctx, findingID)
}

// ListVerifiedForReport exposes the M22 -> M14 read contract returning only
// currently Verified findings with their active human verification, validation
// record, evidence SHA-256 + integrity check provenance, and derived ReportStatus.
func (s *Service) ListVerifiedForReport(ctx context.Context, assessmentID string) ([]outbound.VerifiedFindingRecord, error) {
	if strings.TrimSpace(assessmentID) == "" {
		return nil, ErrInvalidInput
	}
	return s.Store.ListVerifiedByAssessment(ctx, assessmentID)
}

func transitionAuditAction(from, to finding.Status, actorKind finding.ActorKind) string {
	switch {
	case from == finding.StatusCandidate && to == finding.StatusNeedsReview:
		if actorKind == finding.ActorUser {
			return "finding.submitted"
		}
		return "finding.auto_submitted"
	case to == finding.StatusNeedsReview && (from == finding.StatusInconclusive || from == finding.StatusFalsePositive || from == finding.StatusNotReproducible || from == finding.StatusVerified):
		return "finding.reopened"
	default:
		return "finding.review_outcome"
	}
}

func authenticatedHuman(p inbound.Principal, userID string) bool {
	if p == nil || userID == "" || p.SessionID() == "" || p.UserID() != userID {
		return false
	}
	who := p.Actor()
	return who.IsHuman() && who.ID() == userID
}

func toAuditActor(kind finding.ActorKind, userID, ref string) (audit.Actor, error) {
	switch kind {
	case finding.ActorUser:
		return audit.User(userID)
	case finding.ActorAI:
		if strings.TrimSpace(ref) == "" {
			ref = "ai"
		}
		return audit.AI(ref)
	case finding.ActorWorker, finding.ActorTool:
		if strings.TrimSpace(ref) == "" {
			ref = string(kind)
		}
		return audit.Worker(ref)
	default:
		return audit.Actor{}, finding.ErrInvalidActor
	}
}

func (s *Service) requireAudit(ctx context.Context, who audit.Actor, action, requestID string, f finding.Finding, detail map[string]any) error {
	ev, err := audit.New(s.NewID(), audit.Input{
		Actor:     who,
		Action:    action,
		Outcome:   audit.Success,
		RequestID: requestID,
		Subject: audit.Subject{
			ProgramID:    f.ProgramID,
			AssessmentID: f.AssessmentID,
			EntityType:   "finding",
			EntityID:     f.ID,
		},
		Detail: detail,
	})
	if err != nil {
		return err
	}
	return s.Audit.Require(ctx, ev)
}

func (s *Service) recordDenied(ctx context.Context, who audit.Actor, action, reason, requestID string, f finding.Finding, fallbackID string) error {
	entityID := f.ID
	if entityID == "" {
		entityID = fallbackID
	}
	ev, err := audit.New(s.NewID(), audit.Input{
		Actor:     who,
		Action:    action,
		Outcome:   audit.Denied,
		Reason:    reason,
		RequestID: requestID,
		Subject: audit.Subject{
			ProgramID:    f.ProgramID,
			AssessmentID: f.AssessmentID,
			EntityType:   "finding",
			EntityID:     entityID,
		},
	})
	if err != nil {
		return err
	}
	return s.Audit.Record(ctx, ev)
}
