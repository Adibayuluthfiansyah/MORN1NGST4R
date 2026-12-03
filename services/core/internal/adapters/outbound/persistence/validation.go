package persistence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// ValidationRepo implements outbound.ValidationStore over PostgreSQL (M18).
type ValidationRepo struct {
	pool *pgxpool.Pool
}

func NewValidationRepo(pool *pgxpool.Pool) *ValidationRepo {
	return &ValidationRepo{pool: pool}
}

func (d *DB) Validations() *ValidationRepo { return NewValidationRepo(d.pool) }

var _ outbound.ValidationStore = (*ValidationRepo)(nil)

func (r *ValidationRepo) LoadValidationRules(ctx context.Context, programID, scopeVersionID, rulesVersionID string) (scope.RuleSet, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT sr.id::text, sr.kind, sr.exclude, sr.canonical_value, sr.ports_canonical
		FROM morningstar.scope_versions AS sv
		JOIN morningstar.scope_rules AS sr ON sr.scope_version_id = sv.id AND sr.program_id = sv.program_id
		WHERE sv.program_id = $1 AND sv.id = $2 AND sv.rules_version_id = $3 AND sv.superseded_at IS NULL
	`, programID, scopeVersionID, rulesVersionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	kinds := map[string]scope.RuleKind{"domain": scope.KindDomain, "wildcard": scope.KindWildcard, "ip": scope.KindIP, "cidr": scope.KindCIDR}
	var rules scope.RuleSet
	for rows.Next() {
		var id, kind, canonical, ports string
		var exclude bool
		if err := rows.Scan(&id, &kind, &exclude, &canonical, &ports); err != nil {
			return nil, err
		}
		rule, err := scope.NewRule(kinds[kind], exclude, canonical, ports, scope.DefaultPrefixMin())
		if err != nil {
			return nil, fmt.Errorf("load validation scope rule: %w", err)
		}
		rules = append(rules, rule.WithID(id))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, errors.New("validation scope version has no current rules")
	}
	return rules, nil
}

func (r *ValidationRepo) CheckAssessmentTargets(ctx context.Context, programID, assessmentID string, items []outbound.TargetValidationItemRecord) error {
	if len(items) == 0 {
		return outbound.ErrValidationTargetSetMismatch
	}
	expected := make(map[string]string, len(items))
	for _, item := range items {
		if _, duplicate := expected[item.TargetID]; duplicate {
			return outbound.ErrValidationTargetSetMismatch
		}
		expected[item.TargetID] = item.CanonicalValue
	}
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT t.id::text, t.canonical_value, t.status
		FROM morningstar.assessment_targets AS at
		JOIN morningstar.targets AS t ON t.id = at.target_id AND t.program_id = at.program_id
		WHERE at.program_id = $1 AND at.assessment_id = $2 AND at.removed_at IS NULL
	`, programID, assessmentID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, canonical, status string
		if err := rows.Scan(&id, &canonical, &status); err != nil {
			return err
		}
		if value, ok := expected[id]; !ok || value != canonical || status != "registered" {
			return outbound.ErrValidationTargetSetMismatch
		}
		delete(expected, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(expected) != 0 {
		return outbound.ErrValidationTargetSetMismatch
	}
	return nil
}

func (r *ValidationRepo) InsertValidation(ctx context.Context, rec outbound.TargetValidationRecord, items []outbound.TargetValidationItemRecord) error {
	if err := r.CheckAssessmentTargets(ctx, rec.ProgramID, rec.AssessmentID, items); err != nil {
		return err
	}
	q := Querier(ctx, r.pool)
	// Supersede any existing current validation for this assessment to preserve
	// target_validations_current_uq (at most one current validation per assessment).
	if _, err := q.Exec(ctx, `
		UPDATE morningstar.target_validations
		SET status = 'stale', invalidated_at = $2, invalidation_reason = 'manual'
		WHERE assessment_id = $1 AND status = 'current'
	`, rec.AssessmentID, rec.AttestedAt.UTC()); err != nil {
		return fmt.Errorf("supersede prior target_validation: %w", err)
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.target_validations
			(id, program_id, assessment_id, scope_version_id, rules_version_id,
			 target_set_hash, attestation_kind, attestation_text_version,
			 attested_by, attested_at, status, policy_snapshot_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`, rec.ID, rec.ProgramID, rec.AssessmentID, rec.ScopeVersionID, rec.RulesVersionID,
		rec.TargetSetHash[:], rec.AttestationKind, rec.AttestationTextVersion,
		rec.AttestedBy, rec.AttestedAt.UTC(), rec.Status, rec.PolicySnapshotHash[:], rec.ExpiresAt.UTC()); err != nil {
		return fmt.Errorf("insert target_validation: %w", err)
	}
	for _, it := range items {
		reasonsJSON, err := json.Marshal(it.Reasons)
		if err != nil {
			return fmt.Errorf("marshal validation reasons: %w", err)
		}
		var matchedRule any
		if it.MatchedScopeRuleID != "" {
			matchedRule = it.MatchedScopeRuleID
		}
		var labID any
		if it.LabRegistrationID != "" {
			labID = it.LabRegistrationID
		}
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.target_validation_targets
				(id, validation_id, target_id, canonical_value, decision, reasons, matched_scope_rule_id, lab_registration_id)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
		`, it.ID, rec.ID, it.TargetID, it.CanonicalValue, it.Decision, string(reasonsJSON), matchedRule, labID); err != nil {
			return fmt.Errorf("insert target_validation_target: %w", err)
		}
	}
	if _, err := q.Exec(ctx, `
		UPDATE morningstar.assessments
		SET current_validation_id = $2, updated_at = now()
		WHERE id = $1
	`, rec.AssessmentID, rec.ID); err != nil {
		return fmt.Errorf("update assessment current_validation_id: %w", err)
	}
	return nil
}

func (r *ValidationRepo) GetValidation(ctx context.Context, validationID string) (outbound.TargetValidationRecord, []outbound.TargetValidationItemRecord, error) {
	q := Querier(ctx, r.pool)
	var (
		rec       outbound.TargetValidationRecord
		tsHash    []byte
		polHash   []byte
		invReason *string
	)
	err := q.QueryRow(ctx, `
		SELECT id::text, program_id::text, assessment_id::text, scope_version_id::text, rules_version_id::text,
		       target_set_hash, attestation_kind, attestation_text_version, attested_by::text, attested_at,
		       status, invalidated_at, invalidation_reason, policy_snapshot_hash, expires_at
		FROM morningstar.target_validations
		WHERE id = $1
	`, validationID).Scan(
		&rec.ID, &rec.ProgramID, &rec.AssessmentID, &rec.ScopeVersionID, &rec.RulesVersionID,
		&tsHash, &rec.AttestationKind, &rec.AttestationTextVersion, &rec.AttestedBy, &rec.AttestedAt,
		&rec.Status, &rec.InvalidatedAt, &invReason, &polHash, &rec.ExpiresAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.TargetValidationRecord{}, nil, outbound.ErrValidationNotFound
	}
	if err != nil {
		return outbound.TargetValidationRecord{}, nil, fmt.Errorf("get target_validation: %w", err)
	}
	copy(rec.TargetSetHash[:], tsHash)
	copy(rec.PolicySnapshotHash[:], polHash)
	if invReason != nil {
		rec.InvalidationReason = *invReason
	}

	rows, err := q.Query(ctx, `
		SELECT id::text, validation_id::text, target_id::text, canonical_value, decision, reasons,
		       matched_scope_rule_id::text, lab_registration_id::text
		FROM morningstar.target_validation_targets
		WHERE validation_id = $1
		ORDER BY canonical_value
	`, validationID)
	if err != nil {
		return outbound.TargetValidationRecord{}, nil, fmt.Errorf("query target_validation_targets: %w", err)
	}
	defer rows.Close()
	var items []outbound.TargetValidationItemRecord
	for rows.Next() {
		var (
			it          outbound.TargetValidationItemRecord
			reasonsRaw  []byte
			matchedRule *string
			labID       *string
		)
		if err := rows.Scan(&it.ID, &it.ValidationID, &it.TargetID, &it.CanonicalValue, &it.Decision, &reasonsRaw, &matchedRule, &labID); err != nil {
			return outbound.TargetValidationRecord{}, nil, fmt.Errorf("scan target_validation_target: %w", err)
		}
		_ = json.Unmarshal(reasonsRaw, &it.Reasons)
		for _, rsn := range it.Reasons {
			if len(rsn) > 6 && rsn[:6] == "scope:" {
				it.ScopeReason = rsn[6:]
			} else if len(rsn) > 8 && rsn[:8] == "address:" {
				it.AddressReason = rsn[8:]
			} else if len(rsn) > 5 && rsn[:5] == "port:" {
				if p, err := strconv.ParseUint(rsn[5:], 10, 16); err == nil && p > 0 {
					it.Port = uint16(p)
				}
			}
		}
		if matchedRule != nil {
			it.MatchedScopeRuleID = *matchedRule
		}
		if labID != nil {
			it.LabRegistrationID = *labID
		}
		items = append(items, it)
	}
	return rec, items, rows.Err()
}

func (r *ValidationRepo) LatestValidationForAssessment(ctx context.Context, assessmentID string) (outbound.TargetValidationRecord, bool, error) {
	q := Querier(ctx, r.pool)
	var (
		rec       outbound.TargetValidationRecord
		tsHash    []byte
		polHash   []byte
		invReason *string
	)
	err := q.QueryRow(ctx, `
		SELECT id::text, program_id::text, assessment_id::text, scope_version_id::text, rules_version_id::text,
		       target_set_hash, attestation_kind, attestation_text_version, attested_by::text, attested_at,
		       status, invalidated_at, invalidation_reason, policy_snapshot_hash, expires_at
		FROM morningstar.target_validations
		WHERE assessment_id = $1
		ORDER BY attested_at DESC, id DESC
		LIMIT 1
	`, assessmentID).Scan(
		&rec.ID, &rec.ProgramID, &rec.AssessmentID, &rec.ScopeVersionID, &rec.RulesVersionID,
		&tsHash, &rec.AttestationKind, &rec.AttestationTextVersion, &rec.AttestedBy, &rec.AttestedAt,
		&rec.Status, &rec.InvalidatedAt, &invReason, &polHash, &rec.ExpiresAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.TargetValidationRecord{}, false, nil
	}
	if err != nil {
		return outbound.TargetValidationRecord{}, false, fmt.Errorf("latest target_validation: %w", err)
	}
	copy(rec.TargetSetHash[:], tsHash)
	copy(rec.PolicySnapshotHash[:], polHash)
	if invReason != nil {
		rec.InvalidationReason = *invReason
	}
	return rec, true, nil
}

func (r *ValidationRepo) InvalidateValidationsForProgram(ctx context.Context, programID, reason string, at time.Time) (int, error) {
	tag, err := Querier(ctx, r.pool).Exec(ctx, `
		UPDATE morningstar.target_validations
		SET status = 'stale', invalidated_at = $2, invalidation_reason = $3
		WHERE program_id = $1 AND status = 'current'
	`, programID, at.UTC(), reason)
	if err != nil {
		return 0, fmt.Errorf("invalidate program validations: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func (r *ValidationRepo) InvalidateValidationsForAssessment(ctx context.Context, assessmentID, reason string, at time.Time) (int, error) {
	tag, err := Querier(ctx, r.pool).Exec(ctx, `
		UPDATE morningstar.target_validations
		SET status = 'stale', invalidated_at = $2, invalidation_reason = $3
		WHERE assessment_id = $1 AND status = 'current'
	`, assessmentID, at.UTC(), reason)
	if err != nil {
		return 0, fmt.Errorf("invalidate assessment validations: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
