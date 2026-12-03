package persistence

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// ProgramRepo implements outbound.ProgramStore over PostgreSQL 18 (M16).
type ProgramRepo struct {
	pool *pgxpool.Pool
}

// Programs returns the program and policy adapter for this process role.
func (d *DB) Programs() *ProgramRepo { return NewProgramRepo(d.pool) }

// NewProgramRepo constructs a ProgramRepo backed by pool.
func NewProgramRepo(pool *pgxpool.Pool) *ProgramRepo {
	return &ProgramRepo{pool: pool}
}

var _ outbound.ProgramStore = (*ProgramRepo)(nil)

func (r *ProgramRepo) InsertProgram(ctx context.Context, p outbound.ProgramRecord, rules outbound.RulesVersionRecord) error {
	q := Querier(ctx, r.pool)
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.programs (id, owner_user_id, name, description, status)
		VALUES ($1, $2, $3, NULLIF($4, ''), 'active')
	`, p.ID, p.OwnerUserID, p.Name, p.Description); err != nil {
		return fmt.Errorf("insert program: %w", err)
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.program_rules_versions
			(id, program_id, version_no, reference_url, rules_text, content_sha256, recorded_by)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), $6, $7)
	`, rules.ID, rules.ProgramID, rules.VersionNo, rules.ReferenceURL, rules.RulesText, rules.ContentSHA256[:], rules.RecordedBy); err != nil {
		return fmt.Errorf("insert program_rules_version: %w", err)
	}
	return nil
}

func (r *ProgramRepo) InsertTarget(ctx context.Context, t outbound.TargetRecord) error {
	q := Querier(ctx, r.pool)
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.targets
			(id, program_id, kind, canonical_value, display_value, origin, status, created_by)
		VALUES ($1, $2, $3, $4, $5, 'human', 'registered', $6)
	`, t.ID, t.ProgramID, t.Kind, t.CanonicalValue, t.DisplayValue, t.CreatedBy); err != nil {
		return fmt.Errorf("insert target: %w", err)
	}
	return nil
}

func (r *ProgramRepo) NextScopeVersionNo(ctx context.Context, programID string) (int, string, error) {
	q := Querier(ctx, r.pool)
	var prevID string
	var prevNo int
	err := q.QueryRow(ctx, `
		SELECT id::text, version_no
		FROM morningstar.scope_versions
		WHERE program_id = $1
		ORDER BY version_no DESC
		LIMIT 1
	`, programID).Scan(&prevID, &prevNo)
	if errors.Is(err, pgx.ErrNoRows) {
		return 1, "", nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("query latest scope_version: %w", err)
	}
	return prevNo + 1, prevID, nil
}

func (r *ProgramRepo) InsertScopeVersion(ctx context.Context, sv outbound.ScopeVersionRecord, rules []outbound.ScopeRuleRecord, refused []outbound.RefusedExclusionRecord) error {
	q := Querier(ctx, r.pool)
	if sv.SupersedesVersionID != "" {
		if _, err := q.Exec(ctx, `
			UPDATE morningstar.scope_versions
			SET superseded_at = now()
			WHERE id = $1 AND superseded_at IS NULL
		`, sv.SupersedesVersionID); err != nil {
			return fmt.Errorf("supersede scope_version: %w", err)
		}
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.scope_versions
			(id, program_id, version_no, rules_version_id, content_hash, widening, supersedes_version_id, created_by, reason, reauth_grant_id)
		VALUES ($1, $2, $3, NULLIF($4, '')::uuid, $5, $6, NULLIF($7, '')::uuid, $8, $9, NULLIF($10, '')::uuid)
	`, sv.ID, sv.ProgramID, sv.VersionNo, sv.RulesVersionID, sv.ContentHash[:], sv.Widening, sv.SupersedesVersionID, sv.CreatedBy, sv.Reason, sv.ReauthGrantID); err != nil {
		return fmt.Errorf("insert scope_version: %w", err)
	}
	for _, rule := range rules {
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.scope_rules
				(id, program_id, scope_version_id, kind, exclude, canonical_value, ports_canonical)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, rule.ID, rule.ProgramID, rule.ScopeVersionID, rule.Kind, rule.Exclude, rule.CanonicalValue, rule.PortsCanonical); err != nil {
			return fmt.Errorf("insert scope_rule: %w", err)
		}
	}
	for _, ref := range refused {
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.refused_exclusions
				(id, program_id, scope_version_id, original_text, refusal_reason, status)
			VALUES ($1, $2, $3, $4, $5, 'open')
		`, ref.ID, ref.ProgramID, ref.ScopeVersionID, ref.OriginalText, ref.RefusalReason); err != nil {
			return fmt.Errorf("insert refused_exclusion: %w", err)
		}
	}
	return nil
}

func (r *ProgramRepo) CountOpenRefusedExclusions(ctx context.Context, programID string) (int, error) {
	q := Querier(ctx, r.pool)
	var count int
	if err := q.QueryRow(ctx, `
		SELECT count(*)
		FROM morningstar.refused_exclusions
		WHERE program_id = $1 AND status = 'open'
	`, programID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count open refused_exclusions: %w", err)
	}
	return count, nil
}

func (r *ProgramRepo) AcknowledgeRefusedExclusion(ctx context.Context, exclusionID, userID, reauthGrantID string, targetSetHash [32]byte, now time.Time) (string, error) {
	q := Querier(ctx, r.pool)
	var programID string
	err := q.QueryRow(ctx, `
		UPDATE morningstar.refused_exclusions
		SET status = 'acknowledged',
		    acknowledged_by = $2,
		    acknowledged_at = $3,
		    acknowledged_target_set_hash = $4,
		    reauth_grant_id = $5
		WHERE id = $1 AND status = 'open'
		RETURNING program_id::text
	`, exclusionID, userID, now.UTC(), targetSetHash[:], reauthGrantID).Scan(&programID)
	if err != nil {
		return "", fmt.Errorf("acknowledge refused_exclusion: %w", err)
	}
	return programID, nil
}

func (r *ProgramRepo) ListCurrentPolicySettings(ctx context.Context) ([]outbound.PolicySettingRecord, error) {
	q := Querier(ctx, r.pool)
	rows, err := q.Query(ctx, `
		SELECT id::text, setting_key, version_no, value, widening, changed_by::text, reason, COALESCE(reauth_grant_id::text, ''), created_at
		FROM morningstar.policy_settings
		WHERE superseded_at IS NULL
		ORDER BY setting_key ASC, version_no DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list current policy_settings: %w", err)
	}
	defer rows.Close()
	var out []outbound.PolicySettingRecord
	for rows.Next() {
		var rec outbound.PolicySettingRecord
		if err := rows.Scan(&rec.ID, &rec.SettingKey, &rec.VersionNo, &rec.ValueJSON, &rec.Widening, &rec.ChangedBy, &rec.Reason, &rec.ReauthGrantID, &rec.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (r *ProgramRepo) GetLatestScopeVersionID(ctx context.Context, programID string) (string, error) {
	q := Querier(ctx, r.pool)
	var id string
	err := q.QueryRow(ctx, `
		SELECT id::text
		FROM morningstar.scope_versions
		WHERE program_id = $1 AND superseded_at IS NULL
		ORDER BY version_no DESC
		LIMIT 1
	`, programID).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("get latest scope_version: %w", err)
	}
	return id, nil
}

func (r *ProgramRepo) InsertDraftAssessment(ctx context.Context, a outbound.AssessmentRecord, targetIDs []string, transitionID, requestID string) error {
	q := Querier(ctx, r.pool)
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.assessments
			(id, program_id, name, description, status, control_state, raw_evidence_capture, created_by)
		VALUES ($1, $2, $3, NULLIF($4, ''), 'draft', 'none', false, $5)
	`, a.ID, a.ProgramID, a.Name, a.Description, a.CreatedBy); err != nil {
		return fmt.Errorf("insert assessment: %w", err)
	}
	for _, tid := range targetIDs {
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.assessment_targets
				(assessment_id, target_id, program_id, added_by)
			VALUES ($1, $2, $3, $4)
		`, a.ID, tid, a.ProgramID, a.CreatedBy); err != nil {
			return fmt.Errorf("insert assessment_target: %w", err)
		}
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.assessment_transitions
			(id, assessment_id, from_status, to_status, actor_user_id, reason, request_id)
		VALUES ($1, $2, NULL, 'draft', $3, 'created', $4)
	`, transitionID, a.ID, a.CreatedBy, requestID); err != nil {
		return fmt.Errorf("insert assessment_transition: %w", err)
	}
	return nil
}

func (r *ProgramRepo) GetCurrentPolicySetting(ctx context.Context, key string) (outbound.PolicySettingRecord, bool, error) {
	q := Querier(ctx, r.pool)
	var rec outbound.PolicySettingRecord
	err := q.QueryRow(ctx, `
		SELECT id::text, setting_key, version_no, value, widening, changed_by::text, reason, COALESCE(reauth_grant_id::text, ''), created_at
		FROM morningstar.policy_settings
		WHERE setting_key = $1 AND superseded_at IS NULL
		ORDER BY version_no DESC
		LIMIT 1
	`, key).Scan(&rec.ID, &rec.SettingKey, &rec.VersionNo, &rec.ValueJSON, &rec.Widening, &rec.ChangedBy, &rec.Reason, &rec.ReauthGrantID, &rec.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.PolicySettingRecord{}, false, nil
	}
	if err != nil {
		return outbound.PolicySettingRecord{}, false, fmt.Errorf("get current policy_setting: %w", err)
	}
	return rec, true, nil
}

func (r *ProgramRepo) InsertPolicySetting(ctx context.Context, rec outbound.PolicySettingRecord, supersedeID string) error {
	q := Querier(ctx, r.pool)
	if supersedeID != "" {
		if _, err := q.Exec(ctx, `
			UPDATE morningstar.policy_settings
			SET superseded_at = now()
			WHERE id = $1 AND superseded_at IS NULL
		`, supersedeID); err != nil {
			return fmt.Errorf("supersede policy_setting: %w", err)
		}
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.policy_settings
			(id, setting_key, version_no, value, widening, changed_by, reason, reauth_grant_id)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, NULLIF($8, '')::uuid)
	`, rec.ID, rec.SettingKey, rec.VersionNo, string(rec.ValueJSON), rec.Widening, rec.ChangedBy, rec.Reason, rec.ReauthGrantID); err != nil {
		return fmt.Errorf("insert policy_setting: %w", err)
	}
	return nil
}

func (r *ProgramRepo) InvalidateOnPolicyChange(ctx context.Context, reason string, now time.Time) (int, int, error) {
	q := Querier(ctx, r.pool)
	tagVal, err := q.Exec(ctx, `
		UPDATE morningstar.target_validations
		SET status = 'stale', invalidated_at = $1, invalidation_reason = 'scope_change'
		WHERE status = 'current'
	`, now.UTC())
	if err != nil {
		return 0, 0, fmt.Errorf("invalidate target_validations: %w", err)
	}
	tagApp, err := q.Exec(ctx, `
		UPDATE morningstar.approvals
		SET status = 'revoked', revoked_at = $1, revoke_reason = $2
		WHERE status IN ('pending', 'approved')
	`, now.UTC(), reason)
	if err != nil {
		return int(tagVal.RowsAffected()), 0, fmt.Errorf("invalidate approvals: %w", err)
	}
	return int(tagVal.RowsAffected()), int(tagApp.RowsAffected()), nil
}
