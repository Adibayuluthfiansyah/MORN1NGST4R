package persistence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// ApprovalLifecycleRepo implements outbound.ApprovalLifecycleStore over PostgreSQL (M19).
type ApprovalLifecycleRepo struct {
	pool *pgxpool.Pool
}

func NewApprovalLifecycleRepo(pool *pgxpool.Pool) *ApprovalLifecycleRepo {
	return &ApprovalLifecycleRepo{pool: pool}
}

func (d *DB) Approvals() *ApprovalLifecycleRepo { return NewApprovalLifecycleRepo(d.pool) }

var _ outbound.ApprovalLifecycleStore = (*ApprovalLifecycleRepo)(nil)

func (r *ApprovalLifecycleRepo) InsertOperation(ctx context.Context, rec outbound.OperationRecord) error {
	paramsJSON, err := json.Marshal(rec.Parameters)
	if err != nil {
		return fmt.Errorf("marshal operation parameters: %w", err)
	}
	destsJSON, err := json.Marshal(rec.DeclaredDestinations)
	if err != nil {
		return fmt.Errorf("marshal operation destinations: %w", err)
	}
	limitsJSON, err := json.Marshal(map[string]any{
		"maxConcurrency":    rec.Limits.MaxConcurrency,
		"maxDurationSec":    int64(rec.Limits.MaxDuration / time.Second),
		"requestsPerMinute": rec.Limits.RequestsPerMinute,
	})
	if err != nil {
		return fmt.Errorf("marshal operation limits: %w", err)
	}
	if _, err := Querier(ctx, r.pool).Exec(ctx, `
		INSERT INTO morningstar.operations
			(id, program_id, assessment_id, operation_hash, tool_key, operation_kind,
			 risk_class, canonical_target, parameters, declared_destinations, limits, manifest_digest)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11::jsonb, $12)
	`, rec.ID, rec.ProgramID, rec.AssessmentID, rec.OperationHash[:], rec.ToolKey, rec.OperationKind,
		rec.RiskClass, rec.CanonicalTarget, string(paramsJSON), string(destsJSON), string(limitsJSON), rec.ManifestDigest[:]); err != nil {
		return fmt.Errorf("insert operation: %w", err)
	}
	return nil
}

func (r *ApprovalLifecycleRepo) GetOperation(ctx context.Context, operationID string) (outbound.OperationRecord, error) {
	var (
		rec         outbound.OperationRecord
		opHash      []byte
		manDigest   []byte
		paramsRaw   []byte
		destsRaw    []byte
		limitsRaw   []byte
	)
	err := Querier(ctx, r.pool).QueryRow(ctx, `
		SELECT id::text, program_id::text, assessment_id::text, operation_hash, tool_key, operation_kind,
		       risk_class, canonical_target, parameters, declared_destinations, limits, manifest_digest
		FROM morningstar.operations
		WHERE id = $1
	`, operationID).Scan(
		&rec.ID, &rec.ProgramID, &rec.AssessmentID, &opHash, &rec.ToolKey, &rec.OperationKind,
		&rec.RiskClass, &rec.CanonicalTarget, &paramsRaw, &destsRaw, &limitsRaw, &manDigest,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.OperationRecord{}, outbound.ErrOperationNotFound
	}
	if err != nil {
		return outbound.OperationRecord{}, fmt.Errorf("get operation: %w", err)
	}
	copy(rec.OperationHash[:], opHash)
	copy(rec.ManifestDigest[:], manDigest)
	_ = json.Unmarshal(paramsRaw, &rec.Parameters)
	_ = json.Unmarshal(destsRaw, &rec.DeclaredDestinations)
	var lim struct {
		MaxConcurrency    int   `json:"maxConcurrency"`
		MaxDurationSec    int64 `json:"maxDurationSec"`
		RequestsPerMinute int   `json:"requestsPerMinute"`
	}
	_ = json.Unmarshal(limitsRaw, &lim)
	rec.Limits = operation.Limits{
		MaxConcurrency:    lim.MaxConcurrency,
		MaxDuration:       time.Duration(lim.MaxDurationSec) * time.Second,
		RequestsPerMinute: lim.RequestsPerMinute,
	}
	return rec, nil
}

func (r *ApprovalLifecycleRepo) InsertPlanItem(ctx context.Context, rec outbound.PlanItemRecord) error {
	var aiJobID, decidedBy, rationale any
	if rec.AIJobID != "" {
		aiJobID = rec.AIJobID
	}
	if rec.DecidedBy != "" {
		decidedBy = rec.DecidedBy
	}
	if rec.Rationale != "" {
		rationale = rec.Rationale
	}
	if _, err := Querier(ctx, r.pool).Exec(ctx, `
		INSERT INTO morningstar.plan_items
			(id, program_id, assessment_id, target_id, operation_id, origin, ai_job_id, status, rationale, decided_by, decided_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, rec.ID, rec.ProgramID, rec.AssessmentID, rec.TargetID, rec.OperationID, rec.Origin, aiJobID, rec.Status, rationale, decidedBy, rec.DecidedAt); err != nil {
		return fmt.Errorf("insert plan_item: %w", err)
	}
	return nil
}

func (r *ApprovalLifecycleRepo) InsertApproval(ctx context.Context, rec outbound.ApprovalRecord) error {
	if _, err := Querier(ctx, r.pool).Exec(ctx, `
		INSERT INTO morningstar.approvals
			(id, program_id, assessment_id, operation_id, risk_class, status, requested_by_user_id,
			 max_uses, uses_consumed, max_attempts, validation_id, scope_version_id, policy_snapshot_hash)
		VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, 0, $8, $9, $10, $11)
	`, rec.ID, rec.ProgramID, rec.AssessmentID, rec.OperationID, rec.RiskClass, rec.RequestedByUserID,
		rec.MaxUses, rec.MaxAttempts, rec.ValidationID, rec.ScopeVersionID, rec.PolicySnapshotHash[:]); err != nil {
		return fmt.Errorf("insert approval: %w", err)
	}
	return nil
}

func (r *ApprovalLifecycleRepo) GetApprovalForUpdate(ctx context.Context, approvalID string) (outbound.ApprovalRecord, error) {
	return r.scanApproval(Querier(ctx, r.pool).QueryRow(ctx, `
		SELECT id::text, program_id::text, assessment_id::text, operation_id::text, risk_class, status,
		       requested_by_user_id::text, decided_by::text, decided_at, expires_at,
		       max_uses, uses_consumed, max_attempts, validation_id::text, scope_version_id::text,
		       policy_snapshot_hash, reauth_grant_id::text, revoked_at, revoked_by::text, revoke_reason, version
		FROM morningstar.approvals
		WHERE id = $1
		FOR UPDATE
	`, approvalID))
}

func (r *ApprovalLifecycleRepo) ApproveApproval(ctx context.Context, approvalID, decidedBy string, decidedAt, expiresAt time.Time, maxUses, maxAttempts int, reauthGrantID string) (outbound.ApprovalRecord, error) {
	var reauth any
	if reauthGrantID != "" {
		reauth = reauthGrantID
	}
	return r.scanApproval(Querier(ctx, r.pool).QueryRow(ctx, `
		UPDATE morningstar.approvals
		SET status = 'approved',
		    decided_by = $2,
		    decided_at = $3,
		    expires_at = $4,
		    max_uses = $5,
		    max_attempts = $6,
		    reauth_grant_id = $7,
		    updated_at = now(),
		    version = version + 1
		WHERE id = $1 AND status = 'pending'
		RETURNING id::text, program_id::text, assessment_id::text, operation_id::text, risk_class, status,
		          requested_by_user_id::text, decided_by::text, decided_at, expires_at,
		          max_uses, uses_consumed, max_attempts, validation_id::text, scope_version_id::text,
		          policy_snapshot_hash, reauth_grant_id::text, revoked_at, revoked_by::text, revoke_reason, version
	`, approvalID, decidedBy, decidedAt.UTC(), expiresAt.UTC(), maxUses, maxAttempts, reauth))
}

func (r *ApprovalLifecycleRepo) RevokeApproval(ctx context.Context, approvalID, revokedBy, reason string, revokedAt time.Time) (outbound.ApprovalRecord, error) {
	return r.scanApproval(Querier(ctx, r.pool).QueryRow(ctx, `
		UPDATE morningstar.approvals
		SET status = 'revoked',
		    decided_by = COALESCE(decided_by, $2),
		    decided_at = COALESCE(decided_at, $4),
		    revoked_by = $2,
		    revoked_at = $4,
		    revoke_reason = $3,
		    updated_at = now(),
		    version = version + 1
		WHERE id = $1 AND status IN ('pending', 'approved')
		RETURNING id::text, program_id::text, assessment_id::text, operation_id::text, risk_class, status,
		          requested_by_user_id::text, decided_by::text, decided_at, expires_at,
		          max_uses, uses_consumed, max_attempts, validation_id::text, scope_version_id::text,
		          policy_snapshot_hash, reauth_grant_id::text, revoked_at, revoked_by::text, revoke_reason, version
	`, approvalID, revokedBy, reason, revokedAt.UTC()))
}

func (r *ApprovalLifecycleRepo) InsertApprovalEvent(ctx context.Context, ev outbound.ApprovalEventRecord) error {
	var actorUserID, jobID, reasonCode, reqID any
	if ev.ActorUserID != "" {
		actorUserID = ev.ActorUserID
	}
	if ev.JobID != "" {
		jobID = ev.JobID
	}
	if ev.ReasonCode != "" {
		reasonCode = ev.ReasonCode
	}
	if ev.RequestID != "" {
		reqID = ev.RequestID
	}
	if _, err := Querier(ctx, r.pool).Exec(ctx, `
		INSERT INTO morningstar.approval_events
			(id, approval_id, event_type, actor_kind, actor_user_id, job_id, reason_code, request_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, ev.ID, ev.ApprovalID, ev.EventType, ev.ActorKind, actorUserID, jobID, reasonCode, reqID); err != nil {
		return fmt.Errorf("insert approval_event: %w", err)
	}
	return nil
}

func (r *ApprovalLifecycleRepo) scanApproval(row pgx.Row) (outbound.ApprovalRecord, error) {
	var (
		rec         outbound.ApprovalRecord
		decidedBy   *string
		reauthID    *string
		revokedBy   *string
		revokeRsn   *string
		polHash     []byte
	)
	err := row.Scan(
		&rec.ID, &rec.ProgramID, &rec.AssessmentID, &rec.OperationID, &rec.RiskClass, &rec.Status,
		&rec.RequestedByUserID, &decidedBy, &rec.DecidedAt, &rec.ExpiresAt,
		&rec.MaxUses, &rec.UsesConsumed, &rec.MaxAttempts, &rec.ValidationID, &rec.ScopeVersionID,
		&polHash, &reauthID, &rec.RevokedAt, &revokedBy, &revokeRsn, &rec.Version,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.ApprovalRecord{}, outbound.ErrApprovalNotFound
	}
	if err != nil {
		return outbound.ApprovalRecord{}, fmt.Errorf("scan approval: %w", err)
	}
	copy(rec.PolicySnapshotHash[:], polHash)
	if decidedBy != nil {
		rec.DecidedBy = *decidedBy
	}
	if reauthID != nil {
		rec.ReauthGrantID = *reauthID
	}
	if revokedBy != nil {
		rec.RevokedBy = *revokedBy
	}
	if revokeRsn != nil {
		rec.RevokeReason = *revokeRsn
	}
	return rec, nil
}
