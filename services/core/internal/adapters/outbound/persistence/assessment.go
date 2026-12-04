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

// AssessmentRepo implements outbound.AssessmentStore over PostgreSQL 18 (M21).
type AssessmentRepo struct {
	pool *pgxpool.Pool
}

// Assessments returns the assessment lifecycle adapter for this process role.
func (d *DB) Assessments() *AssessmentRepo { return NewAssessmentRepo(d.pool) }

// NewAssessmentRepo constructs an AssessmentRepo backed by pool.
func NewAssessmentRepo(pool *pgxpool.Pool) *AssessmentRepo {
	return &AssessmentRepo{pool: pool}
}

var _ outbound.AssessmentStore = (*AssessmentRepo)(nil)

func (r *AssessmentRepo) GetAssessment(ctx context.Context, assessmentID string) (outbound.AssessmentDetail, error) {
	return r.getAssessment(ctx, assessmentID, false)
}

func (r *AssessmentRepo) GetAssessmentForUpdate(ctx context.Context, assessmentID string) (outbound.AssessmentDetail, error) {
	return r.getAssessment(ctx, assessmentID, true)
}

func (r *AssessmentRepo) getAssessment(ctx context.Context, assessmentID string, lock bool) (outbound.AssessmentDetail, error) {
	q := Querier(ctx, r.pool)
	sql := `
		SELECT a.id::text, a.program_id::text, p.status, p.owner_user_id::text, a.name,
		       COALESCE(a.description, ''), a.status, a.control_state,
		       a.raw_evidence_capture, COALESCE(a.current_validation_id::text, ''),
		       a.created_by::text, a.started_at, a.completed_at, a.cancelled_at,
		       a.created_at, a.updated_at, a.version
		FROM morningstar.assessments a
		JOIN morningstar.programs p ON p.id = a.program_id
		WHERE a.id = $1
	`
	if lock {
		sql += " FOR UPDATE OF a"
	}
	var out outbound.AssessmentDetail
	err := q.QueryRow(ctx, sql, assessmentID).Scan(
		&out.ID, &out.ProgramID, &out.ProgramStatus, &out.OwnerUserID, &out.Name,
		&out.Description, &out.Status, &out.ControlState,
		&out.RawEvidenceCapture, &out.CurrentValidationID,
		&out.CreatedBy, &out.StartedAt, &out.CompletedAt, &out.CancelledAt,
		&out.CreatedAt, &out.UpdatedAt, &out.Version,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.AssessmentDetail{}, outbound.ErrAssessmentNotFound
	}
	if err != nil {
		return outbound.AssessmentDetail{}, fmt.Errorf("persistence: get assessment: %w", err)
	}
	return out, nil
}

func (r *AssessmentRepo) UpdateAssessmentStatus(
	ctx context.Context,
	assessmentID, fromStatus, toStatus, currentValidationID, actorUserID, reason, transitionID, requestID string,
	expectedVersion int,
	at time.Time,
) (outbound.AssessmentDetail, error) {
	q := Querier(ctx, r.pool)
	tag, err := q.Exec(ctx, `
		UPDATE morningstar.assessments
		SET status = $2,
		    control_state = CASE WHEN $2 = 'cancelled' THEN 'stop_requested' ELSE control_state END,
		    current_validation_id = COALESCE(NULLIF($3, '')::uuid, current_validation_id),
		    started_at = CASE WHEN $2 = 'running' AND started_at IS NULL THEN $4 ELSE started_at END,
		    completed_at = CASE WHEN $2 = 'completed' THEN $4 ELSE completed_at END,
		    cancelled_at = CASE WHEN $2 = 'cancelled' THEN $4 ELSE cancelled_at END,
		    updated_at = $4,
		    version = version + 1
		WHERE id = $1 AND status = $5 AND version = $6
	`, assessmentID, toStatus, currentValidationID, at, fromStatus, expectedVersion)
	if err != nil {
		return outbound.AssessmentDetail{}, fmt.Errorf("persistence: update assessment status: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return outbound.AssessmentDetail{}, outbound.ErrAssessmentConflict
	}
	if toStatus == "cancelled" {
		if _, err := q.Exec(ctx, `
			UPDATE morningstar.jobs
			SET control_state = 'stop_requested', control_reason = 'assessment_cancelled',
			    control_requested_at = $2, updated_at = $2, version = version + 1
			WHERE assessment_id = $1 AND state IN ('awaiting_approval', 'queued', 'running')
			  AND (control_state = 'none' OR (control_state = 'stop_failed' AND control_reason IS NULL))
		`, assessmentID, at); err != nil {
			return outbound.AssessmentDetail{}, fmt.Errorf("persistence: request stop for assessment jobs: %w", err)
		}
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.assessment_transitions
		(id, assessment_id, from_status, to_status, actor_user_id, reason, request_id, created_at)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8)
	`, transitionID, assessmentID, fromStatus, toStatus, actorUserID, reason, requestID, at); err != nil {
		return outbound.AssessmentDetail{}, fmt.Errorf("persistence: insert assessment transition: %w", err)
	}
	return r.GetAssessment(ctx, assessmentID)
}

func (r *AssessmentRepo) GetAssessmentSummary(ctx context.Context, assessmentID string) (outbound.AssessmentStatusSummary, error) {
	q := Querier(ctx, r.pool)
	a, err := r.GetAssessment(ctx, assessmentID)
	if err != nil {
		return outbound.AssessmentStatusSummary{}, err
	}
	sum := outbound.AssessmentStatusSummary{
		AssessmentID:        a.ID,
		ProgramID:           a.ProgramID,
		Name:                a.Name,
		Status:              a.Status,
		ControlState:        a.ControlState,
		CurrentValidationID: a.CurrentValidationID,
		PlanItemsByStatus:   map[string]int{},
		ApprovalsByStatus:   map[string]int{},
		JobsByState:         map[string]int{},
		FindingsByStatus:    map[string]int{},
		Version:             a.Version,
		CreatedAt:           a.CreatedAt,
	}
	_ = q.QueryRow(ctx, `SELECT COUNT(*) FROM morningstar.assessment_targets WHERE assessment_id = $1 AND removed_at IS NULL`, assessmentID).Scan(&sum.TargetCount)
	_ = q.QueryRow(ctx, `SELECT COUNT(*) FROM morningstar.evidence_items WHERE assessment_id = $1`, assessmentID).Scan(&sum.EvidenceCount)
	_ = q.QueryRow(ctx, `SELECT COUNT(*) FROM morningstar.reports WHERE assessment_id = $1`, assessmentID).Scan(&sum.ReportCount)

	scanCounts := func(query string, dest map[string]int) {
		rows, err := q.Query(ctx, query, assessmentID)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if rows.Scan(&k, &n) == nil {
				dest[k] = n
			}
		}
	}
	scanCounts(`SELECT status, COUNT(*) FROM morningstar.plan_items WHERE assessment_id = $1 GROUP BY status`, sum.PlanItemsByStatus)
	scanCounts(`SELECT status, COUNT(*) FROM morningstar.approvals WHERE assessment_id = $1 GROUP BY status`, sum.ApprovalsByStatus)
	scanCounts(`SELECT state, COUNT(*) FROM morningstar.jobs WHERE assessment_id = $1 GROUP BY state`, sum.JobsByState)
	scanCounts(`SELECT status, COUNT(*) FROM morningstar.findings WHERE assessment_id = $1 GROUP BY status`, sum.FindingsByStatus)

	return sum, nil
}

func (r *AssessmentRepo) GetPlanItemForUpdate(ctx context.Context, planItemID string) (outbound.PlanItemRecord, error) {
	q := Querier(ctx, r.pool)
	var out outbound.PlanItemRecord
	err := q.QueryRow(ctx, `
		SELECT id::text, program_id::text, assessment_id::text, target_id::text, operation_id::text,
		       origin, COALESCE(ai_job_id::text, ''), status, COALESCE(rationale, ''),
		       COALESCE(decided_by::text, ''), decided_at
		FROM morningstar.plan_items
		WHERE id = $1
		FOR UPDATE
	`, planItemID).Scan(
		&out.ID, &out.ProgramID, &out.AssessmentID, &out.TargetID, &out.OperationID,
		&out.Origin, &out.AIJobID, &out.Status, &out.Rationale,
		&out.DecidedBy, &out.DecidedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.PlanItemRecord{}, outbound.ErrPlanItemNotFound
	}
	if err != nil {
		return outbound.PlanItemRecord{}, fmt.Errorf("persistence: get plan item: %w", err)
	}
	return out, nil
}

func (r *AssessmentRepo) AcceptPlanItem(ctx context.Context, planItemID, decidedBy string, at time.Time) (outbound.PlanItemRecord, error) {
	q := Querier(ctx, r.pool)
	tag, err := q.Exec(ctx, `
		UPDATE morningstar.plan_items
		SET status = 'accepted', decided_by = $2, decided_at = $3
		WHERE id = $1 AND status = 'proposed'
	`, planItemID, decidedBy, at)
	if err != nil {
		return outbound.PlanItemRecord{}, fmt.Errorf("persistence: accept plan item: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return outbound.PlanItemRecord{}, outbound.ErrPlanItemNotAccepted
	}
	return r.GetPlanItemForUpdate(ctx, planItemID)
}

func (r *AssessmentRepo) InsertJobAndConvertPlanItem(ctx context.Context, job outbound.CreateJobRecord, transitionID, actorUserID string) error {
	q := Querier(ctx, r.pool)
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.jobs
		(id, program_id, assessment_id, job_kind, operation_id, plan_item_id, risk_class, state,
		 approval_id, scope_version_id, validation_id, max_execution_attempts, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, '')::uuid, $10, $11, $12, $13)
	`, job.ID, job.ProgramID, job.AssessmentID, job.JobKind, job.OperationID, job.PlanItemID,
		job.RiskClass, job.State, job.ApprovalID, job.ScopeVersionID, job.ValidationID,
		job.MaxExecutionAttempts, job.CreatedBy); err != nil {
		return fmt.Errorf("persistence: insert job: %w", err)
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.job_transitions
		(id, job_id, from_state, to_state, control_state, claim_epoch, actor_kind, actor_user_id)
		VALUES ($1, $2, NULL, $3, 'none', 0, 'user', $4)
	`, transitionID, job.ID, job.State, actorUserID); err != nil {
		return fmt.Errorf("persistence: insert job transition: %w", err)
	}
	tag, err := q.Exec(ctx, `
		UPDATE morningstar.plan_items
		SET status = 'converted', decided_by = NULL
		WHERE id = $1 AND status = 'accepted'
	`, job.PlanItemID)
	if err != nil {
		return fmt.Errorf("persistence: convert plan item: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return outbound.ErrPlanItemNotAccepted
	}
	return nil
}

func (r *AssessmentRepo) CountRunningJobs(ctx context.Context, assessmentID string) (int, error) {
	q := Querier(ctx, r.pool)
	var count int
	if err := q.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM morningstar.jobs
		WHERE assessment_id = $1 AND state = 'running'
	`, assessmentID).Scan(&count); err != nil {
		return 0, fmt.Errorf("persistence: count running jobs: %w", err)
	}
	return count, nil
}
