package persistence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// WorkflowReadRepo implements outbound.WorkflowReadStore with owner-scoped
// (BOLA-safe) queries for the M24 browser workflow UI.
type WorkflowReadRepo struct {
	pool *pgxpool.Pool
}

func (d *DB) WorkflowReads() *WorkflowReadRepo { return NewWorkflowReadRepo(d.pool) }

func NewWorkflowReadRepo(pool *pgxpool.Pool) *WorkflowReadRepo {
	return &WorkflowReadRepo{pool: pool}
}

var _ outbound.WorkflowReadStore = (*WorkflowReadRepo)(nil)

func (r *WorkflowReadRepo) ListProgramsByOwner(ctx context.Context, ownerUserID string) ([]outbound.ProgramListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT p.id::text, p.name, COALESCE(p.description, ''), p.status,
		       COALESCE((SELECT rv.id::text FROM morningstar.program_rules_versions rv WHERE rv.program_id = p.id ORDER BY rv.version_no DESC LIMIT 1), ''),
		       p.created_at
		FROM morningstar.programs p
		WHERE p.owner_user_id = $1
		ORDER BY p.created_at DESC
	`, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list programs: %w", err)
	}
	defer rows.Close()
	out := []outbound.ProgramListRow{}
	for rows.Next() {
		var row outbound.ProgramListRow
		if err := rows.Scan(&row.ID, &row.Name, &row.Description, &row.Status, &row.RulesVersionID, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *WorkflowReadRepo) ProgramOwnedBy(ctx context.Context, ownerUserID, programID string) (bool, string, error) {
	var status string
	err := Querier(ctx, r.pool).QueryRow(ctx, `
		SELECT status FROM morningstar.programs WHERE id = $1 AND owner_user_id = $2
	`, programID, ownerUserID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	return true, status, nil
}

func (r *WorkflowReadRepo) ListTargetsByProgram(ctx context.Context, ownerUserID, programID string) ([]outbound.TargetListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT t.id::text, t.program_id::text, t.kind, t.canonical_value, t.display_value, t.created_at
		FROM morningstar.targets t
		JOIN morningstar.programs p ON p.id = t.program_id
		WHERE t.program_id = $1 AND p.owner_user_id = $2 AND t.archived_at IS NULL
		ORDER BY t.created_at DESC
	`, programID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list targets: %w", err)
	}
	defer rows.Close()
	out := []outbound.TargetListRow{}
	for rows.Next() {
		var row outbound.TargetListRow
		if err := rows.Scan(&row.ID, &row.ProgramID, &row.Kind, &row.CanonicalValue, &row.DisplayValue, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *WorkflowReadRepo) ListScopeVersionsByProgram(ctx context.Context, ownerUserID, programID string) ([]outbound.ScopeVersionListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT sv.id::text, sv.program_id::text, sv.version_no, sv.rules_version_id::text, COALESCE(sv.reason, ''), sv.created_at
		FROM morningstar.scope_versions sv
		JOIN morningstar.programs p ON p.id = sv.program_id
		WHERE sv.program_id = $1 AND p.owner_user_id = $2
		ORDER BY sv.version_no DESC
	`, programID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list scope versions: %w", err)
	}
	defer rows.Close()
	out := []outbound.ScopeVersionListRow{}
	for rows.Next() {
		var row outbound.ScopeVersionListRow
		if err := rows.Scan(&row.ID, &row.ProgramID, &row.VersionNo, &row.RulesVersionID, &row.Reason, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *WorkflowReadRepo) ListAssessmentsByProgram(ctx context.Context, ownerUserID, programID string) ([]outbound.AssessmentListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT a.id::text, a.program_id::text, a.name, COALESCE(a.description, ''), a.status,
		       COALESCE(a.current_validation_id::text, ''),
		       (SELECT COUNT(*) FROM morningstar.assessment_targets at WHERE at.assessment_id = a.id AND at.removed_at IS NULL),
		       (SELECT COUNT(*) FROM morningstar.evidence_items e WHERE e.assessment_id = a.id),
		       (SELECT COUNT(*) FROM morningstar.findings f WHERE f.assessment_id = a.id),
		       (SELECT COUNT(*) FROM morningstar.reports rp WHERE rp.assessment_id = a.id),
		       a.version, a.created_at
		FROM morningstar.assessments a
		JOIN morningstar.programs p ON p.id = a.program_id
		WHERE a.program_id = $1 AND p.owner_user_id = $2
		ORDER BY a.created_at DESC
	`, programID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list assessments: %w", err)
	}
	defer rows.Close()
	out := []outbound.AssessmentListRow{}
	for rows.Next() {
		var row outbound.AssessmentListRow
		if err := rows.Scan(&row.ID, &row.ProgramID, &row.Name, &row.Description, &row.Status,
			&row.CurrentValidationID, &row.TargetCount, &row.EvidenceCount, &row.FindingCount,
			&row.ReportCount, &row.Version, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *WorkflowReadRepo) ListAssessmentTargets(ctx context.Context, ownerUserID, assessmentID string) ([]outbound.TargetListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT t.id::text, t.program_id::text, t.kind, t.canonical_value, t.display_value, t.created_at
		FROM morningstar.assessment_targets at
		JOIN morningstar.targets t ON t.id = at.target_id
		JOIN morningstar.programs p ON p.id = at.program_id
		WHERE at.assessment_id = $1 AND at.removed_at IS NULL AND p.owner_user_id = $2
		ORDER BY t.canonical_value
	`, assessmentID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list assessment targets: %w", err)
	}
	defer rows.Close()
	out := []outbound.TargetListRow{}
	for rows.Next() {
		var row outbound.TargetListRow
		if err := rows.Scan(&row.ID, &row.ProgramID, &row.Kind, &row.CanonicalValue, &row.DisplayValue, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *WorkflowReadRepo) ListAssetsByProgram(ctx context.Context, ownerUserID, programID string) ([]outbound.AssetListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT a.id::text, a.program_id::text, a.kind, a.canonical_value, a.scope_decision, a.first_origin, a.last_seen_at
		FROM morningstar.assets a
		JOIN morningstar.programs p ON p.id = a.program_id
		WHERE a.program_id = $1 AND p.owner_user_id = $2
		ORDER BY a.last_seen_at DESC
	`, programID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list assets: %w", err)
	}
	defer rows.Close()
	out := []outbound.AssetListRow{}
	for rows.Next() {
		var row outbound.AssetListRow
		if err := rows.Scan(&row.ID, &row.ProgramID, &row.Kind, &row.CanonicalValue, &row.ScopeDecision, &row.Origin, &row.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// AssetBoundToAssessment reports whether the asset belongs to the owned
// program and was observed in the given assessment. A finding must not be
// created against another assessment's asset (M22).
func (r *WorkflowReadRepo) AssetBoundToAssessment(ctx context.Context, ownerUserID, programID, assessmentID, assetID string) (bool, error) {
	var bound bool
	err := Querier(ctx, r.pool).QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM morningstar.assets a
			JOIN morningstar.programs p ON p.id = a.program_id
			WHERE a.id::text = $4 AND a.program_id::text = $3 AND p.owner_user_id = $1
			  AND EXISTS (
				SELECT 1 FROM morningstar.observations o
				WHERE o.asset_id = a.id AND o.program_id = a.program_id
				  AND o.payload->>'assessment_id' = $2
			  )
		)
	`, ownerUserID, assessmentID, programID, assetID).Scan(&bound)
	if err != nil {
		return false, fmt.Errorf("workflow: bind asset to assessment: %w", err)
	}
	return bound, nil
}

func (r *WorkflowReadRepo) EnsureDefaultAssetForTarget(ctx context.Context, ownerUserID, programID, assessmentID, targetID string) (string, error) {
	q := Querier(ctx, r.pool)
	var kind, canonical string
	err := q.QueryRow(ctx, `
		SELECT t.kind, t.canonical_value
		FROM morningstar.targets t
		JOIN morningstar.programs p ON p.id = t.program_id
		JOIN morningstar.assessment_targets at ON at.target_id = t.id AND at.program_id = t.program_id
		WHERE t.id = $1 AND t.program_id = $2 AND p.owner_user_id = $3
		  AND at.assessment_id = $4 AND at.removed_at IS NULL AND t.status = 'registered' 
	`, targetID, programID, ownerUserID, assessmentID).Scan(&kind, &canonical)
	if err != nil {
		return "", err
	}
	assetKind := "domain"
	if kind == "ip" {
		assetKind = "ip"
	}
	var existingID string
	err = q.QueryRow(ctx, `
		SELECT id::text FROM morningstar.assets WHERE program_id = $1 AND kind = $2 AND canonical_value = $3
	`, programID, assetKind, canonical).Scan(&existingID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", outbound.ErrAssetNotFound
	}
	return existingID, err
}

func (r *WorkflowReadRepo) ListFindingsByAssessment(ctx context.Context, ownerUserID, assessmentID string) ([]outbound.FindingListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT f.id::text, f.program_id::text, f.assessment_id::text, f.title, f.vulnerability_class,
		       COALESCE(f.asset_id::text, ''), COALESCE(f.endpoint_id::text, ''),
		       COALESCE(f.parameter_name, ''), COALESCE(f.description, ''),
		       f.origin, f.status, COALESCE(f.verification_id::text, ''),
		       COALESCE((SELECT frs.report_status FROM morningstar.finding_report_status frs WHERE frs.finding_id = f.id), 'not_reported'),
		       f.version, f.created_at
		FROM morningstar.findings f
		JOIN morningstar.programs p ON p.id = f.program_id
		WHERE f.assessment_id = $1 AND p.owner_user_id = $2
		ORDER BY f.created_at DESC
	`, assessmentID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list findings: %w", err)
	}
	defer rows.Close()
	out := []outbound.FindingListRow{}
	for rows.Next() {
		var row outbound.FindingListRow
		if err := rows.Scan(&row.ID, &row.ProgramID, &row.AssessmentID, &row.Title, &row.VulnerabilityClass,
			&row.AssetID, &row.EndpointID, &row.ParameterName, &row.Description,
			&row.Origin, &row.Status, &row.VerificationID, &row.ReportStatus,
			&row.Version, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *WorkflowReadRepo) FindingOwnedBy(ctx context.Context, ownerUserID, findingID string) (string, string, bool, error) {
	var progID, assID string
	err := Querier(ctx, r.pool).QueryRow(ctx, `
		SELECT f.program_id::text, f.assessment_id::text
		FROM morningstar.findings f
		JOIN morningstar.programs p ON p.id = f.program_id
		WHERE f.id = $1 AND p.owner_user_id = $2
	`, findingID, ownerUserID).Scan(&progID, &assID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return progID, assID, true, nil
}

func (r *WorkflowReadRepo) ListValidationsByFinding(ctx context.Context, ownerUserID, findingID string) ([]outbound.FindingValidationListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT v.id::text, v.finding_id::text, v.kind, v.result, v.is_recommendation, v.origin, COALESCE(v.notes, ''), v.created_at
		FROM morningstar.validation_records v
		JOIN morningstar.findings f ON f.id = v.finding_id
		JOIN morningstar.programs p ON p.id = f.program_id
		WHERE v.finding_id = $1 AND p.owner_user_id = $2
		ORDER BY v.created_at DESC
	`, findingID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list validations: %w", err)
	}
	defer rows.Close()
	out := []outbound.FindingValidationListRow{}
	for rows.Next() {
		var row outbound.FindingValidationListRow
		if err := rows.Scan(&row.ID, &row.FindingID, &row.Kind, &row.Result, &row.IsRecommendation, &row.Origin, &row.Notes, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *WorkflowReadRepo) ListAIProvidersByOwner(ctx context.Context, ownerUserID, programID string) ([]outbound.AIProviderListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT ap.id::text, ap.name, ap.adapter_kind, ap.endpoint_url, COALESCE(ap.model_name, ''), ap.effective_locality,
		       COALESCE((SELECT e.revoked_at IS NULL
		                 FROM morningstar.program_provider_enablements e
		                 JOIN morningstar.programs p ON p.id = e.program_id AND p.owner_user_id = $1
		                 WHERE e.provider_id = ap.id AND e.program_id::text = $2), false)
		FROM morningstar.ai_providers ap
		WHERE ap.created_by = $1
		ORDER BY ap.created_at DESC
	`, ownerUserID, programID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list ai providers: %w", err)
	}
	defer rows.Close()
	out := []outbound.AIProviderListRow{}
	for rows.Next() {
		var row outbound.AIProviderListRow
		if err := rows.Scan(&row.ID, &row.Label, &row.Adapter, &row.Endpoint, &row.Model, &row.Locality, &row.Enabled); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *WorkflowReadRepo) ListAIOutputsByAssessment(ctx context.Context, ownerUserID, assessmentID string) ([]outbound.AIOutputListRow, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT o.id::text, o.assessment_id::text, o.kind, o.origin, o.body, o.created_at
		FROM morningstar.ai_outputs o
		JOIN morningstar.programs p ON p.id = o.program_id
		WHERE o.assessment_id = $1 AND p.owner_user_id = $2
		ORDER BY o.created_at DESC
	`, assessmentID, ownerUserID)
	if err != nil {
		return nil, fmt.Errorf("workflow: list ai outputs: %w", err)
	}
	defer rows.Close()
	out := []outbound.AIOutputListRow{}
	for rows.Next() {
		var row outbound.AIOutputListRow
		var body string
		if err := rows.Scan(&row.ID, &row.AssessmentID, &row.Kind, &row.Origin, &body, &row.CreatedAt); err != nil {
			return nil, err
		}
		row.IsRecommendation = true
		var parsed struct {
			ProviderID        string   `json:"providerId"`
			ProposalType      string   `json:"proposalType"`
			Summary           string   `json:"summary"`
			RecommendedAction string   `json:"recommendedAction"`
			EvidenceIDs       []string `json:"evidenceIds"`
		}
		if json.Unmarshal([]byte(body), &parsed) == nil && parsed.Summary != "" {
			row.ProviderID = parsed.ProviderID
			if parsed.ProposalType != "" {
				row.Kind = parsed.ProposalType
			}
			row.Summary = parsed.Summary
			row.RecommendedAction = parsed.RecommendedAction
			row.EvidenceIDs = parsed.EvidenceIDs
		} else {
			row.Summary = body
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
