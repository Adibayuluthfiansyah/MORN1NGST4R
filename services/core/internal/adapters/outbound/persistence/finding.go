package persistence

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type FindingRepo struct{ pool *pgxpool.Pool }

func NewFindingRepo(pool *pgxpool.Pool) *FindingRepo { return &FindingRepo{pool: pool} }

func (d *DB) Findings() *FindingRepo { return NewFindingRepo(d.pool) }

var _ outbound.FindingStore = (*FindingRepo)(nil)

const findingColumns = `f.id::text, f.program_id::text, f.assessment_id::text, f.finding_key, f.title,
	f.vulnerability_class, COALESCE(f.asset_id::text, ''), COALESCE(f.endpoint_id::text, ''),
	COALESCE(f.parameter_name, ''), COALESCE(f.description, ''), f.origin, f.status,
	COALESCE(f.verification_id::text, ''), f.created_by_kind, COALESCE(f.created_by_user_id::text, ''),
	f.created_at, f.updated_at, f.version`

func findingDest(f *finding.Finding, key *[]byte) []any {
	return []any{
		&f.ID, &f.ProgramID, &f.AssessmentID, key, &f.Title, &f.VulnerabilityClass,
		&f.AssetID, &f.EndpointID, &f.ParameterName, &f.Description, &f.Origin, &f.Status,
		&f.VerificationID, &f.CreatedByKind, &f.CreatedByUserID, &f.CreatedAt, &f.UpdatedAt, &f.Version,
	}
}

func scanFinding(row pgx.Row) (finding.Finding, error) {
	var f finding.Finding
	var key []byte
	if err := row.Scan(findingDest(&f, &key)...); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return finding.Finding{}, outbound.ErrFindingNotFound
		}
		return finding.Finding{}, wrap("read finding", err)
	}
	if len(key) != len(f.FindingKey) {
		return finding.Finding{}, outbound.ErrFindingConflict
	}
	copy(f.FindingKey[:], key)
	return f, nil
}

func (r *FindingRepo) GetByKey(ctx context.Context, assessmentID string, key finding.Key) (finding.Finding, error) {
	q := Querier(ctx, r.pool)
	if inTx(ctx) {
		// Lock the key even when its row is absent, so concurrent duplicate
		// observations follow the existing-row path after the first commits.
		if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text || encode($2::bytea, 'hex'), 27423))`, assessmentID, key[:]); err != nil {
			return finding.Finding{}, wrap("lock finding key", err)
		}
	}
	return scanFinding(q.QueryRow(ctx, `SELECT `+findingColumns+`
		FROM morningstar.findings f WHERE f.assessment_id=$1 AND f.finding_key=$2`, assessmentID, key[:]))
}

func (r *FindingRepo) GetForUpdate(ctx context.Context, id string) (finding.Finding, error) {
	q := Querier(ctx, r.pool)
	if inTx(ctx) {
		// The projection and evidence-link triggers take this same lock.
		if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 27422))`, id); err != nil {
			return finding.Finding{}, wrap("lock finding", err)
		}
	}
	return scanFinding(q.QueryRow(ctx, `SELECT `+findingColumns+` FROM morningstar.findings f WHERE f.id=$1`, id))
}

func insertFindingTransition(ctx context.Context, q DBTX, t finding.Transition) error {
	_, err := q.Exec(ctx, `INSERT INTO morningstar.finding_transitions
		(id, finding_id, from_status, to_status, actor_kind, actor_user_id, reason, validation_id, request_id)
		VALUES ($1,$2,NULLIF($3,''),$4,$5,NULLIF($6,'')::uuid,NULLIF($7,''),NULLIF($8,'')::uuid,NULLIF($9,'')::uuid)`,
		t.ID, t.FindingID, t.FromStatus, t.ToStatus, t.ActorKind, t.ActorUserID, t.Reason, t.ValidationID, t.RequestID)
	return wrap("insert finding transition", err)
}

func (r *FindingRepo) InsertFinding(ctx context.Context, f finding.Finding, initial finding.Transition) error {
	if f.Status != finding.StatusCandidate || initial.FindingID != f.ID || initial.FromStatus != "" || initial.ToStatus != f.Status {
		return outbound.ErrFindingConflict
	}
	return NewTransactor(r.pool).InTx(ctx, func(ctx context.Context) error {
		q := Querier(ctx, r.pool)
		_, err := q.Exec(ctx, `INSERT INTO morningstar.findings
			(id, program_id, assessment_id, finding_key, title, vulnerability_class, asset_id,
			endpoint_id, parameter_name, description, origin, created_by_kind, created_by_user_id, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,'')::uuid,NULLIF($8,'')::uuid,NULLIF($9,''),
			NULLIF($10,''),$11,$12,NULLIF($13,'')::uuid,$14,$14)`,
			f.ID, f.ProgramID, f.AssessmentID, f.FindingKey[:], f.Title, f.VulnerabilityClass,
			f.AssetID, f.EndpointID, f.ParameterName, f.Description, f.Origin, f.CreatedByKind, f.CreatedByUserID, f.CreatedAt)
		if err != nil {
			return wrap("insert finding", err)
		}
		return insertFindingTransition(ctx, q, initial)
	})
}

func (r *FindingRepo) LinkEvidence(ctx context.Context, l finding.EvidenceLink) error {
	q := Querier(ctx, r.pool)
	tag, err := q.Exec(ctx, `INSERT INTO morningstar.finding_evidence
		(finding_id, evidence_id, program_id, relation, validation_id, linked_by_kind, linked_by_user_id, linked_at)
		VALUES ($1,$2,$3,$4,NULLIF($5,'')::uuid,$6,NULLIF($7,'')::uuid,$8)
		ON CONFLICT (finding_id, evidence_id) DO NOTHING`,
		l.FindingID, l.EvidenceID, l.ProgramID, l.Relation, l.ValidationID, l.LinkedByKind, l.LinkedByUserID, l.LinkedAt)
	if err != nil {
		return wrap("link finding evidence", err)
	}
	if tag.RowsAffected() == 0 && l.ValidationID != "" {
		var validationID string
		err := q.QueryRow(ctx, `SELECT COALESCE(validation_id::text, '') FROM morningstar.finding_evidence
			WHERE finding_id=$1 AND evidence_id=$2`, l.FindingID, l.EvidenceID).Scan(&validationID)
		if err != nil {
			return wrap("read existing evidence link", err)
		}
		if validationID != l.ValidationID {
			return outbound.ErrFindingConflict
		}
	}
	return nil
}

func (r *FindingRepo) ListEvidenceLinks(ctx context.Context, id string) ([]finding.EvidenceLink, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `SELECT finding_id::text, evidence_id::text, program_id::text,
		relation, COALESCE(validation_id::text,''), linked_by_kind, COALESCE(linked_by_user_id::text,''), linked_at
		FROM morningstar.finding_evidence WHERE finding_id=$1 ORDER BY evidence_id`, id)
	if err != nil {
		return nil, wrap("list finding evidence", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (finding.EvidenceLink, error) {
		var l finding.EvidenceLink
		err := row.Scan(&l.FindingID, &l.EvidenceID, &l.ProgramID, &l.Relation, &l.ValidationID, &l.LinkedByKind, &l.LinkedByUserID, &l.LinkedAt)
		return l, err
	})
}

func (r *FindingRepo) InsertValidationRecord(ctx context.Context, v finding.ValidationRecord) error {
	_, err := Querier(ctx, r.pool).Exec(ctx, `INSERT INTO morningstar.validation_records
		(id, finding_id, kind, result, is_recommendation, origin, replay_job_id, notes, recorded_by_user_id, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,'')::uuid,NULLIF($8,''),NULLIF($9,'')::uuid,$10)`,
		v.ID, v.FindingID, v.Kind, v.Result, v.IsRecommendation, v.Origin, v.ReplayJobID, v.Notes, v.RecordedByUserID, v.CreatedAt)
	return wrap("insert finding validation", err)
}

const validationColumns = `v.id::text, v.finding_id::text, v.kind, v.result, v.is_recommendation, v.origin,
	COALESCE(v.replay_job_id::text,''), COALESCE(v.notes,''), COALESCE(v.recorded_by_user_id::text,''), v.created_at`

func validationDest(v *finding.ValidationRecord) []any {
	return []any{&v.ID, &v.FindingID, &v.Kind, &v.Result, &v.IsRecommendation, &v.Origin, &v.ReplayJobID, &v.Notes, &v.RecordedByUserID, &v.CreatedAt}
}

func (r *FindingRepo) GetValidationRecord(ctx context.Context, id, validationID string) (finding.ValidationRecord, error) {
	var v finding.ValidationRecord
	err := Querier(ctx, r.pool).QueryRow(ctx, `SELECT `+validationColumns+`
		FROM morningstar.validation_records v WHERE v.finding_id=$1 AND v.id=$2`, id, validationID).Scan(validationDest(&v)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return finding.ValidationRecord{}, outbound.ErrValidationRecordNotFound
	}
	return v, wrap("read finding validation", err)
}

func (r *FindingRepo) ApplyTransition(ctx context.Context, id string, t finding.Transition, version int) (finding.Finding, error) {
	if t.ToStatus == finding.StatusVerified {
		return finding.Finding{}, outbound.ErrFindingConflict
	}
	return r.apply(ctx, id, t, version, nil)
}

func (r *FindingRepo) ApplyVerification(ctx context.Context, id string, v finding.Verification, t finding.Transition, version int) (finding.Finding, error) {
	if v.FindingID != id || t.ToStatus != finding.StatusVerified || v.ValidationID != t.ValidationID || v.VerifiedBy != t.ActorUserID ||
		len(v.Evidence) == 0 || v.SupersededByTransitionID != "" {
		return finding.Finding{}, outbound.ErrFindingConflict
	}
	return r.apply(ctx, id, t, version, &v)
}

func (r *FindingRepo) apply(ctx context.Context, id string, t finding.Transition, version int, v *finding.Verification) (finding.Finding, error) {
	var next finding.Finding
	if t.FindingID != id {
		return next, outbound.ErrFindingConflict
	}
	err := NewTransactor(r.pool).InTx(ctx, func(ctx context.Context) error {
		current, err := r.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		if current.Version != version || current.Status != t.FromStatus {
			return outbound.ErrFindingConflict
		}
		q := Querier(ctx, r.pool)
		if v != nil {
			if _, err := q.Exec(ctx, `INSERT INTO morningstar.finding_verifications
				(id, finding_id, verified_by, verified_at, validation_id, notes, reauth_grant_id)
				VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,'')::uuid)`,
				v.ID, v.FindingID, v.VerifiedBy, v.VerifiedAt, v.ValidationID, v.Notes, v.ReauthGrantID); err != nil {
				return wrap("insert finding verification", err)
			}
			for _, item := range v.Evidence {
				if item.VerificationID != v.ID {
					return outbound.ErrFindingConflict
				}
				if _, err := q.Exec(ctx, `INSERT INTO morningstar.finding_verification_evidence
					(verification_id, evidence_id, sha256_at_verification, integrity_check_id) VALUES ($1,$2,$3,$4)`,
					v.ID, item.EvidenceID, item.SHA256AtVerification[:], item.IntegrityCheckID); err != nil {
					return wrap("insert verification evidence", err)
				}
			}
		}
		if err := insertFindingTransition(ctx, q, t); err != nil {
			return err
		}
		next, err = r.GetForUpdate(ctx, id)
		return err
	})
	if err != nil {
		return finding.Finding{}, err
	}
	return next, nil
}

func (r *FindingRepo) ListVerifiedByAssessment(ctx context.Context, assessmentID string) ([]outbound.VerifiedFindingRecord, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `SELECT `+findingColumns+`, `+validationColumns+`,
		p.id::text, p.finding_id::text, p.verified_by::text, p.verified_at, p.validation_id::text, p.notes,
		COALESCE(p.reauth_grant_id::text,''), e.evidence_id::text, e.sha256_at_verification, e.integrity_check_id::text, rs.report_status
		FROM morningstar.findings f
		JOIN morningstar.finding_verifications p ON p.id=f.verification_id AND p.superseded_by_transition_id IS NULL
		JOIN morningstar.validation_records v ON v.id=p.validation_id
		JOIN morningstar.finding_verification_evidence e ON e.verification_id=p.id
 JOIN morningstar.finding_report_status rs ON rs.finding_id=f.id
		WHERE f.assessment_id=$1 AND f.status='verified' ORDER BY f.id, e.evidence_id`, assessmentID)
	if err != nil {
		return nil, wrap("list verified findings", err)
	}
	defer rows.Close()
	var out []outbound.VerifiedFindingRecord
	for rows.Next() {
		var rec outbound.VerifiedFindingRecord
		var item finding.VerificationEvidence
		var key, digest []byte
		p := &rec.Verification
		dest := append(findingDest(&rec.Finding, &key), validationDest(&rec.Validation)...)
		dest = append(dest, &p.ID, &p.FindingID, &p.VerifiedBy, &p.VerifiedAt, &p.ValidationID,
			&p.Notes, &p.ReauthGrantID, &item.EvidenceID, &digest, &item.IntegrityCheckID, &rec.ReportStatus)
		if err := rows.Scan(dest...); err != nil {
			return nil, wrap("scan verified finding", err)
		}
		if len(key) != len(rec.Finding.FindingKey) || len(digest) != len(item.SHA256AtVerification) {
			return nil, fmt.Errorf("%w: invalid finding digest length", outbound.ErrFindingConflict)
		}
		copy(rec.Finding.FindingKey[:], key)
		copy(item.SHA256AtVerification[:], digest)
		item.VerificationID = p.ID
		if len(out) == 0 || out[len(out)-1].Finding.ID != rec.Finding.ID {
			out = append(out, rec)
		}
		entry := &out[len(out)-1]
		entry.Verification.Evidence = append(entry.Verification.Evidence, item)
	}
	return out, wrap("list verified findings", rows.Err())
}

func (r *FindingRepo) DerivedReportStatus(ctx context.Context, id string) (finding.ReportStatus, error) {
	var status finding.ReportStatus
	err := Querier(ctx, r.pool).QueryRow(ctx, `SELECT report_status FROM morningstar.finding_report_status WHERE finding_id=$1`, id).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", outbound.ErrFindingNotFound
	}
	return status, wrap("read finding report status", err)
}
