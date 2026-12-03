package persistence

import (
	"context"
	"errors"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type ReportRepo struct{ pool *pgxpool.Pool }

func (d *DB) Reports() *ReportRepo                 { return NewReportRepo(d.pool) }
func NewReportRepo(pool *pgxpool.Pool) *ReportRepo { return &ReportRepo{pool: pool} }

func (r *ReportRepo) Assessment(ctx context.Context, owner, id string, lock bool) (program, state string, archived bool, err error) {
	query := `SELECT p.id::text,a.status,p.status='archived' FROM morningstar.assessments a
		JOIN morningstar.programs p ON p.id=a.program_id WHERE a.id=$1 AND p.owner_user_id=$2`
	if lock {
		query += " FOR SHARE OF p,a"
	}
	err = Querier(ctx, r.pool).QueryRow(ctx, query, id, owner).Scan(&program, &state, &archived)
	return program, state, archived, reportDBError(err)
}

func reportDBError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.ErrReportNotFound
	}
	return wrap("report storage", err)
}

func (r *ReportRepo) LockCreate(ctx context.Context, owner, assessment, fingerprint string) (id, bodyDigest string, err error) {
	q := Querier(ctx, r.pool)
	if _, err = q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text || $2::uuid::text || $3::text, 28001))`, owner, assessment, fingerprint); err != nil {
		return "", "", reportDBError(err)
	}
	err = q.QueryRow(ctx, `SELECT r.id::text,e.detail->>'bodyDigest' FROM morningstar.audit_events e
		JOIN morningstar.reports r ON r.id=e.entity_id AND r.assessment_id=e.assessment_id AND r.created_by=e.actor_user_id
		WHERE e.actor_user_id=$1 AND e.assessment_id=$2 AND e.action='report.created' AND e.outcome='success'
		AND e.occurred_at > now() - interval '24 hours' AND e.detail->>'requestFingerprint'=$3 ORDER BY e.seq LIMIT 1`, owner, assessment, fingerprint).Scan(&id, &bodyDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return id, bodyDigest, reportDBError(err)
}

func (r *ReportRepo) InsertReport(ctx context.Context, owner string, v finding.Report) error {
	_, err := Querier(ctx, r.pool).Exec(ctx, `INSERT INTO morningstar.reports(id,program_id,assessment_id,title,created_by,created_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, v.ID, v.ProgramID, v.AssessmentID, v.Title, owner, v.CreatedAt)
	return reportDBError(err)
}

const reportColumns = `r.id::text,r.program_id::text,r.assessment_id::text,r.title,r.state,
	COALESCE(r.storage_key,''),r.sha256,r.size_bytes,r.created_at,r.finalized_at`

func readReport(row pgx.Row) (finding.Report, error) {
	var v finding.Report
	err := row.Scan(&v.ID, &v.ProgramID, &v.AssessmentID, &v.Title, &v.State, &v.StorageKey, &v.SHA256, &v.Size, &v.CreatedAt, &v.FinalizedAt)
	return v, reportDBError(err)
}

func (r *ReportRepo) Report(ctx context.Context, owner, id string, lock bool) (finding.Report, error) {
	query := `SELECT ` + reportColumns + ` FROM morningstar.reports r JOIN morningstar.programs p ON p.id=r.program_id
		WHERE r.id=$1 AND p.owner_user_id=$2`
	if lock {
		query += " FOR UPDATE OF r"
	}
	return readReport(Querier(ctx, r.pool).QueryRow(ctx, query, id, owner))
}

func (r *ReportRepo) ListReports(ctx context.Context, owner, assessment, state, cursor string, descending bool, limit int) ([]finding.Report, error) {
	op, dir := ">", "ASC"
	if descending {
		op, dir = "<", "DESC"
	}
	query := `SELECT ` + reportColumns + ` FROM morningstar.reports r JOIN morningstar.programs p ON p.id=r.program_id
		WHERE p.owner_user_id=$1 AND r.assessment_id=$2 AND ($3='' OR r.state=$3)
		AND ($4='' OR (r.created_at,r.id) ` + op + ` (SELECT c.created_at,c.id FROM morningstar.reports c
			WHERE c.id=NULLIF($4,'')::uuid AND c.assessment_id=r.assessment_id))
		ORDER BY r.created_at ` + dir + `,r.id ` + dir + ` LIMIT $5`
	rows, err := Querier(ctx, r.pool).Query(ctx, query, owner, assessment, state, cursor, limit)
	if err != nil {
		return nil, reportDBError(err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (finding.Report, error) { return readReport(row) })
}

func (r *ReportRepo) DefaultReportSelections(ctx context.Context, assessmentID string) ([]finding.Selection, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `SELECT f.id::text FROM morningstar.findings f
	 JOIN morningstar.finding_verifications v ON v.id=f.verification_id AND v.superseded_by_transition_id IS NULL
	 WHERE f.assessment_id=$1 AND f.status='verified' ORDER BY f.id LIMIT 201`, assessmentID)
	if err != nil {
		return nil, reportDBError(err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (finding.Selection, error) {
		s := finding.Selection{Section: finding.Confirmed}
		err := row.Scan(&s.FindingID)
		return s, err
	})
}

func (r *ReportRepo) ReportMembers(ctx context.Context, id string) ([]finding.Member, error) {
	rows, err := Querier(ctx, r.pool).Query(ctx, `SELECT m.finding_id::text,m.section,m.finding_status_at_inclusion,
		COALESCE(m.verification_id::text,''),f.title,f.vulnerability_class,COALESCE(f.parameter_name,''),COALESCE(f.description,''),
		COALESCE((SELECT string_agg(e.evidence_id::text || '  SHA-256 ' || encode(e.sha256_at_verification,'hex'), E'\n' ORDER BY e.evidence_id)
		          FROM morningstar.finding_verification_evidence e WHERE e.verification_id=m.verification_id),'')
		FROM morningstar.report_findings m JOIN morningstar.findings f ON f.id=m.finding_id WHERE m.report_id=$1 ORDER BY m.finding_id`, id)
	if err != nil {
		return nil, reportDBError(err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (finding.Member, error) {
		var m finding.Member
		err := row.Scan(&m.FindingID, &m.Section, &m.Status, &m.VerificationID, &m.Title, &m.Class, &m.Parameter, &m.Description, &m.EvidenceReferences)
		return m, err
	})
}

func (r *ReportRepo) ReplaceReportMembers(ctx context.Context, owner string, v finding.Report, selections []finding.Selection) error {
	q := Querier(ctx, r.pool)
	selections = append([]finding.Selection(nil), selections...)
	sort.Slice(selections, func(i, j int) bool { return selections[i].FindingID < selections[j].FindingID })
	var cleared bool
	if err := q.QueryRow(ctx, `SELECT morningstar.clear_draft_report_findings($1,$2)`, v.ID, owner).Scan(&cleared); err != nil {
		return reportDBError(err)
	}
	if !cleared {
		return finding.ErrConflict
	}
	for _, selection := range selections {
		f, err := NewFindingRepo(r.pool).GetForUpdate(ctx, selection.FindingID)
		if errors.Is(err, outbound.ErrFindingNotFound) || err == nil && (f.AssessmentID != v.AssessmentID || f.ProgramID != v.ProgramID) {
			return outbound.ErrReportNotFound
		}
		if err != nil {
			return err
		}
		if (selection.Section == finding.Confirmed) != (f.Status == finding.StatusVerified) {
			return finding.ErrNotVerified
		}
		if _, err = q.Exec(ctx, `INSERT INTO morningstar.report_findings
			(report_id,finding_id,program_id,section,finding_status_at_inclusion,verification_id,included_by)
			VALUES ($1,$2,$3,$4,$5,NULLIF($6,'')::uuid,$7)`, v.ID, f.ID, v.ProgramID, selection.Section, f.Status, f.VerificationID, owner); err != nil {
			return reportDBError(err)
		}
	}
	return nil
}

func (r *ReportRepo) ValidateReportMembers(ctx context.Context, id string) error {
	members, err := r.ReportMembers(ctx, id)
	if err != nil {
		return err
	}
	for _, m := range members {
		f, err := NewFindingRepo(r.pool).GetForUpdate(ctx, m.FindingID)
		if err != nil {
			return err
		}
		if f.Status != m.Status || f.VerificationID != m.VerificationID {
			return finding.ErrNotVerified
		}
	}
	return nil
}

func (r *ReportRepo) SetReportArtifact(ctx context.Context, id, key string, digest []byte, size int64) error {
	tag, err := Querier(ctx, r.pool).Exec(ctx, `UPDATE morningstar.reports SET storage_key=$2,sha256=$3,size_bytes=$4
		WHERE id=$1 AND state='draft' AND storage_key IS NULL`, id, key, digest, size)
	if err == nil && tag.RowsAffected() != 1 {
		return finding.ErrConflict
	}
	return reportDBError(err)
}

func (r *ReportRepo) FinalizeReport(ctx context.Context, id, owner string) error {
	tag, err := Querier(ctx, r.pool).Exec(ctx, `UPDATE morningstar.reports SET state='final',finalized_by=$2,finalized_at=now()
		WHERE id=$1 AND state='draft' AND storage_key IS NOT NULL`, id, owner)
	if err == nil && tag.RowsAffected() != 1 {
		return finding.ErrConflict
	}
	return reportDBError(err)
}
