package persistence

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// LabRepo implements both outbound.LabStore (M17 lifecycle) and
// outbound.LabAuthorizer (live M9/M17 PostgreSQL lab authorization).
type LabRepo struct {
	pool *pgxpool.Pool
}

// NewLabRepo constructs a LabRepo backed by pool.
func NewLabRepo(pool *pgxpool.Pool) *LabRepo {
	return &LabRepo{pool: pool}
}

// Labs returns the M17 lab store and authorizer backed by d's pool.
func (d *DB) Labs() *LabRepo { return NewLabRepo(d.pool) }

var (
	_ outbound.LabStore      = (*LabRepo)(nil)
	_ outbound.LabAuthorizer = (*LabRepo)(nil)
)

func (r *LabRepo) InsertLabRegistration(ctx context.Context, reg outbound.LabRegistrationRecord, ranges []outbound.LabRangeRecord) error {
	q := Querier(ctx, r.pool)
	var created time.Time
	if err := q.QueryRow(ctx, `
		INSERT INTO morningstar.lab_registrations
			(id, program_id, assessment_id, target_id, kind, ports_canonical, ports_required,
			 scope_version_id, attestation_text_version, registered_by, reauth_grant_id, expires_at, status)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8, $9, $10, $11, $12, 'active')
		RETURNING created_at
	`, reg.ID, reg.ProgramID, reg.AssessmentID, reg.TargetID, reg.Kind, reg.PortsCanonical, reg.PortsRequired,
		reg.ScopeVersionID, reg.AttestationTextVersion, reg.RegisteredBy, reg.ReauthGrantID, reg.ExpiresAt.UTC()).Scan(&created); err != nil {
		return fmt.Errorf("insert lab_registration: %w", err)
	}
	for _, rg := range ranges {
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.lab_registration_ranges
				(id, lab_registration_id, range_cidr, ports_canonical)
			VALUES ($1, $2, $3::cidr, NULLIF($4, ''))
		`, rg.ID, rg.LabRegistrationID, rg.RangeCIDR.Masked().String(), rg.PortsCanonical); err != nil {
			return fmt.Errorf("insert lab_registration_range: %w", err)
		}
	}
	_, err := NewValidationRepo(r.pool).InvalidateValidationsForAssessment(ctx, reg.AssessmentID, "lab_change", created)
	return err
}

func (r *LabRepo) RevokeLabRegistration(ctx context.Context, labID, revokedBy, reason string, now time.Time) (string, string, error) {
	q := Querier(ctx, r.pool)
	var assessmentID, programID string
	err := q.QueryRow(ctx, `
		WITH revoked AS (
			UPDATE morningstar.lab_registrations
			SET status = 'revoked', revoked_at = $2, revoked_by = $3, revoke_reason = $4
			WHERE id = $1 AND status = 'active'
			RETURNING assessment_id, program_id
		), invalidated AS (
			UPDATE morningstar.target_validations AS v
			SET status = 'stale', invalidated_at = $2, invalidation_reason = 'lab_change'
			FROM revoked AS r
			WHERE v.assessment_id = r.assessment_id AND v.status = 'current'
		)
		SELECT assessment_id::text, program_id::text FROM revoked
	`, labID, now.UTC(), revokedBy, reason).Scan(&assessmentID, &programID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", outbound.ErrLabNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("revoke lab_registration: %w", err)
	}
	return assessmentID, programID, nil
}

func (r *LabRepo) ExpireDueLabs(ctx context.Context, now time.Time) ([]outbound.ExpiredLabRecord, error) {
	q := Querier(ctx, r.pool)
	rows, err := q.Query(ctx, `
		WITH expired AS (
			UPDATE morningstar.lab_registrations
			SET status = 'expired'
			WHERE status = 'active' AND expires_at <= $1
			RETURNING id, program_id, assessment_id
		), invalidated AS (
			UPDATE morningstar.target_validations AS v
			SET status = 'stale', invalidated_at = $1, invalidation_reason = 'lab_change'
			WHERE v.status = 'current' AND EXISTS (
				SELECT 1 FROM expired AS e WHERE e.assessment_id = v.assessment_id
			)
		)
		SELECT id::text, program_id::text, assessment_id::text FROM expired
	`, now.UTC())
	if err != nil {
		return nil, fmt.Errorf("expire lab_registrations: %w", err)
	}
	defer rows.Close()
	var out []outbound.ExpiredLabRecord
	for rows.Next() {
		var rec outbound.ExpiredLabRecord
		if err := rows.Scan(&rec.LabID, &rec.ProgramID, &rec.AssessmentID); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// InvalidateJobsForAssessment requests stop on all queued or running jobs of
// assessmentID so active workers and reapers terminate them within G-revoke.
func (r *LabRepo) InvalidateJobsForAssessment(ctx context.Context, assessmentID, reason string, now time.Time) (int, error) {
	q := Querier(ctx, r.pool)
	tag, err := q.Exec(ctx, `
		UPDATE morningstar.jobs
		SET control_state = 'stop_requested',
		    control_reason = $2,
		    control_requested_at = $3,
		    updated_at = $3
		WHERE assessment_id = $1
		  AND state IN ('queued', 'running')
		  AND control_state = 'none'
	`, assessmentID, reason, now.UTC())
	if err != nil {
		return 0, fmt.Errorf("invalidate jobs for assessment: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// ListAssessmentsNeedingLabInvalidation includes pending lab stop requests so
// post-commit egress notifications can be replayed before their jobs terminate.
func (r *LabRepo) ListAssessmentsNeedingLabInvalidation(ctx context.Context) ([]string, error) {
	q := Querier(ctx, r.pool)
	rows, err := q.Query(ctx, `
		SELECT DISTINCT j.assessment_id::text
		FROM morningstar.jobs j
		WHERE j.state IN ('queued', 'running')
		  AND (
			(j.control_state = 'stop_requested' AND j.control_reason IN ('lab_revoked', 'lab_expired', 'lab_inactive_reconciled'))
			OR (j.control_state = 'none'
				AND EXISTS (
					SELECT 1 FROM morningstar.lab_registrations lr
					WHERE lr.assessment_id = j.assessment_id AND lr.status IN ('revoked', 'expired')
				)
				AND NOT EXISTS (
					SELECT 1 FROM morningstar.lab_registrations lr
					WHERE lr.assessment_id = j.assessment_id AND lr.status = 'active'
				)
			)
		  )
	`)
	if err != nil {
		return nil, fmt.Errorf("list assessments needing lab invalidation: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// AuthorizeInitialTarget queries live active, non-revoked, non-expired M17 lab
// registrations in PostgreSQL bound to (ProgramID, AssessmentID) and returns
// the matching LabGrant if and only if the target and range match D-32/D-47.
func (r *LabRepo) AuthorizeInitialTarget(ctx context.Context, req outbound.LabCheckRequest) (outbound.LabGrant, bool, error) {
	if r == nil || r.pool == nil || req.ProgramID == "" || req.AssessmentID == "" || !req.Addr.IsValid() {
		return outbound.LabGrant{}, false, outbound.ErrLabAuthorityUnavailable
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	q := Querier(ctx, r.pool)
	rows, err := q.Query(ctx, `
		SELECT
			lr.id::text,
			lr.program_id::text,
			lr.assessment_id::text,
			lr.kind,
			t.canonical_value,
			lrr.range_cidr::text,
			COALESCE(lrr.ports_canonical, lr.ports_canonical, ''),
			lr.expires_at,
			lr.revoked_at
		FROM morningstar.lab_registrations lr
		JOIN morningstar.lab_registration_ranges lrr ON lrr.lab_registration_id = lr.id
		JOIN morningstar.targets t ON t.id = lr.target_id
		WHERE lr.program_id = $1
		  AND lr.assessment_id = $2
		  AND lr.status = 'active'
		  AND lr.revoked_at IS NULL
		  AND lr.expires_at > $3
	`, req.ProgramID, req.AssessmentID, now.UTC())
	if err != nil {
		return outbound.LabGrant{}, false, fmt.Errorf("query active lab_registrations: %w", err)
	}
	defer rows.Close()

	addr := req.Addr.Unmap()
	for rows.Next() {
		var (
			id, progID, assessID, dbKind, targetCanonical, rangeText, portsText string
			expiresAt                                                           time.Time
			revokedAt                                                           *time.Time
		)
		if err := rows.Scan(&id, &progID, &assessID, &dbKind, &targetCanonical, &rangeText, &portsText, &expiresAt, &revokedAt); err != nil {
			return outbound.LabGrant{}, false, err
		}
		pfx, err := netip.ParsePrefix(rangeText)
		if err != nil {
			continue
		}
		pfx = pfx.Masked()
		if !pfx.Contains(addr) {
			continue
		}
		kind := mapDBLabKind(dbKind)
		if !req.WasLiteralIP {
			// A public/non-lab hostname resolving into an IP/CIDR lab range never inherits it.
			if kind != outbound.LabKindHostname || targetCanonical != req.CanonicalHost {
				continue
			}
		}
		ports, err := parseCanonicalPorts(portsText)
		if err != nil {
			continue
		}
		return outbound.LabGrant{
			ID:             id,
			ProgramID:      progID,
			AssessmentID:   assessID,
			Kind:           kind,
			Hostname:       targetCanonical,
			PermittedRange: pfx,
			AllowedPorts:   ports,
			ExpiresAt:      expiresAt,
			RevokedAt:      revokedAt,
		}, true, nil
	}
	if err := rows.Err(); err != nil {
		return outbound.LabGrant{}, false, err
	}
	return outbound.LabGrant{}, false, nil
}

func mapDBLabKind(dbKind string) outbound.LabKind {
	switch dbKind {
	case "address":
		return outbound.LabKindIP
	case "cidr":
		return outbound.LabKindCIDR
	case "hostname":
		return outbound.LabKindHostname
	default:
		return ""
	}
}

func parseCanonicalPorts(s string) ([]uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]uint16, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		out = append(out, uint16(n))
	}
	return out, nil
}
