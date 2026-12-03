package persistence

import (
	"context"
	"errors"
	"net/netip"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// AI persists provider metadata and the authority for AI jobs.
type AI struct {
	pool *pgxpool.Pool
	sink outbound.AuditSink
}

func NewAI(pool *pgxpool.Pool, sink outbound.AuditSink) *AI { return &AI{pool: pool, sink: sink} }
func (d *DB) AI(sink outbound.AuditSink) *AI                { return NewAI(d.pool, sink) }

var (
	_ outbound.AIExecutionStore = (*AI)(nil)
	_ outbound.AIAdminStore     = (*AI)(nil)
)

func (r *AI) InAIConfigTx(ctx context.Context, fn func(context.Context) error) error {
	if inTx(ctx) {
		return outbound.ErrAIProviderDenied
	}
	return NewTransactor(r.pool).InTx(ctx, fn)
}

func (r *AI) AddAIProvider(ctx context.Context, cfg outbound.AIProviderConfig, ownerID, label string) error {
	if !inTx(ctx) {
		return outbound.ErrAIProviderDenied
	}
	q := Querier(ctx, r.pool)
	if cfg.CredentialRef != "" {
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.credential_refs (id,owner_kind,label,secret_service_key,created_by)
			VALUES ($1,'ai_provider',$2,'ms/ai_provider/' || $1::uuid::text,$3)
		`, cfg.CredentialRef, label, ownerID); err != nil {
			return wrap("insert provider credential reference", err)
		}
	}
	declaredLocality := "remote"
	if cfg.Adapter == "loopback" {
		declaredLocality = "loopback"
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.ai_providers
			(id,name,adapter_kind,endpoint_url,model_name,declared_locality,effective_locality,cloud_forwarding_check,credential_ref_id,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,CASE WHEN $7='loopback' THEN 'off' ELSE 'unverified' END,NULLIF($8,'')::uuid,$9)
	`, cfg.ID, label, cfg.Adapter, cfg.Endpoint, cfg.Model, declaredLocality, cfg.Locality, cfg.CredentialRef, ownerID); err != nil {
		return wrap("insert disabled provider", err)
	}
	// A configured pin is recorded independently of runtime provider checks.
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.integration_checks (id,subject_kind,subject_id,result,detail)
		VALUES (uuidv7(),'ai_provider',$1,'pass',jsonb_build_object(
			'kind','configured_endpoint_binding','pinnedAddress',$2::text,'endpoint',$3::text))
	`, cfg.ID, cfg.Address.String(), cfg.Endpoint); err != nil {
		return wrap("insert provider endpoint binding", err)
	}
	return nil
}

const aiProviderFields = `
	p.id::text, p.adapter_kind, p.endpoint_url, COALESCE(p.model_name,''), p.effective_locality,
	COALESCE(c.id::text,''), p.version, pin.detail->>'pinnedAddress'`

const aiProviderJoins = `
	JOIN LATERAL (
		SELECT detail FROM morningstar.integration_checks
		WHERE subject_kind='ai_provider' AND subject_id=p.id AND result='pass'
		  AND detail->>'kind'='configured_endpoint_binding' AND detail->>'endpoint'=p.endpoint_url
		ORDER BY checked_at DESC, id DESC LIMIT 1
	) pin ON true
	LEFT JOIN morningstar.credential_refs c ON c.id=p.credential_ref_id AND c.deleted_at IS NULL
		AND c.owner_kind='ai_provider' AND c.created_by=p.created_by
		AND c.secret_service_key='ms/ai_provider/' || c.id::text `

func (r *AI) AIProviderForProgramOwner(ctx context.Context, ownerID, programID, providerID string) (outbound.AIProviderConfig, error) {
	row := Querier(ctx, r.pool).QueryRow(ctx, `SELECT `+aiProviderFields+`
		FROM morningstar.ai_providers p `+aiProviderJoins+`
		JOIN morningstar.programs pr ON pr.id=$2 AND pr.owner_user_id=$1 AND pr.status='active'
		WHERE p.id=$3 AND p.created_by=$1 AND (p.credential_ref_id IS NULL OR c.id IS NOT NULL)
	`, ownerID, programID, providerID)
	return scanAIProvider(row)
}

func scanAIProvider(row pgx.Row) (outbound.AIProviderConfig, error) {
	var cfg outbound.AIProviderConfig
	var address string
	err := row.Scan(&cfg.ID, &cfg.Adapter, &cfg.Endpoint, &cfg.Model, &cfg.Locality, &cfg.CredentialRef, &cfg.Version, &address)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.AIProviderConfig{}, outbound.ErrAIProviderDenied
	}
	if err != nil {
		return outbound.AIProviderConfig{}, wrap("read configured provider", err)
	}
	cfg.Address, err = netip.ParseAddr(address)
	if err != nil {
		return outbound.AIProviderConfig{}, outbound.ErrAIProviderDenied
	}
	return cfg, nil
}

func (r *AI) SetAIProviderConsent(ctx context.Context, ownerID, programID string, cfg outbound.AIProviderConfig, disclosure [32]byte, grantID string) error {
	if !inTx(ctx) {
		return outbound.ErrAIProviderDenied
	}
	q := Querier(ctx, r.pool)
	tag, err := q.Exec(ctx, `
		UPDATE morningstar.ai_providers p SET enabled=true, version=p.version+1, updated_at=now()
		FROM morningstar.programs pr
		WHERE p.id=$1 AND p.created_by=$2 AND p.version=$3 AND pr.id=$4 AND pr.owner_user_id=$2 AND pr.status='active'
	`, cfg.ID, ownerID, cfg.Version, programID)
	if err != nil {
		return wrap("enable configured provider", err)
	}
	if tag.RowsAffected() != 1 {
		return outbound.ErrAIProviderDenied
	}
	_, err = q.Exec(ctx, `
		INSERT INTO morningstar.program_provider_enablements
			(program_id,provider_id,enabled_by,disclosure_hash,reauth_grant_id)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (program_id,provider_id) DO UPDATE SET enabled_by=EXCLUDED.enabled_by,
			enabled_at=now(), disclosure_hash=EXCLUDED.disclosure_hash,
			reauth_grant_id=EXCLUDED.reauth_grant_id, revoked_at=NULL
	`, programID, cfg.ID, ownerID, disclosure[:], grantID)
	if err != nil {
		return wrap("record program provider consent", err)
	}
	return nil
}

func (r *AI) RevokeAIProviderConsent(ctx context.Context, ownerID, programID, providerID string) error {
	tag, err := Querier(ctx, r.pool).Exec(ctx, `
		UPDATE morningstar.program_provider_enablements e SET revoked_at=now()
		FROM morningstar.programs p
		WHERE p.id=e.program_id AND p.id=$2 AND p.owner_user_id=$1 AND e.provider_id=$3 AND e.revoked_at IS NULL
	`, ownerID, programID, providerID)
	if err != nil {
		return wrap("revoke program provider consent", err)
	}
	if tag.RowsAffected() != 1 {
		return outbound.ErrAIProviderDenied
	}
	return nil
}

func (r *AI) LoadAIGrant(ctx context.Context, attempt outbound.AIAttempt) (outbound.AIGrant, error) {
	return r.loadGrant(ctx, attempt, false)
}

func (r *AI) loadGrant(ctx context.Context, attempt outbound.AIAttempt, lockJob bool) (outbound.AIGrant, error) {
	if attempt.RecoveryGeneration == 0 || attempt.RecoveryGeneration > uint64(^uint64(0)>>1) {
		return outbound.AIGrant{}, outbound.ErrAIProviderDenied
	}
	query := `SELECT ` + aiProviderFields + `, j.program_id::text, j.assessment_id::text,
		a.detail->>'proposalKind', consent.disclosure_hash,
		(SELECT count(*) FROM morningstar.assets WHERE program_id=j.program_id),
		(SELECT count(*) FROM morningstar.observations WHERE program_id=j.program_id AND payload->>'assessment_id'=j.assessment_id::text)
		FROM morningstar.jobs j
		JOIN morningstar.programs pr ON pr.id=j.program_id AND pr.status='active'
		JOIN morningstar.assessments assessment ON assessment.id=j.assessment_id AND assessment.program_id=j.program_id
		JOIN morningstar.scope_versions sv ON sv.id=j.scope_version_id AND sv.program_id=j.program_id AND sv.superseded_at IS NULL
		JOIN morningstar.target_validations v ON v.id=j.validation_id AND v.assessment_id=j.assessment_id
			AND v.program_id=j.program_id AND v.scope_version_id=j.scope_version_id
			AND v.status='current' AND v.expires_at > clock_timestamp()
		JOIN morningstar.audit_events a ON a.job_id=j.id AND a.program_id=j.program_id AND a.assessment_id=j.assessment_id
			AND a.action='ai.task_requested' AND a.outcome='success' AND a.actor_user_id=pr.owner_user_id AND a.entity_type='ai_provider'
		JOIN morningstar.policy_decisions d ON d.id=a.decision_id AND d.program_id=j.program_id
			AND d.assessment_id=j.assessment_id AND d.point='E1' AND d.outcome='allow' AND d.scope_version_id=j.scope_version_id
			AND d.validation_id=j.validation_id AND d.policy_snapshot_hash=v.policy_snapshot_hash
		JOIN morningstar.ai_providers p ON p.id=a.entity_id AND p.enabled
		JOIN morningstar.program_provider_enablements consent ON consent.program_id=j.program_id AND consent.provider_id=p.id AND consent.revoked_at IS NULL
		` + aiProviderJoins + `
		WHERE j.id=$1 AND j.job_kind='ai_task' AND j.risk_class='ai' AND j.state='running' AND j.control_state='none'
		  AND j.lease_owner=$2 AND j.claim_epoch=$3 AND j.lease_expires_at>clock_timestamp()
		  AND assessment.status='running' AND assessment.control_state='none'
		  AND (p.credential_ref_id IS NULL OR c.id IS NOT NULL)
		  AND (SELECT count(*) FROM morningstar.audit_events ae WHERE ae.job_id=j.id AND ae.action='ai.task_requested' AND ae.outcome='success')=1
		  AND EXISTS (SELECT 1 FROM morningstar.recovery_state WHERE singleton AND state='normal' AND generation=$4)
	`
	if lockJob {
		query += " FOR UPDATE OF j"
	}
	var g outbound.AIGrant
	var address string
	var digest []byte
	p := &g.Provider
	err := Querier(ctx, r.pool).QueryRow(ctx, query, attempt.JobID, attempt.Worker, attempt.ClaimEpoch, int64(attempt.RecoveryGeneration)).
		Scan(&p.ID, &p.Adapter, &p.Endpoint, &p.Model, &p.Locality, &p.CredentialRef, &p.Version, &address,
			&g.ProgramID, &g.AssessmentID, &g.Kind, &digest, &g.Assets, &g.Observations)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.AIGrant{}, outbound.ErrAIProviderDenied
	}
	if err != nil {
		return outbound.AIGrant{}, wrap("read AI job authority", err)
	}
	p.Address, err = netip.ParseAddr(address)
	if err != nil || len(digest) != len(g.Disclosure) {
		return outbound.AIGrant{}, outbound.ErrAIProviderDenied
	}
	copy(g.Disclosure[:], digest)
	return g, nil
}

func sameAIGrant(a, b outbound.AIGrant) bool {
	return a.Provider == b.Provider && a.ProgramID == b.ProgramID && a.AssessmentID == b.AssessmentID &&
		a.Kind == b.Kind && a.Disclosure == b.Disclosure
}

func (r *AI) RecordAITransmission(ctx context.Context, attempt outbound.AIAttempt, expected outbound.AIGrant, tr outbound.AITransmission, ev audit.Event) error {
	if inTx(ctx) || r.sink == nil {
		return outbound.ErrAuditNotRecorded
	}
	return NewTransactor(r.pool).InTx(ctx, func(txCtx context.Context) error {
		grant, err := r.loadGrant(txCtx, attempt, true)
		if err != nil {
			return err
		}
		if grant != expected || tr.Locality != grant.Provider.Locality {
			return outbound.ErrAIProviderDenied
		}
		q := Querier(txCtx, r.pool)
		var exists bool
		if err := q.QueryRow(txCtx, `
			SELECT EXISTS (
				SELECT 1 FROM morningstar.ai_transmissions t JOIN morningstar.audit_events a ON a.id=t.audit_event_id
				WHERE t.job_id=$1 AND a.detail->>'claimEpoch'=$2::integer::text
			)
		`, attempt.JobID, attempt.ClaimEpoch).Scan(&exists); err != nil {
			return wrap("check AI transmission replay", err)
		}
		if exists {
			return outbound.ErrAIProviderDenied
		}
		if err := r.sink.Require(txCtx, ev); err != nil {
			return err
		}
		if _, err := q.Exec(txCtx, `
			INSERT INTO morningstar.ai_transmissions (id,provider_id,program_id,job_id,locality_at_connect,bytes_sent,content_digest,audit_event_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		`, tr.ID, grant.Provider.ID, grant.ProgramID, attempt.JobID, tr.Locality, tr.Bytes, tr.Digest[:], ev.ID()); err != nil {
			return wrap("record AI transmission metadata", err)
		}
		return nil
	})
}

func (r *AI) SaveAIProposal(ctx context.Context, attempt outbound.AIAttempt, expected outbound.AIGrant, p outbound.AIProposal) error {
	return NewTransactor(r.pool).InTx(ctx, func(txCtx context.Context) error {
		grant, err := r.loadGrant(txCtx, attempt, true)
		if err != nil {
			return err
		}
		if !sameAIGrant(grant, expected) || p.ProviderID != grant.Provider.ID || p.ProgramID != grant.ProgramID ||
			p.AssessmentID != grant.AssessmentID || p.JobID != attempt.JobID || p.Origin != "ai" || p.Kind != grant.Kind {
			return outbound.ErrAIProviderDenied
		}
		tag, err := Querier(txCtx, r.pool).Exec(txCtx, `
			INSERT INTO morningstar.ai_outputs (id,program_id,assessment_id,job_id,kind,body,origin)
			SELECT $1,$2,$3,$4,$5,$6,'ai'
			WHERE EXISTS (
				SELECT 1 FROM morningstar.ai_transmissions t JOIN morningstar.audit_events a ON a.id=t.audit_event_id
				WHERE t.job_id=$4 AND t.provider_id=$7 AND a.detail->>'claimEpoch'=$8::integer::text
			)
		`, p.ID, p.ProgramID, p.AssessmentID, p.JobID, p.Kind, p.Body, p.ProviderID, attempt.ClaimEpoch)
		if err != nil {
			return wrap("save AI proposal", err)
		}
		if tag.RowsAffected() != 1 {
			return outbound.ErrAIProviderDenied
		}
		return nil
	})
}
