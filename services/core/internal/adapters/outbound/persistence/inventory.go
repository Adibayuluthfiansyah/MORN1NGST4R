package persistence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// InventoryRepo implements outbound.InventoryStore over the M20 PostgreSQL
// schema (migration 00024_asset_intelligence.sql: assets, services, endpoints,
// endpoint_parameters, asset_relationships, observations, and targets promotion
// link).
type InventoryRepo struct {
	pool *pgxpool.Pool
}

// NewInventoryRepo returns the M20 PostgreSQL inventory adapter.
func NewInventoryRepo(pool *pgxpool.Pool) *InventoryRepo { return &InventoryRepo{pool: pool} }

// Inventory returns the inventory adapter for this process role.
func (d *DB) Inventory() *InventoryRepo { return NewInventoryRepo(d.pool) }

var _ outbound.InventoryStore = (*InventoryRepo)(nil)

type observationPayloadEnvelope struct {
	AssessmentID string         `json:"assessment_id,omitempty"`
	AssetKind    string         `json:"asset_kind,omitempty"`
	CanonicalKey string         `json:"canonical_key,omitempty"`
	RawOrigin    string         `json:"raw_origin,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
}

// UpsertAssetAndAppendObservation upserts the canonical host asset (plus
// optional service/endpoint projection rows) and appends an immutable
// observation row in morningstar.observations (D-76).
func (r *InventoryRepo) UpsertAssetAndAppendObservation(ctx context.Context, asset outbound.AssetRecord, obs outbound.AssetObservationRecord) (outbound.AssetRecord, error) {
	var stored outbound.AssetRecord
	err := NewTransactor(r.pool).InTx(ctx, func(txCtx context.Context) error {
		var err error
		stored, err = r.writeObservation(txCtx, asset, obs)
		return err
	})
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	return stored, nil
}

func (r *InventoryRepo) writeObservation(ctx context.Context, asset outbound.AssetRecord, obs outbound.AssetObservationRecord) (outbound.AssetRecord, error) {
	progID, err := uuidOf(asset.ProgramID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	assetID, err := uuidOf(asset.ID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	obsID, err := uuidOf(obs.ID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	dbKind, dbCanon, svcPort, isHTTP, epPath, err := normalizeAssetTarget(asset.Kind, asset.CanonicalKey)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	dbOrigin, toolKey := normalizeDBOrigin(obs.Origin, obs.JobID)
	observationKind := "seen"
	var parameterName, parameterLocation string
	switch asset.Kind {
	case outbound.AssetTechnology:
		name, _ := obs.Metadata["name"].(string)
		if strings.TrimSpace(name) == "" {
			return outbound.AssetRecord{}, errors.New("technology observation requires a name")
		}
		observationKind = "technology"
	case outbound.AssetParameter:
		parameterName, _ = obs.Metadata["name"].(string)
		parameterLocation, _ = obs.Metadata["location"].(string)
		if strings.TrimSpace(parameterName) == "" {
			return outbound.AssetRecord{}, errors.New("parameter observation requires a name")
		}
		switch parameterLocation {
		case "query", "body", "header", "cookie", "path":
		default:
			return outbound.AssetRecord{}, errors.New("parameter observation requires a valid location")
		}
	}

	evUUID, err := uuidOrNull(obs.EvidenceID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	jobUUID, err := uuidOrNull(obs.JobID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	attUUID, err := uuidOrNull(obs.AttemptID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	scopeUUID, err := uuidOrNull(obs.ScopeVersionID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}

	env := observationPayloadEnvelope{
		AssessmentID: asset.AssessmentID,
		AssetKind:    string(asset.Kind),
		CanonicalKey: asset.CanonicalKey,
		RawOrigin:    obs.Origin,
		Metadata:     obs.Metadata,
	}
	payloadBytes, err := json.Marshal(env)
	if err != nil {
		return outbound.AssetRecord{}, err
	}

	var storedID string
	var firstSeen, lastSeen time.Time
	var scopeDecision string

	q := Querier(ctx, r.pool)
	err = q.QueryRow(ctx, `
		INSERT INTO morningstar.assets (id, program_id, kind, canonical_value, scope_decision, first_seen_at, last_seen_at, first_origin)
		VALUES ($1, $2, $3, $4, 'unevaluated', $5, $6, $7)
		ON CONFLICT (program_id, kind, canonical_value) DO UPDATE
		SET last_seen_at = GREATEST(morningstar.assets.last_seen_at, EXCLUDED.last_seen_at)
		RETURNING id::text, first_seen_at, last_seen_at, scope_decision
	`, assetID, progID, dbKind, dbCanon, asset.FirstObservedAt.UTC(), asset.LastObservedAt.UTC(), dbOrigin).
		Scan(&storedID, &firstSeen, &lastSeen, &scopeDecision)
	if err != nil {
		return outbound.AssetRecord{}, wrap("upsert asset", err)
	}
	storedUUID, err := uuidOf(storedID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}

	// Populate normalized service and endpoint projections when applicable.
	var endpointID pgtype.UUID
	if svcPort > 0 {
		var svcID string
		if err := q.QueryRow(ctx, `
			INSERT INTO morningstar.services (id, program_id, asset_id, transport, port, is_http, first_seen_at, last_seen_at)
			VALUES ($1, $2, $3, 'tcp', $4, $5, $6, $7)
			ON CONFLICT (asset_id, transport, port) DO UPDATE
			SET is_http = morningstar.services.is_http OR EXCLUDED.is_http,
			    last_seen_at = GREATEST(morningstar.services.last_seen_at, EXCLUDED.last_seen_at)
			RETURNING id::text
		`, toUUID(ids.New()), progID, storedUUID, svcPort, isHTTP, asset.FirstObservedAt.UTC(), asset.LastObservedAt.UTC()).Scan(&svcID); err != nil {
			return outbound.AssetRecord{}, wrap("upsert service", err)
		}
		if epPath != "" {
			if err := q.QueryRow(ctx, `
				INSERT INTO morningstar.endpoints (id, program_id, service_id, method, path_canonical, first_seen_at, last_seen_at)
				VALUES ($1, $2, $3, 'GET', $4, $5, $6)
				ON CONFLICT (service_id, method, path_canonical) DO UPDATE
				SET last_seen_at = GREATEST(morningstar.endpoints.last_seen_at, EXCLUDED.last_seen_at)
				RETURNING id
			`, toUUID(ids.New()), progID, toUUID(svcID), epPath, asset.FirstObservedAt.UTC(), asset.LastObservedAt.UTC()).Scan(&endpointID); err != nil {
				return outbound.AssetRecord{}, wrap("upsert endpoint", err)
			}
		}
	}

	subjectType, subjectAssetID := "asset", storedUUID
	var subjectEndpointID pgtype.UUID
	if asset.Kind == outbound.AssetParameter {
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.endpoint_parameters (id, program_id, endpoint_id, name, location, first_seen_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (endpoint_id, location, name) DO NOTHING
		`, toUUID(ids.New()), progID, endpointID, parameterName, parameterLocation, obs.ObservedAt.UTC()); err != nil {
			return outbound.AssetRecord{}, wrap("record endpoint parameter", err)
		}
		subjectType, subjectAssetID, subjectEndpointID = "endpoint", pgtype.UUID{}, endpointID
	}

	var toolKeyPtr *string
	if toolKey != "" {
		toolKeyPtr = &toolKey
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO morningstar.observations (
			id, program_id, subject_type, asset_id, endpoint_id, observation_kind, payload,
			origin, tool_key, job_id, attempt_id, evidence_id, scope_version_id, observed_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13, $14)
	`, obsID, progID, subjectType, subjectAssetID, subjectEndpointID, observationKind, string(payloadBytes), dbOrigin, toolKeyPtr, jobUUID, attUUID, evUUID, scopeUUID, obs.ObservedAt.UTC()); err != nil {
		return outbound.AssetRecord{}, wrap("append asset observation", err)
	}

	out := asset
	out.ID = storedID
	out.FirstObservedAt = firstSeen
	out.LastObservedAt = lastSeen
	if scopeDecision == "in_scope" {
		out.Status = outbound.AssetStatusPromoted
	} else {
		out.Status = outbound.AssetStatusObservation
	}
	return out, nil
}

// GetAsset loads an asset projection together with its latest observation
// metadata and optional promoted-target link.
func (r *InventoryRepo) GetAsset(ctx context.Context, assetID string) (outbound.AssetRecord, error) {
	aid, err := uuidOf(assetID)
	if err != nil {
		return outbound.AssetRecord{}, outbound.ErrAssetNotFound
	}
	var (
		id, programID, dbKind, canon, scopeDecision, firstOrigin string
		firstSeen, lastSeen                                      time.Time
		promotedAt                                               *time.Time
		promotedBy                                               *string
		latestPayload                                            []byte
	)
	err = Querier(ctx, r.pool).QueryRow(ctx, `
		SELECT a.id::text, a.program_id::text, a.kind, a.canonical_value, a.scope_decision,
		       a.first_origin, a.first_seen_at, a.last_seen_at,
		       t.created_at, t.created_by::text,
		       (SELECT o.payload FROM morningstar.observations o WHERE o.asset_id = a.id ORDER BY o.observed_at DESC, o.id DESC LIMIT 1)
		FROM morningstar.assets a
		LEFT JOIN morningstar.targets t ON t.promoted_from_asset_id = a.id
		WHERE a.id = $1
		LIMIT 1
	`, aid).Scan(&id, &programID, &dbKind, &canon, &scopeDecision, &firstOrigin, &firstSeen, &lastSeen, &promotedAt, &promotedBy, &latestPayload)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.AssetRecord{}, outbound.ErrAssetNotFound
	}
	if err != nil {
		return outbound.AssetRecord{}, wrap("get asset", err)
	}

	rec := outbound.AssetRecord{
		ID:              id,
		ProgramID:       programID,
		Kind:            outbound.AssetDomain,
		CanonicalKey:    canon,
		Origin:          firstOrigin,
		Status:          outbound.AssetStatusObservation,
		Metadata:        map[string]any{},
		FirstObservedAt: firstSeen,
		LastObservedAt:  lastSeen,
	}
	if dbKind == "ip" {
		rec.Kind = outbound.AssetAddress
	}
	if len(latestPayload) > 0 {
		var env observationPayloadEnvelope
		if json.Unmarshal(latestPayload, &env) == nil {
			rec.AssessmentID = env.AssessmentID
			if env.AssetKind != "" {
				rec.Kind = outbound.AssetKind(env.AssetKind)
			}
			if env.CanonicalKey != "" {
				rec.CanonicalKey = env.CanonicalKey
			}
			if env.RawOrigin != "" {
				rec.Origin = env.RawOrigin
			}
			if env.Metadata != nil {
				rec.Metadata = env.Metadata
			}
		}
	}
	if scopeDecision == "in_scope" && promotedAt != nil {
		rec.Status = outbound.AssetStatusPromoted
		rec.PromotedAt = promotedAt
		if promotedBy != nil {
			rec.PromotedBy = *promotedBy
		}
	}
	return rec, nil
}

// ListObservations returns the append-only observation history of an asset in
// chronological order (oldest first).
func (r *InventoryRepo) ListObservations(ctx context.Context, assetID string) ([]outbound.AssetObservationRecord, error) {
	aid, err := uuidOf(assetID)
	if err != nil {
		return nil, outbound.ErrAssetNotFound
	}
	rows, err := Querier(ctx, r.pool).Query(ctx, `
		SELECT o.id::text, $1::uuid::text, o.program_id::text, o.origin,
		       COALESCE(o.evidence_id::text, ''), COALESCE(o.job_id::text, ''),
		       COALESCE(o.attempt_id::text, ''), COALESCE(o.scope_version_id::text, ''),
		       o.payload, o.observed_at
		FROM morningstar.observations o
		LEFT JOIN morningstar.endpoints e ON e.id = o.endpoint_id
		LEFT JOIN morningstar.services s ON s.id = e.service_id
		WHERE o.asset_id = $1 OR s.asset_id = $1
		ORDER BY o.observed_at ASC, o.id ASC
	`, aid)
	if err != nil {
		return nil, wrap("list asset observations", err)
	}
	defer rows.Close()

	var out []outbound.AssetObservationRecord
	for rows.Next() {
		var (
			rec     outbound.AssetObservationRecord
			payload []byte
		)
		if err := rows.Scan(
			&rec.ID, &rec.AssetID, &rec.ProgramID, &rec.Origin,
			&rec.EvidenceID, &rec.JobID, &rec.AttemptID, &rec.ScopeVersionID,
			&payload, &rec.ObservedAt,
		); err != nil {
			return nil, wrap("scan asset observation", err)
		}
		rec.Metadata = map[string]any{}
		if len(payload) > 0 {
			var env observationPayloadEnvelope
			if json.Unmarshal(payload, &env) == nil {
				rec.AssessmentID = env.AssessmentID
				if env.RawOrigin != "" {
					rec.Origin = env.RawOrigin
				}
				if env.Metadata != nil {
					rec.Metadata = env.Metadata
				}
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// MarkPromoted updates the asset's scope_decision to 'in_scope' under the
// program's current scope version and inserts the promoted target row linked
// via targets.promoted_from_asset_id (E4, DB-21).
func (r *InventoryRepo) MarkPromoted(ctx context.Context, assetID, scopeVersionID, promotedBy string, at time.Time) (outbound.AssetRecord, error) {
	if !inTx(ctx) {
		return outbound.AssetRecord{}, errors.New("inventory: promotion requires a transaction")
	}
	aid, err := uuidOf(assetID)
	if err != nil {
		return outbound.AssetRecord{}, outbound.ErrAssetNotFound
	}
	userUUID, err := uuidOf(promotedBy)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	q := Querier(ctx, r.pool)

	var programID, dbKind, canon string
	err = q.QueryRow(ctx, `
		SELECT program_id::text, kind, canonical_value
		FROM morningstar.assets
		WHERE id = $1
		FOR UPDATE
	`, aid).Scan(&programID, &dbKind, &canon)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.AssetRecord{}, outbound.ErrAssetNotFound
	}
	if err != nil {
		return outbound.AssetRecord{}, wrap("lock asset for promotion", err)
	}
	progUUID := toUUID(programID)

	var scopeVerID string
	err = q.QueryRow(ctx, `
		SELECT id::text
		FROM morningstar.scope_versions
		WHERE program_id = $1 AND id = $2 AND superseded_at IS NULL
		FOR SHARE
	`, progUUID, scopeVersionID).Scan(&scopeVerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.AssetRecord{}, outbound.ErrPromotionScopeChanged
	}
	if err != nil {
		return outbound.AssetRecord{}, wrap("lock evaluated scope version for promotion", err)
	}

	if _, err := q.Exec(ctx, `
		UPDATE morningstar.assets
		SET scope_decision = 'in_scope', scope_version_id = $2, last_seen_at = GREATEST(last_seen_at, $3)
		WHERE id = $1
	`, aid, toUUID(scopeVerID), at.UTC()); err != nil {
		return outbound.AssetRecord{}, wrap("update promoted asset scope_decision", err)
	}

	targetKind := "hostname"
	if dbKind == "ip" {
		targetKind = "ip"
	}
	var existingTarget pgtype.UUID
	err = q.QueryRow(ctx, `
		SELECT id FROM morningstar.targets
		WHERE program_id = $1 AND kind = $2 AND canonical_value = $3
	`, progUUID, targetKind, canon).Scan(&existingTarget)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := q.Exec(ctx, `
			INSERT INTO morningstar.targets (
				id, program_id, kind, canonical_value, display_value,
				origin, promoted_from_asset_id, status, created_by
			) VALUES ($1, $2, $3, $4, $4, 'promoted_asset', $5, 'registered', $6)
		`, toUUID(ids.New()), progUUID, targetKind, canon, aid, userUUID); err != nil {
			return outbound.AssetRecord{}, wrap("insert promoted target", err)
		}
	} else if err != nil {
		return outbound.AssetRecord{}, wrap("check existing promoted target", err)
	}

	promoted, err := r.GetAsset(ctx, assetID)
	if err != nil {
		return outbound.AssetRecord{}, err
	}
	if promoted.Status != outbound.AssetStatusPromoted {
		return outbound.AssetRecord{}, errors.New("promotion target is not linked to the asset")
	}
	return promoted, nil
}

func normalizeAssetTarget(kind outbound.AssetKind, canonicalKey string) (dbKind, dbCanon string, port int, isHTTP bool, epPath string, err error) {
	key := strings.TrimSpace(canonicalKey)
	if key == "" {
		return "", "", 0, false, "", errors.New("persistence: empty asset canonical key")
	}
	var host string
	switch kind {
	case outbound.AssetDomain, outbound.AssetTechnology:
		host = key
	case outbound.AssetAddress:
		addr, perr := netip.ParseAddr(key)
		if perr != nil {
			return "", "", 0, false, "", fmt.Errorf("persistence: invalid address asset %q", key)
		}
		return "ip", addr.String(), 0, false, "", nil
	case outbound.AssetService:
		h, pStr, serr := net.SplitHostPort(key)
		if serr != nil {
			return "", "", 0, false, "", fmt.Errorf("persistence: invalid service asset %q", key)
		}
		p, perr := strconv.Atoi(pStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", 0, false, "", fmt.Errorf("persistence: invalid service port %q", pStr)
		}
		host, port = h, p
	case outbound.AssetHTTPService, outbound.AssetEndpoint, outbound.AssetParameter:
		u, uerr := url.Parse(key)
		if uerr != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "", "", 0, false, "", fmt.Errorf("persistence: invalid endpoint URL %q", key)
		}
		host = u.Hostname()
		isHTTP = true
		if u.Port() != "" {
			p, perr := strconv.Atoi(u.Port())
			if perr != nil || p < 1 || p > 65535 {
				return "", "", 0, false, "", fmt.Errorf("persistence: invalid endpoint port %q", u.Port())
			}
			port = p
		} else if u.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
		epPath = u.EscapedPath()
		if epPath == "" {
			epPath = "/"
		}
	default:
		return "", "", 0, false, "", errors.New("persistence: unsupported asset kind")
	}

	if addr, perr := netip.ParseAddr(host); perr == nil {
		return "ip", addr.String(), port, isHTTP, epPath, nil
	}
	return "domain", strings.ToLower(host), port, isHTTP, epPath, nil
}

func normalizeDBOrigin(rawOrigin, jobID string) (dbOrigin, toolKey string) {
	lower := strings.ToLower(strings.TrimSpace(rawOrigin))
	if strings.HasPrefix(lower, "tool:") {
		toolKey = strings.TrimPrefix(lower, "tool:")
	}
	if jobID != "" && (lower == "observed" || strings.HasPrefix(lower, "tool:")) {
		return "observed", toolKey
	}
	if lower == "ai" || lower == "ai_inferred" || strings.HasPrefix(lower, "ai:") {
		return "ai_inferred", toolKey
	}
	return "human_entered", toolKey
}

func (r *InventoryRepo) CheckSubdomainImportScope(ctx context.Context, userID, programID, assessmentID, root string) error {
	if !inTx(ctx) {
		return outbound.ErrSubdomainImportDenied
	}
	var allowed bool
	err := Querier(ctx, r.pool).QueryRow(ctx, `
		SELECT true
		FROM morningstar.assessment_targets at
		JOIN morningstar.assessments a ON a.id = at.assessment_id AND a.program_id = at.program_id
		JOIN morningstar.programs p ON p.id = at.program_id
		JOIN morningstar.targets t ON t.id = at.target_id AND t.program_id = at.program_id
		WHERE p.owner_user_id = $1 AND p.id = $2 AND a.id = $3 AND t.canonical_value = $4
		  AND p.status = 'active' AND a.status NOT IN ('completed', 'cancelled')
		  AND at.removed_at IS NULL AND t.status = 'registered' AND t.kind = 'hostname'
		FOR SHARE OF at, a, p, t
	`, userID, programID, assessmentID, root).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.ErrSubdomainImportDenied
	}
	return err
}
