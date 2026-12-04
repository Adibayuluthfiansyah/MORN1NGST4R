package db_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/unavailable"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/inventory"
	appscope "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

type memInventoryStore struct {
	mu    sync.Mutex
	byID  map[string]outbound.AssetRecord
	byKey map[string]string
	obs   map[string][]outbound.AssetObservationRecord
}

func newMemInventoryStore() *memInventoryStore {
	return &memInventoryStore{
		byID:  map[string]outbound.AssetRecord{},
		byKey: map[string]string{},
		obs:   map[string][]outbound.AssetObservationRecord{},
	}
}

func (m *memInventoryStore) UpsertAssetAndAppendObservation(_ context.Context, asset outbound.AssetRecord, obs outbound.AssetObservationRecord) (outbound.AssetRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := asset.ProgramID + "|" + string(asset.Kind) + "|" + asset.CanonicalKey
	if existingID, ok := m.byKey[k]; ok {
		cur := m.byID[existingID]
		cur.LastObservedAt = asset.LastObservedAt
		m.byID[existingID] = cur
		obs.AssetID = existingID
		m.obs[existingID] = append(m.obs[existingID], obs)
		return cur, nil
	}
	m.byKey[k] = asset.ID
	m.byID[asset.ID] = asset
	m.obs[asset.ID] = append(m.obs[asset.ID], obs)
	return asset, nil
}

func (m *memInventoryStore) GetAsset(_ context.Context, id string) (outbound.AssetRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.byID[id]
	if !ok {
		return outbound.AssetRecord{}, outbound.ErrAssetNotFound
	}
	return a, nil
}

func (m *memInventoryStore) ListObservations(_ context.Context, id string) ([]outbound.AssetObservationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]outbound.AssetObservationRecord(nil), m.obs[id]...), nil
}

func (m *memInventoryStore) MarkPromoted(_ context.Context, id, _ string, by string, at time.Time) (outbound.AssetRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.byID[id]
	if !ok {
		return outbound.AssetRecord{}, outbound.ErrAssetNotFound
	}
	a.Status = outbound.AssetStatusPromoted
	a.PromotedAt = &at
	a.PromotedBy = by
	m.byID[id] = a
	return a, nil
}

type stubPrincipal struct {
	uid string
	act actor.Actor
}

func (p stubPrincipal) UserID() string        { return p.uid }
func (p stubPrincipal) SessionID() string     { return "00000000-0000-4000-8000-000000000001" }
func (p stubPrincipal) Actor() actor.Actor    { return p.act }
func (p stubPrincipal) ValidCSRF(string) bool { return true }

type inventoryFixtureTx struct{}

func (inventoryFixtureTx) InTx(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

type memAuditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *memAuditSink) Require(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	a.events = append(a.events, e)
	a.mu.Unlock()
	return nil
}
func (a *memAuditSink) Record(ctx context.Context, e audit.Event) error { return a.Require(ctx, e) }
func (a *memAuditSink) Gate(context.Context) error                      { return nil }

type stubScopeInputs struct{ in outbound.ScopeInput }

func (s stubScopeInputs) Load(context.Context, outbound.JobRecord) (outbound.ScopeInput, error) {
	return s.in, nil
}

type stubDecisions struct{}

func (stubDecisions) Insert(context.Context, outbound.PolicyDecision) error { return nil }

type m20StaticOwn struct{}

func (m20StaticOwn) Snapshot(context.Context) (outbound.OwnEndpointSnapshot, error) {
	return outbound.OwnEndpointSnapshot{Complete: true, Endpoints: []outbound.OwnEndpoint{{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, Label: "api"}}}, nil
}

type fakeResolver struct{ m map[string][]netip.Addr }

func (r fakeResolver) LookupNetIP(_ context.Context, host string) ([]netip.Addr, error) {
	if ips, ok := r.m[host]; ok {
		return ips, nil
	}
	return nil, errors.New("nxdomain")
}

func TestM20AppendOnlyObservationsAndE4PromotionWithScopeAndAddressPolicy(t *testing.T) {
	now := time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC)
	store := newMemInventoryStore()
	auditSink := &memAuditSink{}
	progID := ids.New()
	assessID := ids.New()
	scopeID := ids.New()
	valID := ids.New()
	userID := ids.New()
	humanAct, err := actor.New(actor.KindHuman, userID)
	if err != nil {
		t.Fatal(err)
	}
	human := stubPrincipal{uid: userID, act: humanAct}

	rule, err := scope.NewRule(scope.KindDomain, false, "app.example.com", "", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	rule2, err := scope.NewRule(scope.KindDomain, false, "app2.example.com", "", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	privateRule, err := scope.NewRule(scope.KindDomain, false, "priv.example.com", "", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	makeEval := func(target string) *appscope.Evaluator {
		op, err := operation.New(operation.Spec{
			AssessmentID: assessID, ToolKey: "inert", Kind: "passive",
			Category: operation.CategoryPassiveRecon, Target: target, Port: 443,
			Params: map[string]string{"host": target}, Destinations: []string{target + ":443"},
			Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10}, ManifestDigest: [32]byte{1},
		})
		if err != nil {
			t.Fatal(err)
		}
		return appscope.New(appscope.Deps{
			Inputs: stubScopeInputs{in: outbound.ScopeInput{
				Operation:  op,
				Rules:      scope.RuleSet{rule, rule2, privateRule},
				Policy:     scope.PolicyState{ScopeVersionID: scopeID, PolicySnapshot: sha256.Sum256([]byte("snap"))},
				Validation: scope.ValidationState{ID: valID, Current: true},
			}},
			Decisions: stubDecisions{},
			Audit:     auditSink,
			NewID:     ids.New,
			Now:       func() time.Time { return now },
		})
	}

	addrPol := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  m20StaticOwn{},
		LabAuthorizer: unavailable.LabAuthorizer{},
	})
	resolver := fakeResolver{m: map[string][]netip.Addr{
		"app.example.com":  {netip.MustParseAddr("93.184.216.34")},
		"app2.example.com": {netip.MustParseAddr("93.184.216.34")},
		"priv.example.com": {netip.MustParseAddr("169.254.169.254")},
		"out.evil.test":    {netip.MustParseAddr("93.184.216.34")},
	}}

	svc := inventory.New(inventory.Deps{
		Tx: inventoryFixtureTx{}, Store: store, Evaluator: makeEval("app.example.com"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})

	// 1. Repeated ingest appends observations without overwriting previous observations (D-76).
	a1, obs1, err := svc.Ingest(context.Background(), inventory.IngestInput{
		ProgramID: progID, AssessmentID: assessID, Kind: outbound.AssetDomain,
		CanonicalKey: "app.example.com", Origin: "tool:inert-v1", Metadata: map[string]any{"run": 1},
	})
	if err != nil || a1.Status != outbound.AssetStatusObservation {
		t.Fatalf("first Ingest = (%+v, %v)", a1, err)
	}
	a2, obs2, err := svc.Ingest(context.Background(), inventory.IngestInput{
		ProgramID: progID, AssessmentID: assessID, Kind: outbound.AssetDomain,
		CanonicalKey: "app.example.com", Origin: "tool:inert-v2", Metadata: map[string]any{"run": 2},
	})
	if err != nil || a2.ID != a1.ID || obs2.ID == obs1.ID {
		t.Fatalf("second Ingest = (%+v, %+v, %v)", a2, obs2, err)
	}
	history, err := store.ListObservations(context.Background(), a1.ID)
	if err != nil || len(history) != 2 || history[0].Origin != "tool:inert-v1" || history[1].Origin != "tool:inert-v2" {
		t.Fatalf("append-only observation history = %+v (err=%v)", history, err)
	}

	// 2. Promotion DENIED when AddressPolicy rejects (metadata 169.254.169.254) -> stays observation!
	privAsset, _, err := svc.Ingest(context.Background(), inventory.IngestInput{
		ProgramID: progID, AssessmentID: assessID, Kind: outbound.AssetDomain,
		CanonicalKey: "priv.example.com", Origin: "tool:inert-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	svcPrivate := inventory.New(inventory.Deps{
		Tx: inventoryFixtureTx{}, Store: store, Evaluator: makeEval("priv.example.com"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})
	denyAddrRes, err := svcPrivate.Promote(context.Background(), human, inventory.PromoteInput{
		AssetID: privAsset.ID, Host: "priv.example.com", Port: 443,
		ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ID: ids.New(), ProgramID: progID, AssessmentID: assessID, Risk: job.Passive, ScopeVersionID: scopeID, ValidationID: valID}},
		RequestID: ids.New(),
	})
	if err != nil || denyAddrRes.Promoted || denyAddrRes.Asset.Status != outbound.AssetStatusObservation {
		t.Fatalf("Promote(metadata IP) = (%+v, %v), want not promoted & observation", denyAddrRes, err)
	}

	// 3. Promotion DENIED when M7 scope evaluator denies (out-of-scope) -> stays observation!
	svcOut := inventory.New(inventory.Deps{
		Tx: inventoryFixtureTx{}, Store: store, Evaluator: makeEval("out.evil.test"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})
	outAsset, _, err := svcOut.Ingest(context.Background(), inventory.IngestInput{
		ProgramID: progID, AssessmentID: assessID, Kind: outbound.AssetEndpoint,
		CanonicalKey: "https://out.evil.test/api", Origin: "tool:inert-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	mismatch, err := svc.Promote(t.Context(), human, inventory.PromoteInput{
		AssetID: outAsset.ID, Host: "app.example.com", Port: 443,
		ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ID: ids.New(), ProgramID: progID, AssessmentID: assessID, Risk: job.Passive, ScopeVersionID: scopeID, ValidationID: valID}},
		RequestID: ids.New(),
	})
	if err == nil || mismatch.Promoted {
		t.Fatalf("promotion evaluated a different target: promoted=%v err=%v", mismatch.Promoted, err)
	}
	denyScopeRes, err := svcOut.Promote(context.Background(), human, inventory.PromoteInput{
		AssetID: outAsset.ID, Host: "out.evil.test", Port: 443,
		ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ID: ids.New(), ProgramID: progID, AssessmentID: assessID, Risk: job.Passive, ScopeVersionID: scopeID, ValidationID: valID}},
		RequestID: ids.New(),
	})
	if err != nil || denyScopeRes.Promoted || denyScopeRes.Asset.Status != outbound.AssetStatusObservation {
		t.Fatalf("Promote(out-of-scope) = (%+v, %v), want not promoted & observation", denyScopeRes, err)
	}

	// 4. Promotion ALLOWED when both E4 scope evaluator and AddressPolicy allow -> promoted + audited!
	allowRes, err := svc.Promote(context.Background(), human, inventory.PromoteInput{
		AssetID: a1.ID, Host: "app.example.com", Port: 443,
		ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ID: ids.New(), ProgramID: progID, AssessmentID: assessID, Risk: job.Passive, ScopeVersionID: scopeID, ValidationID: valID}},
		RequestID: ids.New(),
	})
	if err != nil || !allowRes.Promoted || allowRes.Asset.Status != outbound.AssetStatusPromoted {
		t.Fatalf("Promote(in-scope + public IP) = (%+v, %v), want promoted", allowRes, err)
	}

	// 5. The workflow promote path omits Host and lets the stored asset define
	// the target; it must still promote an in-scope, public asset.
	svc2 := inventory.New(inventory.Deps{
		Tx: inventoryFixtureTx{}, Store: store, Evaluator: makeEval("app2.example.com"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})
	a3, _, err := svc2.Ingest(context.Background(), inventory.IngestInput{
		ProgramID: progID, AssessmentID: assessID, Kind: outbound.AssetDomain,
		CanonicalKey: "app2.example.com", Origin: "tool:inert-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	omittedHost, err := svc2.Promote(context.Background(), human, inventory.PromoteInput{
		AssetID: a3.ID, Port: 443,
		ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ID: ids.New(), ProgramID: progID, AssessmentID: assessID, Risk: job.Passive, ScopeVersionID: scopeID, ValidationID: valID}},
		RequestID: ids.New(),
	})
	if err != nil || !omittedHost.Promoted || omittedHost.Asset.Status != outbound.AssetStatusPromoted {
		t.Fatalf("Promote(stored asset target, omitted Host) = (%+v, %v), want promoted", omittedHost, err)
	}
}

func TestM20PostgreSQLAdapterForwardMigrationGrantsFKsAppendOnlyAndRestart(t *testing.T) {
	cluster := pgtest.Get(t)

	// 1. Forward-only Goose upgrade from 00023 -> 00024 on a disposable database.
	t.Run("forward_upgrade_from_00023_to_00024", func(t *testing.T) {
		admin := cluster.Admin(t)
		const upgDB = "m20_upgrade_from_23"
		_, _ = admin.Exec(t.Context(), "DROP DATABASE IF EXISTS "+upgDB+" WITH (FORCE)")
		if _, err := admin.Exec(t.Context(), "CREATE DATABASE "+upgDB+" OWNER ms_migrator"); err != nil {
			t.Fatalf("create upgrade db: %v", err)
		}
		t.Cleanup(func() {
			_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+upgDB+" WITH (FORCE)")
		})

		dsn := "host=" + cluster.SocketDir + " user=ms_migrator dbname=" + upgDB + " sslmode=disable"
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		sqldb := stdlib.OpenDB(*cfg)
		defer sqldb.Close()

		goose.SetLogger(goose.NopLogger())
		if err := goose.SetDialect("postgres"); err != nil {
			t.Fatal(err)
		}
		if err := goose.UpToContext(t.Context(), sqldb, pgtest.MigrationsDir(), 23); err != nil {
			t.Fatalf("goose UpTo 23: %v", err)
		}
		var vBefore int64
		if err := sqldb.QueryRowContext(t.Context(), `SELECT max(version_id) FROM public.goose_db_version WHERE is_applied`).Scan(&vBefore); err != nil || vBefore != 23 {
			t.Fatalf("version before 00024 = (%d, %v), want 23", vBefore, err)
		}
		var assetsBefore sql.NullString
		if err := sqldb.QueryRowContext(t.Context(), `SELECT to_regclass('morningstar.assets')::text`).Scan(&assetsBefore); err != nil || assetsBefore.Valid {
			t.Fatalf("morningstar.assets unexpectedly existed at 00023: %+v, %v", assetsBefore, err)
		}

		if err := goose.UpToContext(t.Context(), sqldb, pgtest.MigrationsDir(), 24); err != nil {
			t.Fatalf("goose Up to 24: %v", err)
		}
		var vAfter int64
		if err := sqldb.QueryRowContext(t.Context(), `SELECT max(version_id) FROM public.goose_db_version WHERE is_applied`).Scan(&vAfter); err != nil || vAfter != 24 {
			t.Fatalf("version after 00024 = (%d, %v), want 24", vAfter, err)
		}
		for _, tbl := range []string{"assets", "services", "endpoints", "endpoint_parameters", "observations", "asset_relationships"} {
			var reg sql.NullString
			if err := sqldb.QueryRowContext(t.Context(), `SELECT to_regclass('morningstar.`+tbl+`')::text`).Scan(&reg); err != nil || !reg.Valid {
				t.Fatalf("table morningstar.%s missing after 00024 upgrade", tbl)
			}
		}
	})

	// 2. Full PostgreSQL adapter proof: FKs (evidence_items & targets), cross-role
	//    grants, append-only repeat ingest, denied promotion stays observation,
	//    and durability across connection-pool/service restart.
	cluster.Fresh(t)
	base := cluster.SeedBase(t)
	ownerPool := cluster.Owner(t)
	apiPool := cluster.Pool(t, persistence.RoleAPI, 4)
	workerPool := cluster.Pool(t, persistence.RoleWorker, 4)
	retentionPool := cluster.Pool(t, persistence.RoleRetention, 2)

	now := time.Now().UTC().Truncate(time.Microsecond)
	var policySnap [32]byte
	copy(policySnap[:], base.PolicyHash)

	// Seed one evidence_items row so observations.evidence_id FK is exercised.
	evidenceID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.evidence_items (
			id, program_id, assessment_id, kind, store_backend, storage_key,
			sha256, size_bytes, content_type, captured_at, origin
		) VALUES ($1, $2, $3, 'tool_output', 'local_fs', $4, $5, 42, 'application/x-ndjson', now(), 'human_entered')
	`, evidenceID, base.ProgramID, base.AssessmentID, "ev/"+evidenceID, pgtest.Random(32)); err != nil {
		t.Fatalf("seed evidence_items: %v", err)
	}

	humanAct, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	human := stubPrincipal{uid: base.UserID, act: humanAct}
	rule, err := scope.NewRule(scope.KindDomain, false, "app.example.com", "", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	privateRule, err := scope.NewRule(scope.KindDomain, false, "priv.example.com", "", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}

	auditSink, err := persistence.NewAuditSink(apiPool, audit.RetryPolicy{
		MaxAttempts: 2, Delays: []time.Duration{5 * time.Millisecond}, AttemptTimeout: 2 * time.Second,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	addrPol := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  m20StaticOwn{},
		LabAuthorizer: unavailable.LabAuthorizer{},
	})
	resolver := fakeResolver{m: map[string][]netip.Addr{
		"app.example.com":  {netip.MustParseAddr("93.184.216.34")},
		"app2.example.com": {netip.MustParseAddr("93.184.216.34")},
		"priv.example.com": {netip.MustParseAddr("169.254.169.254")},
		"out.evil.test":    {netip.MustParseAddr("93.184.216.34")},
	}}

	makeEval := func(target string) *appscope.Evaluator {
		op, err := operation.New(operation.Spec{
			AssessmentID: base.AssessmentID, ToolKey: "inert", Kind: "passive",
			Category: operation.CategoryPassiveRecon, Target: target, Port: 443,
			Params: map[string]string{"host": target}, Destinations: []string{target + ":443"},
			Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10}, ManifestDigest: [32]byte{1},
		})
		if err != nil {
			t.Fatal(err)
		}
		return appscope.New(appscope.Deps{
			Inputs: stubScopeInputs{in: outbound.ScopeInput{
				Operation:  op,
				Rules:      scope.RuleSet{rule, privateRule},
				Policy:     scope.PolicyState{ScopeVersionID: base.ScopeID, PolicySnapshot: policySnap},
				Validation: scope.ValidationState{ID: base.ValidationID, Current: true},
			}},
			Decisions: persistence.NewJobs(apiPool),
			Audit:     auditSink,
			NewID:     ids.New,
			Now:       func() time.Time { return now },
		})
	}

	workerRepo := persistence.NewInventoryRepo(workerPool)
	apiRepo := persistence.NewInventoryRepo(apiPool)
	workerSvc := inventory.New(inventory.Deps{
		Store: workerRepo, Evaluator: makeEval("app.example.com"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})
	apiSvc := inventory.New(inventory.Deps{
		Tx: persistence.NewTransactor(apiPool), Store: apiRepo, Evaluator: makeEval("app.example.com"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})

	t.Run("failed_observation_rolls_back_asset_and_service", func(t *testing.T) {
		// 2a. FK to evidence_items: bogus evidence_id is rejected (SQLSTATE 23503).
		if _, _, err := workerSvc.Ingest(t.Context(), inventory.IngestInput{
			ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Kind: outbound.AssetService,
			CanonicalKey: "bad-ev.example.com:443", Origin: "human_entered", EvidenceID: ids.New(),
		}); err == nil {
			t.Fatalf("Ingest with nonexistent evidence_id succeeded, want FK violation")
		} else {
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23503" {
				t.Fatalf("Ingest bogus evidence_id err = %v, want SQLSTATE 23503", err)
			}
		}

		var count int
		if err := ownerPool.QueryRow(t.Context(), `
			SELECT count(*) FROM morningstar.assets WHERE program_id = $1 AND canonical_value = 'bad-ev.example.com'
		`, base.ProgramID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("failed observation left %d asset projections: %v", count, err)
		}
	})

	// 2b. Repeat ingest via ms_worker appends immutable observations with valid evidence_id FK.
	a1, obs1, err := workerSvc.Ingest(t.Context(), inventory.IngestInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Kind: outbound.AssetDomain,
		CanonicalKey: "app.example.com", Origin: "tool:inert-v1", EvidenceID: evidenceID,
		ScopeVersionID: base.ScopeID, Metadata: map[string]any{"run": 1},
	})
	if err != nil || a1.Status != outbound.AssetStatusObservation {
		t.Fatalf("first pg Ingest = (%+v, %v)", a1, err)
	}
	now2 := now.Add(time.Minute)
	workerSvc2 := inventory.New(inventory.Deps{
		Store: workerRepo, Evaluator: makeEval("app.example.com"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now2 },
	})
	a2, obs2, err := workerSvc2.Ingest(t.Context(), inventory.IngestInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Kind: outbound.AssetDomain,
		CanonicalKey: "app.example.com", Origin: "tool:inert-v2", EvidenceID: evidenceID,
		ScopeVersionID: base.ScopeID, Metadata: map[string]any{"run": 2},
	})
	if err != nil || a2.ID != a1.ID || obs2.ID == obs1.ID {
		t.Fatalf("second pg Ingest = (%+v, %+v, %v)", a2, obs2, err)
	}

	// 2c. Append-only enforcement & cross-role grants:
	//     ms_worker, ms_api, and even schema owner CANNOT UPDATE or DELETE observations;
	//     ms_retention CANNOT SELECT assets or observations.
	for name, pool := range map[string]*pgxpool.Pool{"ms_worker": workerPool, "ms_api": apiPool, "owner": ownerPool} {
		if _, err := pool.Exec(t.Context(), `UPDATE morningstar.observations SET observation_kind = 'tampered' WHERE id = $1`, obs1.ID); err == nil {
			t.Fatalf("%s was allowed to UPDATE morningstar.observations", name)
		}
		if _, err := pool.Exec(t.Context(), `DELETE FROM morningstar.observations WHERE id = $1`, obs1.ID); err == nil {
			t.Fatalf("%s was allowed to DELETE morningstar.observations", name)
		}
	}
	if _, err := workerPool.Exec(t.Context(), `DELETE FROM morningstar.assets WHERE id = $1`, a1.ID); err == nil {
		t.Fatalf("ms_worker was allowed to DELETE morningstar.assets")
	}
	if _, err := retentionPool.Exec(t.Context(), `SELECT 1 FROM morningstar.assets LIMIT 1`); err == nil {
		t.Fatalf("ms_retention was allowed to SELECT morningstar.assets")
	}
	if _, err := retentionPool.Exec(t.Context(), `SELECT 1 FROM morningstar.observations LIMIT 1`); err == nil {
		t.Fatalf("ms_retention was allowed to SELECT morningstar.observations")
	}

	// 2d. FK on targets.promoted_from_asset_id rejects nonexistent asset id (SQLSTATE 23503).
	if _, err := apiPool.Exec(t.Context(), `
		INSERT INTO morningstar.targets (id, program_id, kind, canonical_value, display_value, origin, promoted_from_asset_id, status, created_by)
		VALUES ($1, $2, 'hostname', 'ghost.example.com', 'ghost.example.com', 'promoted_asset', $3, 'registered', $4)
	`, ids.New(), base.ProgramID, ids.New(), base.UserID); err == nil {
		t.Fatalf("targets insert with nonexistent promoted_from_asset_id succeeded, want FK violation")
	} else {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23503" {
			t.Fatalf("targets bogus promoted_from_asset_id err = %v, want SQLSTATE 23503", err)
		}
	}

	// 2e. Denied promotions (metadata IP & out-of-scope) stay status="observation" in PostgreSQL!
	privAsset, _, err := workerSvc.Ingest(t.Context(), inventory.IngestInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Kind: outbound.AssetDomain,
		CanonicalKey: "priv.example.com", Origin: "tool:inert-v1", EvidenceID: evidenceID,
	})
	if err != nil {
		t.Fatal(err)
	}
	apiPrivSvc := inventory.New(inventory.Deps{
		Tx: persistence.NewTransactor(apiPool), Store: apiRepo, Evaluator: makeEval("priv.example.com"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})
	denyAddrRes, err := apiPrivSvc.Promote(t.Context(), human, inventory.PromoteInput{
		AssetID: privAsset.ID, Host: "priv.example.com", Port: 443,
		ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Risk: job.Passive, ScopeVersionID: base.ScopeID, ValidationID: base.ValidationID}},
		RequestID: ids.New(),
	})
	if err != nil || denyAddrRes.Promoted || denyAddrRes.Asset.Status != outbound.AssetStatusObservation {
		t.Fatalf("pg Promote(metadata IP) = (%+v, %v), want not promoted & observation", denyAddrRes, err)
	}

	outAsset, _, err := workerSvc.Ingest(t.Context(), inventory.IngestInput{
		ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Kind: outbound.AssetEndpoint,
		CanonicalKey: "https://out.evil.test/api", Origin: "tool:inert-v1", EvidenceID: evidenceID,
	})
	if err != nil {
		t.Fatal(err)
	}
	apiOutSvc := inventory.New(inventory.Deps{
		Tx: persistence.NewTransactor(apiPool), Store: apiRepo, Evaluator: makeEval("out.evil.test"), AddressPolicy: addrPol,
		Resolver: resolver, Audit: auditSink, NewID: ids.New, Now: func() time.Time { return now },
	})
	denyScopeRes, err := apiOutSvc.Promote(t.Context(), human, inventory.PromoteInput{
		AssetID: outAsset.ID, Host: "out.evil.test", Port: 443,
		ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Risk: job.Passive, ScopeVersionID: base.ScopeID, ValidationID: base.ValidationID}},
		RequestID: ids.New(),
	})
	if err != nil || denyScopeRes.Promoted || denyScopeRes.Asset.Status != outbound.AssetStatusObservation {
		t.Fatalf("pg Promote(out-of-scope) = (%+v, %v), want not promoted & observation", denyScopeRes, err)
	}

	t.Run("failed_target_insert_rolls_back_promotion_and_success_audit", func(t *testing.T) {
		if _, err := ownerPool.Exec(t.Context(), `
			CREATE FUNCTION morningstar.fixture_reject_target() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				RAISE EXCEPTION 'fixture target insert rejected' USING ERRCODE = '23514';
			END;
			$$;
			CREATE TRIGGER fixture_reject_target BEFORE INSERT ON morningstar.targets
			FOR EACH ROW EXECUTE FUNCTION morningstar.fixture_reject_target()
		`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := ownerPool.Exec(context.Background(), `DROP TRIGGER fixture_reject_target ON morningstar.targets; DROP FUNCTION morningstar.fixture_reject_target()`); err != nil {
				t.Error(err)
			}
		})
		requestID := ids.New()
		_, err := apiSvc.Promote(t.Context(), human, inventory.PromoteInput{
			AssetID: a1.ID, Host: "app.example.com", Port: 443,
			ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Risk: job.Passive, ScopeVersionID: base.ScopeID, ValidationID: base.ValidationID}},
			RequestID: requestID,
		})
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("promotion error = %v, want rejected target insert", err)
		}
		var decision string
		var auditCount int
		if err := ownerPool.QueryRow(t.Context(), `
			SELECT a.scope_decision, (SELECT count(*) FROM morningstar.audit_events WHERE action = 'asset.promoted' AND request_id = $2)
			FROM morningstar.assets a WHERE a.id = $1
		`, a1.ID, requestID).Scan(&decision, &auditCount); err != nil || decision != "unevaluated" || auditCount != 0 {
			t.Fatalf("failed promotion left scope=%q, audit count=%d: %v", decision, auditCount, err)
		}
	})

	// 2f. Allowed promotion writes promoted target row (FK to assets) & audit_events.
	allowRes, err := apiSvc.Promote(t.Context(), human, inventory.PromoteInput{
		AssetID: a1.ID, Host: "app.example.com", Port: 443,
		ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Risk: job.Passive, ScopeVersionID: base.ScopeID, ValidationID: base.ValidationID}},
		RequestID: ids.New(),
	})
	if err != nil || !allowRes.Promoted || allowRes.Asset.Status != outbound.AssetStatusPromoted {
		t.Fatalf("pg Promote(allowed) = (%+v, %v), want promoted", allowRes, err)
	}
	var promotedTargetCount int
	if err := ownerPool.QueryRow(t.Context(), `
		SELECT count(*) FROM morningstar.targets
		WHERE program_id = $1 AND origin = 'promoted_asset' AND promoted_from_asset_id = $2
	`, base.ProgramID, a1.ID).Scan(&promotedTargetCount); err != nil || promotedTargetCount != 1 {
		t.Fatalf("promoted target count = (%d, %v), want 1", promotedTargetCount, err)
	}
	var deniedTargetCount int
	if err := ownerPool.QueryRow(t.Context(), `
		SELECT count(*) FROM morningstar.targets
		WHERE promoted_from_asset_id IN ($1, $2)
	`, privAsset.ID, outAsset.ID).Scan(&deniedTargetCount); err != nil || deniedTargetCount != 0 {
		t.Fatalf("denied assets unexpectedly promoted into targets: %d (%v)", deniedTargetCount, err)
	}

	t.Run("technology_and_parameter_are_not_host_assets", func(t *testing.T) {
		technology, _, err := workerSvc.Ingest(t.Context(), inventory.IngestInput{
			ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Kind: outbound.AssetTechnology,
			CanonicalKey: "technology.example.com", Origin: "human", Metadata: map[string]any{"name": "fixture technology"},
		})
		if err != nil {
			t.Fatal(err)
		}
		parameter, _, err := workerSvc.Ingest(t.Context(), inventory.IngestInput{
			ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Kind: outbound.AssetParameter,
			CanonicalKey: "https://parameter.example.com/Inventory", Origin: "human", Metadata: map[string]any{"name": "itemID", "location": "query"},
		})
		if err != nil {
			t.Fatal(err)
		}
		var observedTechnology, parameterProjection bool
		if err := ownerPool.QueryRow(t.Context(), `
			SELECT EXISTS (SELECT 1 FROM morningstar.observations WHERE asset_id = $1 AND observation_kind = 'technology'),
			       EXISTS (SELECT 1 FROM morningstar.endpoint_parameters p
			               JOIN morningstar.endpoints e ON e.id = p.endpoint_id
			               JOIN morningstar.services s ON s.id = e.service_id
			               JOIN morningstar.assets a ON a.id = s.asset_id
			               JOIN morningstar.observations o ON o.endpoint_id = e.id
			               WHERE a.id = $2 AND a.canonical_value = 'parameter.example.com'
			               AND e.path_canonical = '/Inventory' AND p.name = 'itemID' AND p.location = 'query')
		`, technology.ID, parameter.ID).Scan(&observedTechnology, &parameterProjection); err != nil {
			t.Fatal(err)
		}
		if !observedTechnology || !parameterProjection {
			t.Fatalf("technology observation=%t, parameter projection and observation=%t", observedTechnology, parameterProjection)
		}
		history, err := workerRepo.ListObservations(t.Context(), parameter.ID)
		if err != nil || len(history) != 1 || history[0].Metadata["name"] != "itemID" {
			t.Fatalf("parameter observation missing from host history: %v", err)
		}
	})

	t.Run("superseded_E4_scope_cannot_promote", func(t *testing.T) {
		newScopeID := ids.New()
		if err := persistence.NewTransactor(ownerPool).InTx(t.Context(), func(ctx context.Context) error {
			return persistence.NewProgramRepo(ownerPool).InsertScopeVersion(ctx, outbound.ScopeVersionRecord{
				ID: newScopeID, ProgramID: base.ProgramID, VersionNo: 2, SupersedesVersionID: base.ScopeID,
				CreatedBy: base.UserID, ContentHash: sha256.Sum256([]byte("replacement fixture scope")), Reason: "fixture scope changed",
			}, nil, nil)
		}); err != nil {
			t.Fatal(err)
		}
		// The fixture evaluator still returns the previously read scope and verdict.
		result, err := apiSvc.Promote(t.Context(), human, inventory.PromoteInput{
			AssetID: a1.ID, Host: "app.example.com", Port: 443,
			ScopeReq:  inbound.ScopeRequest{Job: outbound.JobRecord{ProgramID: base.ProgramID, AssessmentID: base.AssessmentID, Risk: job.Passive, ScopeVersionID: base.ScopeID, ValidationID: base.ValidationID}},
			RequestID: ids.New(),
		})
		var storedScope string
		if qerr := ownerPool.QueryRow(t.Context(), `SELECT scope_version_id::text FROM morningstar.assets WHERE id = $1`, a1.ID).Scan(&storedScope); qerr != nil {
			t.Fatal(qerr)
		}
		if err == nil || result.Promoted || storedScope != base.ScopeID {
			t.Fatalf("stale decision returned promoted=%t, err=%v, changed scope=%t", result.Promoted, err, storedScope != base.ScopeID)
		}
	})

	// 2g. Restart simulation: open a brand-new pool & InventoryRepo with zero
	//     in-memory state and confirm all assets, promoted status, and append-only
	//     observations survive intact.
	apiPool.Close()
	workerPool.Close()

	restartedPool := cluster.Pool(t, persistence.RoleAPI, 2)
	restartedRepo := persistence.NewInventoryRepo(restartedPool)

	gotPromoted, err := restartedRepo.GetAsset(t.Context(), a1.ID)
	if err != nil || gotPromoted.Status != outbound.AssetStatusPromoted || gotPromoted.PromotedBy != base.UserID {
		t.Fatalf("after restart GetAsset(promoted) = (%+v, %v)", gotPromoted, err)
	}
	gotHistory, err := restartedRepo.ListObservations(t.Context(), a1.ID)
	if err != nil || len(gotHistory) != 2 || gotHistory[0].Origin != "tool:inert-v1" || gotHistory[1].Origin != "tool:inert-v2" || gotHistory[0].EvidenceID != evidenceID {
		t.Fatalf("after restart ListObservations = (%+v, %v)", gotHistory, err)
	}
	gotPriv, err := restartedRepo.GetAsset(t.Context(), privAsset.ID)
	if err != nil || gotPriv.Status != outbound.AssetStatusObservation {
		t.Fatalf("after restart GetAsset(denied priv) = (%+v, %v), want observation", gotPriv, err)
	}
	gotOut, err := restartedRepo.GetAsset(t.Context(), outAsset.ID)
	if err != nil || gotOut.Status != outbound.AssetStatusObservation {
		t.Fatalf("after restart GetAsset(denied out) = (%+v, %v), want observation", gotOut, err)
	}
}
