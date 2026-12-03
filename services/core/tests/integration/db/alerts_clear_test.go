package db_test

import (
	"errors"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/alerts"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

// TestINT02ClearAuditRetryExhaustedAlertRequiresProbeWrite proves TD-M5-03:
// INT-02 clears an audit_retry_exhausted alert only after a probe write of
// system_alert.cleared through AuditSink.Require succeeds in the same tx.
// A failed probe leaves the alert open and AuditSink.Gate closed; a succeeding
// probe clears the alert and opens AuditSink.Gate; a repeat clear returns conflict.
func TestINT02ClearAuditRetryExhaustedAlertRequiresProbeWrite(t *testing.T) {
	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	ownerPool := cluster.Owner(t)
	apiPool := cluster.Pool(t, persistence.RoleAPI, 4)
	base := cluster.SeedBaseWithoutRecovery(t)

	sink, err := persistence.NewAuditSink(apiPool, audit.RetryPolicy{
		MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := alerts.New(alerts.Deps{
		Store: persistence.NewAlertStore(apiPool),
		Tx:    persistence.NewTransactor(apiPool),
		Audit: sink,
		NewID: ids.New,
	})

	humanAct, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	human := testPrincipal{userID: base.UserID, sessionID: ids.New(), act: humanAct}

	alertID := ids.New()
	if _, err := ownerPool.Exec(t.Context(), `
		INSERT INTO morningstar.system_alerts (id, kind, detail)
		VALUES ($1, 'audit_retry_exhausted', '{"action":"auth.login","attempts":3}'::jsonb)
	`, alertID); err != nil {
		t.Fatalf("seed alert: %v", err)
	}

	// Gate must be closed while audit_retry_exhausted is open.
	if err := sink.Gate(t.Context()); !errors.Is(err, outbound.ErrAuditDegraded) {
		t.Fatalf("Gate while alert open = %v, want ErrAuditDegraded", err)
	}

	// Simulate audit_events write failure via trigger -> probe fails -> ErrAlertCauseUnresolved, alert stays open!
	if _, err := ownerPool.Exec(t.Context(), `
		CREATE OR REPLACE FUNCTION morningstar.test_block_audit_probe() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'simulated audit write failure'; END; $$;
		CREATE TRIGGER test_block_audit_probe BEFORE INSERT ON morningstar.audit_events
		FOR EACH ROW EXECUTE FUNCTION morningstar.test_block_audit_probe();
	`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	if _, err := svc.Clear(t.Context(), human, alertID, "probe_should_fail", ids.New()); !errors.Is(err, inbound.ErrAlertCauseUnresolved) {
		t.Fatalf("Clear while audit broken = %v, want ErrAlertCauseUnresolved", err)
	}
	if err := sink.Gate(t.Context()); !errors.Is(err, outbound.ErrAuditDegraded) {
		t.Fatalf("Gate after failed probe = %v, want ErrAuditDegraded", err)
	}

	// Restore audit_events writes -> probe write of system_alert.cleared succeeds -> alert cleared & gate opens!
	if _, err := ownerPool.Exec(t.Context(), `DROP TRIGGER test_block_audit_probe ON morningstar.audit_events`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	view, err := svc.Clear(t.Context(), human, alertID, "audit_restored", ids.New())
	if err != nil || view.ClearedAt == nil || view.ClearedBy != base.UserID {
		t.Fatalf("Clear after audit restored = (%+v, %v)", view, err)
	}
	if err := sink.Gate(t.Context()); err != nil {
		t.Fatalf("Gate after successful clear = %v, want nil", err)
	}
	var auditCount int
	if err := apiPool.QueryRow(t.Context(), `SELECT count(*) FROM morningstar.audit_events WHERE action = 'system_alert.cleared' AND entity_id = $1`, alertID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("system_alert.cleared audit count = (%d, %v), want 1", auditCount, err)
	}

	// Repeat clear returns ErrAlertAlreadyCleared (HTTP 409 conflict_state).
	if _, err := svc.Clear(t.Context(), human, alertID, "repeat", ids.New()); !errors.Is(err, inbound.ErrAlertAlreadyCleared) {
		t.Fatalf("repeat Clear = %v, want ErrAlertAlreadyCleared", err)
	}
}
