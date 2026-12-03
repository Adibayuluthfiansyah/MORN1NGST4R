package db_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/actor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

func TestOfflineSubdomainImportPersistsOnlyObservations(t *testing.T) {
	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	owner := cluster.Owner(t)
	api, err := persistence.Open(t.Context(), cluster.SocketDir, persistence.RoleAPI, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.Close)
	base := cluster.SeedBase(t)
	human, err := actor.New(actor.KindHuman, base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	principal := stubPrincipal{uid: base.UserID, act: human}
	targetID := ids.New()
	const root = "example.test"
	if _, err := owner.Exec(t.Context(), `
		INSERT INTO morningstar.targets (id, program_id, kind, canonical_value, display_value, created_by)
		VALUES ($1, $2, 'hostname', $3, $3, $4)
	`, targetID, base.ProgramID, root, base.UserID); err != nil {
		t.Fatal(err)
	}
	report := `{"host":"www.example.test","input":"example.test","source":"fixture"}` + "\n"
	importReport := func(data string) (int, error) {
		return bootstrap.ImportSubdomainReport(t.Context(), api, principal, base.ProgramID, base.AssessmentID, root, ids.New(), strings.NewReader(data))
	}

	if n, err := importReport(report); !errors.Is(err, outbound.ErrSubdomainImportDenied) || n != 0 {
		t.Fatalf("unlinked root import = (%d, %v)", n, err)
	}
	if _, err := owner.Exec(t.Context(), `
		INSERT INTO morningstar.assessment_targets (assessment_id, program_id, target_id, added_by)
		VALUES ($1, $2, $3, $4)
	`, base.AssessmentID, base.ProgramID, targetID, base.UserID); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{
		`{"host":"example.test.other.test","input":"example.test","source":"fixture"}`,
		`{"host":"cross.example.test","input":"other.test","source":"fixture"}`,
		`{"host":"127.0.0.1","input":"example.test","source":"fixture"}`,
		`{"host":"repeated.example.test","host":"www.example.test","input":"example.test","source":"fixture"}`,
	} {
		if n, err := importReport(report + bad); err == nil || n != 0 {
			t.Fatalf("mixed report import = (%d, %v), want atomic refusal", n, err)
		}
	}
	for range 2 {
		if n, err := importReport(report + report); err != nil || n != 1 {
			t.Fatalf("valid report import = (%d, %v), want 1 distinct observation per import", n, err)
		}
	}

	var assets, observations, targets, audits int
	if err := owner.QueryRow(t.Context(), `
		SELECT (SELECT count(*) FROM morningstar.assets WHERE program_id = $1 AND scope_decision = 'unevaluated' AND canonical_value = 'www.example.test'),
		       (SELECT count(*) FROM morningstar.observations WHERE program_id = $1 AND origin = 'human_entered' AND job_id IS NULL),
		       (SELECT count(*) FROM morningstar.targets WHERE program_id = $1),
		       (SELECT count(*) FROM morningstar.audit_events WHERE program_id = $1 AND action = 'asset.imported')
	`, base.ProgramID).Scan(&assets, &observations, &targets, &audits); err != nil {
		t.Fatal(err)
	}
	if assets != 1 || observations != 2 || targets != 1 || audits != 2 {
		t.Fatalf("asset=%d observation=%d target=%d audit=%d, want 1, 2, 1, 2", assets, observations, targets, audits)
	}
}
