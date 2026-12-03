package evidence_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/evidencefile"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	appfinding "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/reporting"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func testM14Report(t *testing.T, e *env, p findingPrincipal, verified finding.Finding, worker *appfinding.Service, in appfinding.IngestInput) {
	t.Helper()
	ctx := t.Context()
	pool := e.c.Pool(t, persistence.RoleAPI, 4)
	dir := filepath.Join(t.TempDir(), "reports")
	files, err := evidencefile.New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close() })
	svc := &reporting.Service{Store: persistence.NewReportRepo(pool), Files: files, Tx: persistence.NewTransactor(pool), Audit: e.sink, NewID: ids.New}
	in.Title = "Synthetic candidate only"
	in.Description = "Authorization: Bearer fixture-export-secret"
	in.CanonicalTarget = "https://fixture.example.test/other"
	candidate, created, err := worker.IngestObservation(ctx, in)
	if err != nil || !created {
		t.Fatalf("create candidate: %v, %v", created, err)
	}
	key := ids.New()
	r, replayed, err := svc.Create(ctx, p, verified.AssessmentID, "Fixture report", key, ids.New())
	if err != nil || replayed {
		t.Fatalf("create report: %+v %v %v", r, replayed, err)
	}
	defaults, err := svc.Get(ctx, p, r.ID)
	if err != nil || len(defaults.Members) != 1 || defaults.Members[0].FindingID != verified.ID || defaults.Members[0].EvidenceReferences == "" {
		t.Fatalf("default report must contain only the verified finding and its evidence references: %+v %v", defaults, err)
	}
	repeat, replayed, err := svc.Create(ctx, p, verified.AssessmentID, "Fixture report", key, ids.New())
	if err != nil || !replayed || repeat.ID != r.ID {
		t.Fatalf("idempotent create: %+v %v %v", repeat, replayed, err)
	}
	if _, _, err = svc.Create(ctx, p, verified.AssessmentID, "Another title", key, ids.New()); !errors.Is(err, finding.ErrIdempotency) {
		t.Fatalf("changed replay: %v", err)
	}
	if _, err = svc.Get(ctx, principal{user: ids.New()}, r.ID); !errors.Is(err, inbound.ErrNotFound) {
		t.Fatalf("foreign owner: %v", err)
	}
	if _, err = svc.SetFindings(ctx, p, r.ID, ids.New(), []finding.Selection{{FindingID: candidate.ID, Section: finding.Confirmed}}); !errors.Is(err, finding.ErrNotVerified) {
		t.Fatalf("confirmed candidate: %v", err)
	}
	if _, err = svc.SetFindings(ctx, p, r.ID, ids.New(), []finding.Selection{
		{FindingID: verified.ID, Section: finding.Confirmed}, {FindingID: candidate.ID, Section: finding.Candidate},
	}); err != nil {
		t.Fatal(err)
	}
	findings := persistence.NewFindingRepo(pool)
	if state, err := findings.DerivedReportStatus(ctx, verified.ID); err != nil || state != finding.ReportInDraft {
		t.Fatalf("draft status: %q %v", state, err)
	}
	list, _, err := svc.List(ctx, p, verified.AssessmentID, finding.Draft, inbound.PageInput{Limit: 1, Descending: true})
	if err != nil || len(list) != 1 || list[0].ID != r.ID {
		t.Fatalf("list draft: %+v %v", list, err)
	}
	if _, err = svc.Generate(ctx, p, r.ID, ids.New()); err != nil {
		t.Fatal(err)
	}
	e.sink.failRequire.Store(true)
	data, err := svc.Export(ctx, p, r.ID, ids.New())
	e.sink.failRequire.Store(false)
	if len(data) != 0 || !errors.Is(err, outbound.ErrAuditNotRecorded) {
		t.Fatalf("failed audit released %d bytes, error %v", len(data), err)
	}
	data, err = svc.Export(ctx, p, r.ID, ids.New())
	if err != nil {
		t.Fatal(err)
	}
	confirmed, unverified, ok := bytes.Cut(data, []byte("## Unverified candidates\n"))
	if !ok || bytes.Contains(confirmed, []byte(in.Title)) || !bytes.Contains(unverified, []byte(in.Title)) ||
		bytes.Contains(data, []byte("fixture-export-secret")) || !bytes.Contains(confirmed, []byte("SHA-256")) {
		t.Fatalf("unsafe report output: %s", data)
	}
	if count := e.events(t, "report.exported", audit.Denied); count != 1 {
		t.Fatalf("denied export events = %d", count)
	}
	if count := e.events(t, "report.exported", audit.Success); count != 1 {
		t.Fatalf("export success events = %d", count)
	}
	final, err := svc.Finalize(ctx, p, r.ID, ids.New())
	if err != nil || final.State != finding.Final || final.FinalizedAt == nil {
		t.Fatalf("finalize: %+v %v", final, err)
	}
	if _, err = svc.SetFindings(ctx, p, r.ID, ids.New(), []finding.Selection{}); !errors.Is(err, finding.ErrConflict) {
		t.Fatalf("editing final report: %v", err)
	}
	if state, err := findings.DerivedReportStatus(ctx, verified.ID); err != nil || state != finding.ReportInFinal {
		t.Fatalf("final status: %q %v", state, err)
	}
	if _, err := svc.SetFindings(ctx, p, r.ID, ids.New(), []finding.Selection{}); !errors.Is(err, finding.ErrConflict) {
		t.Fatalf("final report mutation: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, final.StorageKey), []byte("altered fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if exported, err := svc.Export(ctx, p, r.ID, ids.New()); len(exported) != 0 || !errors.Is(err, finding.ErrConflict) {
		t.Fatalf("tampered report released %d bytes: %v", len(exported), err)
	}

}
