package bootstrap

import (
	"context"
	"io"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/tools"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/inventory"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// ImportSubdomainReport composes the offline report reader and inventory use
// case over the API role pool. It has no executable or network transport.
func ImportSubdomainReport(ctx context.Context, db *persistence.DB, p inbound.Principal, programID, assessmentID, domain, requestID string, report io.Reader) (int, error) {
	if db == nil {
		return 0, outbound.ErrSubdomainImportDenied
	}
	hosts, err := tools.ReadSubdomainReport(report, domain)
	if err != nil {
		return 0, err
	}
	sink, err := db.AuditSink(auditRetryPolicy, nil)
	if err != nil {
		return 0, err
	}
	repo := db.Inventory()
	svc := inventory.New(inventory.Deps{
		Tx: db.Transactor(), Store: repo, ImportScope: repo, Audit: sink, NewID: ids.New,
	})
	return svc.ImportSubdomainObservations(ctx, p, programID, assessmentID, domain, requestID, hosts)
}
