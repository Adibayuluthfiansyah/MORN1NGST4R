package bootstrap

import (
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	appfinding "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// NewFindingService composes the M22 lifecycle over the API role.
func NewFindingService(db *persistence.DB, sink outbound.AuditSink, verifier appfinding.EvidenceIntegrityVerifier, reauth inbound.Reauth) *appfinding.Service {
	store := db.Findings()
	return appfinding.New(appfinding.Deps{
		Store: store, EvidenceVerifier: verifier, Policy: db.Programs(), Reauth: reauth,
		Tx: db.Transactor(), Audit: sink, NewID: ids.New,
	})
}
