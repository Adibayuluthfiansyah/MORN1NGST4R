package inventory

import (
	"context"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// ImportSubdomainObservations saves an offline report as human-imported
// observations. It does not evaluate the findings for promotion.
func (s *Service) ImportSubdomainObservations(ctx context.Context, p inbound.Principal, programID, assessmentID, domain, requestID string, candidates []string) (int, error) {
	if p == nil || !p.Actor().IsHuman() || p.Actor().ID() != p.UserID() {
		return 0, outbound.ErrActorForbidden
	}
	root, err := scope.ParseHost(domain)
	if err != nil || programID == "" || assessmentID == "" || len(candidates) > 1000 ||
		s.d.ImportScope == nil || s.d.Store == nil || s.d.Tx == nil || s.d.Audit == nil || s.d.NewID == nil {
		return 0, outbound.ErrSubdomainImportDenied
	}
	seen := make(map[scope.Host]bool, len(candidates))
	hosts := make([]scope.Host, 0, len(candidates))
	for _, candidate := range candidates {
		host, err := scope.ParseHost(candidate)
		if err != nil || !strings.HasSuffix(string(host), "."+string(root)) {
			return 0, outbound.ErrSubdomainImportDenied
		}
		if !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return 0, err
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return 0, err
	}
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		if err := s.d.ImportScope.CheckSubdomainImportScope(txCtx, p.UserID(), programID, assessmentID, string(root)); err != nil {
			return err
		}
		if len(hosts) == 0 {
			return nil
		}
		for _, host := range hosts {
			if _, _, err := s.Ingest(txCtx, IngestInput{
				ProgramID: programID, AssessmentID: assessmentID, Kind: outbound.AssetDomain,
				CanonicalKey: string(host), Origin: "import",
			}); err != nil {
				return err
			}
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor: who, Action: "asset.imported", Outcome: audit.Success, RequestID: requestID,
			Subject: audit.Subject{ProgramID: programID, AssessmentID: assessmentID},
			Detail:  map[string]any{"observations": len(hosts)},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return 0, err
	}
	return len(hosts), nil
}
