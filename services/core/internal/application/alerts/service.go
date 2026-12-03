// Package alerts implements INT-02 (POST /api/v1/system-alerts/{alertId}/clear,
// TD-M5-03): clearing an audit_retry_exhausted alert only after a probe write
// of system_alert.cleared through AuditSink.Require succeeds in the same transaction.
package alerts

import (
	"context"
	"errors"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type Deps struct {
	Store outbound.SystemAlertStore
	Tx    outbound.Transactor
	Audit outbound.AuditSink
	NewID func() string
}

type Service struct {
	d Deps
}

func New(d Deps) *Service {
	return &Service{d: d}
}

var _ inbound.Alerts = (*Service)(nil)

// Clear clears alertID in one transaction. For audit_retry_exhausted alerts,
// the probe write of system_alert.cleared through AuditSink.Require runs first;
// if it fails, the transaction rolls back, ErrAlertCauseUnresolved is returned,
// and the alert stays open (TD-M5-03).
func (s *Service) Clear(ctx context.Context, p inbound.Principal, alertID, reason, requestID string) (inbound.SystemAlertView, error) {
	if p == nil || !p.Actor().IsHuman() {
		return inbound.SystemAlertView{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return inbound.SystemAlertView{}, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return inbound.SystemAlertView{}, errors.New("alerts: reason is required")
	}

	var cleared outbound.SystemAlertRecord
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		rec, gerr := s.d.Store.GetAlertForUpdate(txCtx, alertID)
		if gerr != nil {
			return gerr
		}
		if rec.ClearedAt != nil {
			return outbound.ErrAlertAlreadyCleared
		}
		ev, aerr := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "system_alert.cleared",
			Outcome:   audit.Success,
			RequestID: requestID,
			Subject:   audit.Subject{EntityType: "system_alert", EntityID: alertID},
			Detail:    map[string]any{"kind": rec.Kind, "note": reason},
		})
		if aerr != nil {
			return aerr
		}
		// Probe write through AuditSink.Require in the same transaction (TD-M5-03).
		if rerr := s.d.Audit.Require(txCtx, ev); rerr != nil {
			if rec.Kind == "audit_retry_exhausted" {
				return outbound.ErrAlertCauseUnresolved
			}
			return rerr
		}
		updated, cerr := s.d.Store.ClearAlert(txCtx, alertID, p.UserID())
		if cerr != nil {
			return cerr
		}
		cleared = updated
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, outbound.ErrAlertNotFound):
			return inbound.SystemAlertView{}, inbound.ErrAlertNotFound
		case errors.Is(err, outbound.ErrAlertAlreadyCleared):
			return inbound.SystemAlertView{}, inbound.ErrAlertAlreadyCleared
		case errors.Is(err, outbound.ErrAlertCauseUnresolved):
			return inbound.SystemAlertView{}, inbound.ErrAlertCauseUnresolved
		}
		return inbound.SystemAlertView{}, err
	}
	return inbound.SystemAlertView{
		ID:        cleared.ID,
		Kind:      cleared.Kind,
		Detail:    cleared.Detail,
		CreatedAt: cleared.CreatedAt,
		ClearedAt: cleared.ClearedAt,
		ClearedBy: cleared.ClearedBy,
	}, nil
}
