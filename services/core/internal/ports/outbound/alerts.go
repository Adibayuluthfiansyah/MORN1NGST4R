package outbound

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrAlertNotFound        = errors.New("system alert not found")
	ErrAlertAlreadyCleared  = errors.New("system alert already cleared")
	ErrAlertCauseUnresolved = errors.New("system alert cause is still unresolved")
)

// SystemAlertRecord is one row of morningstar.system_alerts.
type SystemAlertRecord struct {
	ID        string
	Kind      string
	Detail    json.RawMessage
	CreatedAt time.Time
	ClearedAt *time.Time
	ClearedBy string
}

// SystemAlertStore reads and clears persistent system alerts (INT-02, TD-M5-03).
type SystemAlertStore interface {
	GetAlertForUpdate(ctx context.Context, alertID string) (SystemAlertRecord, error)
	ClearAlert(ctx context.Context, alertID, clearedBy string) (SystemAlertRecord, error)
}
