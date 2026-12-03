package inbound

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

// SystemAlertView is the INT-02 response representation of a system alert.
type SystemAlertView struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	Detail    json.RawMessage `json:"detail"`
	CreatedAt time.Time       `json:"createdAt"`
	ClearedAt *time.Time      `json:"clearedAt,omitempty"`
	ClearedBy string          `json:"clearedBy,omitempty"`
}

// Alerts clears persistent system alerts (INT-02, TD-M5-03).
type Alerts interface {
	Clear(ctx context.Context, p Principal, alertID, reason, requestID string) (SystemAlertView, error)
}
