package outbound

import (
	"context"
	"errors"
)

var (
	ErrCredentialStoreUnavailable = errors.New("credential store unavailable; use an unlocked Linux Secret Service desktop session")
	ErrCredentialNotFound         = errors.New("credential not found")
	ErrCredentialInvalid          = errors.New("invalid credential reference or value")
)

// CredentialStore stores credentials under application-generated opaque references.
// Callers must not log returned bytes or persist them in a database.
type CredentialStore interface {
	Get(ctx context.Context, ref string) ([]byte, error)
	Put(ctx context.Context, ref string, secret []byte) error
	Delete(ctx context.Context, ref string) error
}
