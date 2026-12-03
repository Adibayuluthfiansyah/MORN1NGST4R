package credentials

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	keyring "github.com/zalando/go-keyring"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/posix"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const serviceName = "MORN1NGST4R"

var referencePattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type backend interface {
	Get(service, ref string) (string, error)
	Set(service, ref, secret string) error
	Delete(service, ref string) error
}

type desktopKeyring struct{}

func (desktopKeyring) Get(service, ref string) (string, error) { return keyring.Get(service, ref) }
func (desktopKeyring) Set(service, ref, secret string) error {
	return keyring.Set(service, ref, secret)
}
func (desktopKeyring) Delete(service, ref string) error { return keyring.Delete(service, ref) }

// Store is the Linux Secret Service credential adapter.
type Store struct {
	keyring    backend
	runtimeDir string
	busAddress string
}

var _ outbound.CredentialStore = (*Store)(nil)

// New captures the existing desktop session configuration. Access is checked
// before each operation so a lost bus fails closed.
func New() *Store {
	return &Store{
		keyring:    desktopKeyring{},
		runtimeDir: os.Getenv("XDG_RUNTIME_DIR"),
		busAddress: os.Getenv("DBUS_SESSION_BUS_ADDRESS"),
	}
}

func (s *Store) Get(ctx context.Context, ref string) ([]byte, error) {
	if err := s.preflight(ctx, ref); err != nil {
		return nil, err
	}
	value, err := s.keyring.Get(serviceName, ref)
	if err != nil {
		return nil, publicError(err)
	}
	if value == "" {
		return nil, outbound.ErrCredentialStoreUnavailable
	}
	return []byte(value), nil
}

func (s *Store) Put(ctx context.Context, ref string, secret []byte) error {
	if len(secret) == 0 {
		return outbound.ErrCredentialInvalid
	}
	if err := s.preflight(ctx, ref); err != nil {
		return err
	}
	return publicError(s.keyring.Set(serviceName, ref, string(secret)))
}

func (s *Store) Delete(ctx context.Context, ref string) error {
	if err := s.preflight(ctx, ref); err != nil {
		return err
	}
	return publicError(s.keyring.Delete(serviceName, ref))
}

func (s *Store) preflight(ctx context.Context, ref string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !referencePattern.MatchString(ref) {
		return outbound.ErrCredentialInvalid
	}
	if s == nil || s.keyring == nil || !filepath.IsAbs(s.runtimeDir) || filepath.Clean(s.runtimeDir) != s.runtimeDir ||
		strings.ContainsAny(s.runtimeDir, ",;%=\r\n\x00") {
		return outbound.ErrCredentialStoreUnavailable
	}
	socket := filepath.Join(s.runtimeDir, "bus")
	if s.busAddress != "unix:path="+socket {
		return outbound.ErrCredentialStoreUnavailable
	}
	if _, real := s.keyring.(desktopKeyring); real &&
		(os.Getenv("DBUS_SESSION_BUS_ADDRESS") != s.busAddress || os.Getenv("XDG_RUNTIME_DIR") != s.runtimeDir) {
		return outbound.ErrCredentialStoreUnavailable
	}
	if path, err := filepath.EvalSymlinks(s.runtimeDir); err != nil || path != s.runtimeDir {
		return outbound.ErrCredentialStoreUnavailable
	}
	dir, err := os.Lstat(s.runtimeDir)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0o700 || !ownedByCurrentUser(dir) {
		return outbound.ErrCredentialStoreUnavailable
	}
	fi, err := os.Lstat(socket)
	if err != nil || fi.Mode().Type() != os.ModeSocket || !ownedByCurrentUser(fi) {
		return outbound.ErrCredentialStoreUnavailable
	}
	return nil
}

func ownedByCurrentUser(fi os.FileInfo) bool {
	uid, ok := posix.Owner(fi)
	return ok && uid == posix.CurrentUser()
}

func publicError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, keyring.ErrNotFound) {
		return outbound.ErrCredentialNotFound
	}
	return outbound.ErrCredentialStoreUnavailable
}
