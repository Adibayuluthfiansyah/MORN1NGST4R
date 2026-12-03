package credentials

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const ref = "018fc730-5e84-7834-8f6a-1bb651096ca1"

type fakeKeyring struct {
	calls int
	value string
	err   error
}

func (f *fakeKeyring) Get(_, _ string) (string, error) {
	f.calls++
	return f.value, f.err
}

func (f *fakeKeyring) Set(_, _, secret string) error {
	f.calls++
	f.value = secret
	return f.err
}

func (f *fakeKeyring) Delete(_, _ string) error {
	f.calls++
	f.value = ""
	return f.err
}

func TestCredentialPreflightRejectsUnsafeBusBeforeKeyring(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bus")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if err := os.Symlink(path, filepath.Join(dir, "linked-bus")); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"", "autolaunch:", "unix:abstract=unexpected", "unix:path=" + path + ";autolaunch:", "unix:path=" + filepath.Join(dir, "linked-bus")} {
		fake := &fakeKeyring{}
		s := Store{keyring: fake, runtimeDir: dir, busAddress: address}
		if _, err := s.Get(t.Context(), ref); !errors.Is(err, outbound.ErrCredentialStoreUnavailable) || fake.calls != 0 {
			t.Fatalf("unsafe preflight: err=%v calls=%d", err, fake.calls)
		}
	}
	fake := &fakeKeyring{value: "fixture"}
	s := Store{keyring: fake, runtimeDir: dir, busAddress: "unix:path=" + path}
	if data, err := s.Get(t.Context(), ref); err != nil || len(data) == 0 || fake.calls != 1 {
		t.Fatalf("valid socket: bytes=%d err=%v calls=%d", len(data), err, fake.calls)
	}
	fake.err = errors.New("synthetic backend details")
	if data, err := s.Get(t.Context(), ref); len(data) != 0 || !errors.Is(err, outbound.ErrCredentialStoreUnavailable) || strings.Contains(err.Error(), "synthetic backend details") {
		t.Fatalf("backend error was not safely mapped: bytes=%d err=%v", len(data), err)
	}
}

func TestDesktopAdapterRefusesWithoutSessionBus(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	s := New()
	if _, err := s.Get(t.Context(), ref); !errors.Is(err, outbound.ErrCredentialStoreUnavailable) {
		t.Fatalf("Get without bus = %v", err)
	}
	if err := s.Put(t.Context(), ref, []byte("fixture")); !errors.Is(err, outbound.ErrCredentialStoreUnavailable) {
		t.Fatalf("Put without bus = %v", err)
	}
	if err := s.Delete(t.Context(), ref); !errors.Is(err, outbound.ErrCredentialStoreUnavailable) {
		t.Fatalf("Delete without bus = %v", err)
	}
}

func TestDesktopSecretServiceRoundTrip(t *testing.T) {
	if os.Getenv("MORNINGSTAR_REQUIRE_SECRET_SERVICE_TESTS") != "1" {
		t.Skip("requires an unlocked desktop Secret Service with a disposable test item")
	}
	workDir := t.TempDir()
	t.Chdir(workDir)
	s := New()
	id := ids.New()
	canary := []byte("fixture-" + ids.New())
	if _, err := s.Get(t.Context(), id); !errors.Is(err, outbound.ErrCredentialNotFound) {
		t.Fatalf("fresh credential reference: %v", err)
	}
	t.Cleanup(func() {
		err := s.Delete(context.Background(), id)
		if err != nil && !errors.Is(err, outbound.ErrCredentialNotFound) {
			t.Errorf("cleanup disposable credential item: %v", err)
		}
	})
	if err := s.Put(t.Context(), id, canary); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(t.Context(), id)
	if err != nil || !bytes.Equal(got, canary) {
		t.Fatalf("desktop credential round trip: %v", err)
	}
	for _, value := range append(os.Environ(), os.Args...) {
		if strings.Contains(value, string(canary)) {
			t.Fatal("credential canary reached argv or environment")
		}
	}
	entries, err := os.ReadDir(workDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("credential operation wrote ordinary working files: count=%d err=%v", len(entries), err)
	}
	if err := s.Delete(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(t.Context(), id); !errors.Is(err, outbound.ErrCredentialNotFound) {
		t.Fatalf("after deletion: %v", err)
	}
}
