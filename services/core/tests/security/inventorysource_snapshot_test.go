package security_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/inventorysource"
)

// A prepared snapshot must never be a named pipe: reading it must not wait for
// a writer. The adapter lives under internal/adapters/outbound, where syscall
// is forbidden, so the FIFO is created here in the test package.
func TestInventorySourceRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	const id = "01950000-0000-7000-8000-000000000004"
	if err := syscall.Mkfifo(filepath.Join(dir, id+".txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, id+".txt")); err != nil {
		t.Fatal(err)
	}

	type result struct {
		got string
		ok  bool
		err error
	}
	done := make(chan result, 1)
	go func() {
		got, ok, err := inventorysource.NewFS(dir).ReadProgramInventory(context.Background(), id)
		done <- result{got, ok, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || r.ok || r.got != "" {
			t.Fatalf("fifo read = %q, %v, %v; want unavailable", r.got, r.ok, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fifo read blocked; a special file must be rejected without waiting")
	}
}
