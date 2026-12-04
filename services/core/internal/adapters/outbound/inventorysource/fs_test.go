package inventorysource

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFSReadProgramInventory(t *testing.T) {
	dir := t.TempDir()
	const id = "01950000-0000-7000-8000-000000000001"
	content := "api.example.test\nportal.example.test\n"
	if err := os.WriteFile(filepath.Join(dir, id+".txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := NewFS(dir)

	got, ok, err := fs.ReadProgramInventory(context.Background(), id)
	if err != nil || !ok || got != content {
		t.Fatalf("prepared read = %q, %v, %v", got, ok, err)
	}

	if _, ok, err := fs.ReadProgramInventory(context.Background(), "01950000-0000-7000-8000-000000000002"); err != nil || ok {
		t.Fatalf("missing read = %v, %v", ok, err)
	}

	// A path separator, dot, or space must never escape the configured directory.
	for _, bad := range []string{"../" + id, id + "/x", ".", ""} {
		if _, ok, err := fs.ReadProgramInventory(context.Background(), bad); err != nil || ok {
			t.Fatalf("unsafe id %q = %v, %v", bad, ok, err)
		}
	}

	// No configured directory means no source, not an error.
	if _, ok, err := NewFS("").ReadProgramInventory(context.Background(), id); err != nil || ok {
		t.Fatalf("unconfigured read = %v, %v", ok, err)
	}
}

func TestFSRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	const id = "01950000-0000-7000-8000-000000000003"
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("api.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, id+".txt")); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := NewFS(dir).ReadProgramInventory(context.Background(), id); err != nil || ok {
		t.Fatalf("symlink read = %q, %v, %v; want unavailable", got, ok, err)
	}
}

func TestFSRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	const id = "01950000-0000-7000-8000-000000000005"
	if err := os.WriteFile(filepath.Join(dir, id+".txt"), make([]byte, maxSourceBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := NewFS(dir).ReadProgramInventory(context.Background(), id); err != nil || ok {
		t.Fatalf("oversized read = %d bytes, %v, %v; want unavailable", len(got), ok, err)
	}
}
