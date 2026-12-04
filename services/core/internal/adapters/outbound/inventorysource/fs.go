// Package inventorysource reads a prepared, program-scoped offline inventory
// snapshot from an operator-configured directory. It never discovers hosts and
// never contacts a target: the operator places one flat text file, one host per
// line, at <dir>/<programId>.txt.
package inventorysource

import (
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/posix"
)

// maxSourceBytes matches the browser-side guard for an uploaded list.
const maxSourceBytes = 256 << 10

// safeProgramID accepts the opaque program identifier and nothing that could
// escape the configured directory (no path separators, dots, or spaces).
var safeProgramID = regexp.MustCompile(`^[0-9a-fA-F][0-9a-fA-F-]{0,63}$`)

// FS reads program inventory files from a configured directory.
type FS struct {
	dir string
	max int64
}

// NewFS constructs the adapter. An empty dir means no source is configured, and
// every read reports unavailable.
func NewFS(dir string) *FS { return &FS{dir: dir, max: maxSourceBytes} }

// ReadProgramInventory returns the file content when it exists. A missing file,
// an empty directory, or a rejected identifier is unavailable, not an error.
//
// Only a regular file is read. The open pins the configured directory with
// os.Root, refuses a symlink with O_NOFOLLOW, and does not wait for a writer
// with O_NONBLOCK, so a path swapped for a symlink, FIFO, or device between
// requests is refused instead of followed or blocked on.
func (f *FS) ReadProgramInventory(ctx context.Context, programID string) (string, bool, error) {
	if f == nil || f.dir == "" || !safeProgramID.MatchString(programID) {
		return "", false, nil
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	// ponytail: one flat file per program. Upgrade to a manifest or database
	// pointer when multiple named sources per program are actually needed.
	name := strings.ToLower(programID) + ".txt"
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	defer root.Close()
	// Reject the obvious case first; the open flags below still close the race
	// between this check and the open.
	entry, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	if !entry.Mode().IsRegular() {
		return "", false, nil
	}
	file, err := root.OpenFile(name, os.O_RDONLY|posix.NoFollow|posix.NonBlock, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		// An entry swapped for a symlink or special file between the check and the
		// open is refused by the flags above. Report it as unavailable, not an
		// outage, when the entry is still not a regular file.
		if entry, statErr := root.Lstat(name); statErr == nil && !entry.Mode().IsRegular() {
			return "", false, nil
		}
		return "", false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		// A FIFO, device, socket, or directory is not a prepared snapshot.
		return "", false, nil
	}
	data, err := io.ReadAll(io.LimitReader(file, f.max+1))
	if err != nil {
		return "", false, err
	}
	if int64(len(data)) > f.max {
		// Oversized sources are treated as not prepared rather than an outage.
		return "", false, nil
	}
	return string(data), true, nil
}
