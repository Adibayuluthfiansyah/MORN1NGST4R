package tools

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxBinaryBytes caps in-memory exact-bytes binary verification (128 MiB).
	MaxBinaryBytes = 128 << 20
)

var (
	ErrBinaryDigestMismatch = errors.New("tools: executable digest mismatch")
	ErrBinaryNotRegular     = errors.New("tools: executable is not a regular file")
	ErrBinaryTooLarge       = errors.New("tools: executable exceeds size limit")
)

// VerifiedBinary holds the exact in-memory bytes read from a single open file
// descriptor and verified against the pinned SHA-256 digest (S1.4 rule 4, S11).
// Passing these bytes (never re-opening the path) guarantees that post-hash
// rename or in-place overwrites on disk cannot alter executed bytes.
type VerifiedBinary struct {
	Path   string
	SHA256 string
	Bytes  []byte
}

// ReadAndVerifyBinary opens absPath once, verifies it is a regular non-symlink
// file, reads its bytes from that single FD up to MaxBinaryBytes, and verifies
// the SHA-256 digest in constant time.
func ReadAndVerifyBinary(absPath string, expectedSHA256 string) (VerifiedBinary, error) {
	if !filepath.IsAbs(absPath) || strings.Contains(absPath, "\x00") {
		return VerifiedBinary{}, fmt.Errorf("%w: path must be absolute", ErrInvalidManifest)
	}
	if !isValidSHA256Hex(expectedSHA256) {
		return VerifiedBinary{}, fmt.Errorf("%w: expected sha256 invalid", ErrInvalidManifest)
	}
	// Reject symlinks on the final path component before opening.
	lfi, err := os.Lstat(absPath)
	if err != nil {
		return VerifiedBinary{}, fmt.Errorf("lstat binary: %w", err)
	}
	if !lfi.Mode().IsRegular() {
		return VerifiedBinary{}, fmt.Errorf("%w: mode %v", ErrBinaryNotRegular, lfi.Mode())
	}

	f, err := os.Open(absPath)
	if err != nil {
		return VerifiedBinary{}, fmt.Errorf("open binary: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return VerifiedBinary{}, fmt.Errorf("fstat binary: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return VerifiedBinary{}, fmt.Errorf("%w: fd mode %v", ErrBinaryNotRegular, fi.Mode())
	}
	if fi.Size() > MaxBinaryBytes {
		return VerifiedBinary{}, fmt.Errorf("%w: %d > %d", ErrBinaryTooLarge, fi.Size(), MaxBinaryBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxBinaryBytes+1))
	if err != nil {
		return VerifiedBinary{}, fmt.Errorf("read binary: %w", err)
	}
	if int64(len(data)) > MaxBinaryBytes {
		return VerifiedBinary{}, fmt.Errorf("%w: read exceeded %d bytes", ErrBinaryTooLarge, MaxBinaryBytes)
	}

	sum := sha256.Sum256(data)
	gotHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(expectedSHA256)) != 1 {
		return VerifiedBinary{}, fmt.Errorf("%w: got %s want %s", ErrBinaryDigestMismatch, gotHex, expectedSHA256)
	}

	return VerifiedBinary{
		Path:   absPath,
		SHA256: gotHex,
		Bytes:  data,
	}, nil
}
