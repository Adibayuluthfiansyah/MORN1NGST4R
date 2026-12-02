package addresspolicy_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
)

type ianaManifest struct {
	GeneratorVersion string `json:"generator_version"`
	IANALastUpdated  string `json:"iana_last_updated"`
	Files            []struct {
		Family    string `json:"family"`
		Filename  string `json:"filename"`
		SourceURL string `json:"source_url"`
		SHA256    string `json:"sha256"`
	} `json:"files"`
}

func TestIANASnapshotIntegrityAndGenerationParity(t *testing.T) {
	manifestPath := filepath.Join("iana", "MANIFEST.json")
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read MANIFEST.json: %v", err)
	}
	sumManifest := sha256.Sum256(rawManifest)
	if got := hex.EncodeToString(sumManifest[:]); got != addresspolicy.IANAManifestSHA256 {
		t.Fatalf("manifest SHA-256 mismatch: disk=%s generated=%s", got, addresspolicy.IANAManifestSHA256)
	}

	var m ianaManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		t.Fatalf("unmarshal MANIFEST.json: %v", err)
	}
	if m.IANALastUpdated != addresspolicy.IANARegistryLastUpdated {
		t.Fatalf("registry last updated mismatch: manifest=%q generated=%q", m.IANALastUpdated, addresspolicy.IANARegistryLastUpdated)
	}
	if len(m.Files) != 2 {
		t.Fatalf("expected 2 IANA files in manifest, got %d", len(m.Files))
	}

	var gotV4, gotV6 []addresspolicy.IANAEntry
	for _, f := range m.Files {
		raw, err := os.ReadFile(filepath.Join("iana", f.Filename))
		if err != nil {
			t.Fatalf("read %s: %v", f.Filename, err)
		}
		h := sha256.Sum256(raw)
		if hex.EncodeToString(h[:]) != f.SHA256 {
			t.Fatalf("%s SHA-256 mismatch: disk=%x manifest=%s", f.Filename, h, f.SHA256)
		}
		entries, err := addresspolicy.ParseIANACSV(raw, f.Family == "ipv4")
		if err != nil {
			t.Fatalf("ParseIANACSV(%s): %v", f.Filename, err)
		}
		if f.Family == "ipv4" {
			gotV4 = entries
		} else {
			gotV6 = entries
		}
	}

	if !reflect.DeepEqual(gotV4, addresspolicy.GeneratedIANAV4Entries()) {
		t.Fatalf("generated IPv4 table differs from committed CSV (disk=%d gen=%d)", len(gotV4), len(addresspolicy.GeneratedIANAV4Entries()))
	}
	if !reflect.DeepEqual(gotV6, addresspolicy.GeneratedIANAV6Entries()) {
		t.Fatalf("generated IPv6 table differs from committed CSV (disk=%d gen=%d)", len(gotV6), len(addresspolicy.GeneratedIANAV6Entries()))
	}
}
