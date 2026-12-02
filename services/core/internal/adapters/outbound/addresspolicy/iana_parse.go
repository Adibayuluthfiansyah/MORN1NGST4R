package addresspolicy

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
)

// IANAEntry is one parsed prefix row from an IANA Special-Purpose Address
// Registry CSV (D-39). All special-purpose rows are denied by MORN1NGST4R
// unless an explicit lab exemption applies to a lab-eligible class (D-32, D-47).
type IANAEntry struct {
	Prefix            netip.Prefix
	Name              string
	RFC               string
	GloballyReachable string
}

// ParseIANACSV parses an IANA IPv4 or IPv6 Special-Purpose Address Registry CSV
// into a deterministically sorted slice of IANAEntry values (longest prefix
// first, then canonical prefix string). It fails closed on malformed rows or
// family mismatches.
func ParseIANACSV(raw []byte, wantV4 bool) ([]IANAEntry, error) {
	r := csv.NewReader(bytes.NewReader(raw))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("read csv header: %w", err)
	}
	if len(header) < 9 || strings.TrimSpace(header[0]) != "Address Block" {
		return nil, fmt.Errorf("unexpected IANA csv header: %v", header)
	}

	var out []IANAEntry
	rowNum := 1
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read csv row %d: %w", rowNum, err)
		}
		rowNum++
		if len(rec) < 9 {
			return nil, fmt.Errorf("row %d has %d columns, want >= 9", rowNum, len(rec))
		}
		blockCell := strings.TrimSpace(rec[0])
		if blockCell == "" {
			return nil, fmt.Errorf("row %d has empty address block", rowNum)
		}
		name := strings.TrimSpace(rec[1])
		rfc := strings.TrimSpace(rec[2])
		globalFlag := stripFootnote(rec[8])

		for _, part := range strings.Split(blockCell, ",") {
			token := stripFootnote(part)
			if token == "" {
				return nil, fmt.Errorf("row %d has empty prefix token in %q", rowNum, blockCell)
			}
			pfx, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, fmt.Errorf("row %d invalid prefix %q: %w", rowNum, token, err)
			}
			pfx = pfx.Masked()
			if wantV4 && !pfx.Addr().Is4() {
				return nil, fmt.Errorf("row %d prefix %s is not IPv4", rowNum, pfx)
			}
			if !wantV4 && !pfx.Addr().Is6() {
				return nil, fmt.Errorf("row %d prefix %s is not IPv6", rowNum, pfx)
			}
			out = append(out, IANAEntry{
				Prefix:            pfx,
				Name:              name,
				RFC:               rfc,
				GloballyReachable: globalFlag,
			})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("IANA csv produced zero entries")
	}

	// Longest-prefix-first for deterministic longest-prefix match.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Prefix.Bits() != out[j].Prefix.Bits() {
			return out[i].Prefix.Bits() > out[j].Prefix.Bits()
		}
		return out[i].Prefix.String() < out[j].Prefix.String()
	})
	return out, nil
}

func stripFootnote(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '['); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

// GeneratedIANAV4Entries returns a copy of the generated IPv4 IANA table.
func GeneratedIANAV4Entries() []IANAEntry {
	cp := make([]IANAEntry, len(ianaV4Entries))
	copy(cp, ianaV4Entries)
	return cp
}

// GeneratedIANAV6Entries returns a copy of the generated IPv6 IANA table.
func GeneratedIANAV6Entries() []IANAEntry {
	cp := make([]IANAEntry, len(ianaV6Entries))
	copy(cp, ianaV6Entries)
	return cp
}
