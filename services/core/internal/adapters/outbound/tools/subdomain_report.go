package tools

import (
	"errors"
	"fmt"
	"io"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
)

type subdomainReportRow struct {
	Host                string   `json:"host"`
	Input               string   `json:"input"`
	Source              string   `json:"source"`
	Sources             []string `json:"sources"`
	WildcardCertificate *bool    `json:"wildcard_certificate"`
}

// ReadSubdomainReport parses a saved passive report. It neither executes the
// producer nor verifies the claims it made about discovery sources.
func ReadSubdomainReport(r io.Reader, domain string) ([]string, error) {
	root, err := scope.ParseHost(domain)
	if err != nil || r == nil {
		return nil, errors.New("tools: a valid report domain and reader are required")
	}
	rows, err := ParseJSONL[subdomainReportRow](r, JSONLLimits{
		MaxLineBytes: 4096, MaxRecords: 1000, MaxTotalBytes: 1 << 20, MaxDepth: 4,
	})
	if err != nil {
		return nil, err
	}
	hosts := make([]string, 0, len(rows))
	for i, row := range rows {
		input, err := scope.ParseHost(row.Input)
		if err != nil || input != root {
			return nil, fmt.Errorf("tools: report row %d has a different input domain", i+1)
		}
		if row.WildcardCertificate != nil && *row.WildcardCertificate {
			continue
		}
		hosts = append(hosts, row.Host)
	}
	return hosts, nil
}
