package inbound

import (
	"context"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
)

type ReportService interface {
	Create(ctx context.Context, p Principal, assessmentID, title, key, requestID string) (finding.Report, bool, error)
	List(ctx context.Context, p Principal, assessmentID, state string, page PageInput) ([]finding.Report, PageInfo, error)
	Get(ctx context.Context, p Principal, id string) (finding.Report, error)
	SetFindings(ctx context.Context, p Principal, id, requestID string, selections []finding.Selection) (finding.Report, error)
	Generate(ctx context.Context, p Principal, id, requestID string) (finding.Report, error)
	Finalize(ctx context.Context, p Principal, id, requestID string) (finding.Report, error)
	Export(ctx context.Context, p Principal, id, requestID string) ([]byte, error)
}
