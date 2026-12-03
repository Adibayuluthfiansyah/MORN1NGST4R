package outbound

import (
	"context"
	"errors"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
)

var ErrReportNotFound = errors.New("report: resource not found")

type ReportStore interface {
	Assessment(ctx context.Context, owner, assessmentID string, lock bool) (programID, state string, archived bool, err error)
	LockCreate(ctx context.Context, owner, assessmentID, fingerprint string) (reportID, originalBodyDigest string, err error)
	InsertReport(ctx context.Context, owner string, r finding.Report) error
	Report(ctx context.Context, owner, id string, lock bool) (finding.Report, error)
	ListReports(ctx context.Context, owner, assessmentID, state, cursor string, descending bool, limit int) ([]finding.Report, error)
	DefaultReportSelections(ctx context.Context, assessmentID string) ([]finding.Selection, error)
	ReportMembers(ctx context.Context, id string) ([]finding.Member, error)
	ReplaceReportMembers(ctx context.Context, owner string, r finding.Report, selections []finding.Selection) error
	ValidateReportMembers(ctx context.Context, id string) error
	SetReportArtifact(ctx context.Context, id, key string, digest []byte, size int64) error
	FinalizeReport(ctx context.Context, id, owner string) error
}
