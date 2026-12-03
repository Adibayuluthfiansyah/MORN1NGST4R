package handlers

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/middleware"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/response"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
)

type Reports struct{ uc inbound.ReportService }

func NewReports(uc inbound.ReportService) *Reports { return &Reports{uc: uc} }

func reportBody(r finding.Report) gin.H {
	found := make([]gin.H, 0, len(r.Members))
	for _, m := range r.Members {
		found = append(found, gin.H{"findingId": m.FindingID, "section": m.Section, "findingStatusAtInclusion": m.Status})
	}
	return gin.H{"id": r.ID, "assessmentId": r.AssessmentID, "title": r.Title, "state": r.State, "format": "markdown",
		"sha256": strPtr(hex.EncodeToString(r.SHA256)), "sizeBytes": r.Size, "createdAt": r.CreatedAt, "finalizedAt": r.FinalizedAt, "findings": found}
}

func reportFail(c *gin.Context, err error) {
	switch {
	case errors.Is(err, finding.ErrConflict):
		response.Error(c, http.StatusConflict, response.CodeConflictState)
	case errors.Is(err, finding.ErrNotVerified):
		response.Error(c, http.StatusConflict, response.CodeFindingNotVerified)
	case errors.Is(err, finding.ErrNotGenerated):
		response.Error(c, http.StatusConflict, response.CodeReportNotGenerated)
	case errors.Is(err, finding.ErrIdempotency):
		response.Error(c, http.StatusConflict, response.CodeIdempotencyConflict)
	default:
		fail(c, err)
	}
}

func (h *Reports) Create(c *gin.Context) {
	var in struct {
		Title string `json:"title"`
	}
	if !bind(c, &in) {
		return
	}
	keys := c.Request.Header.Values("Idempotency-Key")
	if len(keys) != 1 {
		response.Error(c, http.StatusBadRequest, response.CodeInvalidRequest)
		return
	}
	r, replayed, err := h.uc.Create(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"), in.Title, keys[0], requestID(c))
	if err != nil {
		reportFail(c, err)
		return
	}
	if replayed {
		c.Header("Idempotency-Replayed", "true")
	}
	c.JSON(http.StatusCreated, reportBody(r))
}

func (h *Reports) List(c *gin.Context) {
	if !onlyQuery(c, "limit", "cursor", "sort", "state") {
		return
	}
	page, ok := pageInput(c)
	if !ok {
		return
	}
	rows, info, err := h.uc.List(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"), c.Query("state"), page)
	if err != nil {
		reportFail(c, err)
		return
	}
	items := make([]gin.H, 0, len(rows))
	for _, row := range rows {
		items = append(items, reportBody(row))
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "page": pageBody(info)})
}

func (h *Reports) Get(c *gin.Context) {
	r, err := h.uc.Get(c.Request.Context(), middleware.PrincipalOf(c), c.Param("reportId"))
	if err != nil {
		reportFail(c, err)
		return
	}
	c.JSON(http.StatusOK, reportBody(r))
}

func (h *Reports) SetFindings(c *gin.Context) {
	var in struct {
		Findings []finding.Selection `json:"findings"`
	}
	if !bind(c, &in) {
		return
	}
	r, err := h.uc.SetFindings(c.Request.Context(), middleware.PrincipalOf(c), c.Param("reportId"), requestID(c), in.Findings)
	if err != nil {
		reportFail(c, err)
		return
	}
	c.JSON(http.StatusOK, reportBody(r))
}

func (h *Reports) Generate(c *gin.Context) { h.transition(c, h.uc.Generate) }
func (h *Reports) Finalize(c *gin.Context) { h.transition(c, h.uc.Finalize) }

func (h *Reports) transition(c *gin.Context, fn func(context.Context, inbound.Principal, string, string) (finding.Report, error)) {
	var in struct {
		Reason string `json:"reason"`
	}
	if !bind(c, &in) {
		return
	}
	r, err := fn(c.Request.Context(), middleware.PrincipalOf(c), c.Param("reportId"), requestID(c))
	if err != nil {
		reportFail(c, err)
		return
	}
	c.JSON(http.StatusOK, reportBody(r))
}

func (h *Reports) Export(c *gin.Context) {
	content, err := h.uc.Export(c.Request.Context(), middleware.PrincipalOf(c), c.Param("reportId"), requestID(c))
	if err != nil {
		reportFail(c, err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="assessment-report.md"`)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/octet-stream", content)
}
