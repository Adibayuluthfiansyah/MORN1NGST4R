package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/middleware"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/response"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
)

type Workflow struct{ uc inbound.Workflow }

func NewWorkflow(uc inbound.Workflow) *Workflow { return &Workflow{uc: uc} }

func workflowFail(c *gin.Context, err error) {
	switch {
	case errors.Is(err, inbound.ErrForbidden), errors.Is(err, finding.ErrActorForbidden):
		response.Error(c, http.StatusForbidden, response.CodeForbidden)
	case errors.Is(err, finding.ErrInvalidTransition), errors.Is(err, finding.ErrValidationRequired),
		errors.Is(err, finding.ErrReasonRequired):
		response.Error(c, http.StatusConflict, response.CodeConflictState)
	default:
		fail(c, err)
	}
}

func (h *Workflow) CaptureEvidence(c *gin.Context) {
	var in inbound.CaptureWorkflowEvidenceReq
	if !bind(c, &in) {
		return
	}
	record, err := h.uc.CaptureWorkflowEvidence(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, evidenceBody(record))
}

func (h *Workflow) ImportObservations(c *gin.Context) {
	var in inbound.ImportWorkflowObservationsReq
	if !bind(c, &in) {
		return
	}
	count, err := h.uc.ImportWorkflowObservations(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"observations": count})
}

func (h *Workflow) ReadInventorySource(c *gin.Context) {
	item, err := h.uc.ReadInventorySource(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *Workflow) ListPrograms(c *gin.Context) {
	items, err := h.uc.ListPrograms(c.Request.Context(), middleware.PrincipalOf(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Workflow) CreateProgram(c *gin.Context) {
	var in inbound.CreateProgramReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.CreateProgram(c.Request.Context(), middleware.PrincipalOf(c), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (h *Workflow) ListTargets(c *gin.Context) {
	items, err := h.uc.ListTargets(c.Request.Context(), middleware.PrincipalOf(c), c.Param("programId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Workflow) CreateTarget(c *gin.Context) {
	var in inbound.CreateTargetReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.CreateTarget(c.Request.Context(), middleware.PrincipalOf(c), c.Param("programId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (h *Workflow) ListScopeVersions(c *gin.Context) {
	items, err := h.uc.ListScopeVersions(c.Request.Context(), middleware.PrincipalOf(c), c.Param("programId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Workflow) PublishScopeVersion(c *gin.Context) {
	var in inbound.PublishScopeReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.PublishScopeVersion(c.Request.Context(), middleware.PrincipalOf(c), c.Param("programId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (h *Workflow) ListAssessments(c *gin.Context) {
	items, err := h.uc.ListAssessments(c.Request.Context(), middleware.PrincipalOf(c), c.Param("programId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Workflow) CreateAssessment(c *gin.Context) {
	var in inbound.CreateAssessmentReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.CreateAssessment(c.Request.Context(), middleware.PrincipalOf(c), c.Param("programId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (h *Workflow) GetAssessmentStatus(c *gin.Context) {
	item, err := h.uc.GetAssessmentStatus(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *Workflow) RecordTargetValidation(c *gin.Context) {
	var in inbound.RecordTargetValidationReq
	if !bind(c, &in) {
		return
	}
	id, err := h.uc.RecordTargetValidation(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id, "status": "current"})
}

func (h *Workflow) TransitionAssessment(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var in struct {
			Reason string `json:"reason"`
		}
		if !bind(c, &in) {
			return
		}
		item, err := h.uc.TransitionAssessment(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"), action, in.Reason, requestID(c))
		if err != nil {
			workflowFail(c, err)
			return
		}
		c.JSON(http.StatusOK, item)
	}
}

func (h *Workflow) ListAssets(c *gin.Context) {
	items, err := h.uc.ListAssets(c.Request.Context(), middleware.PrincipalOf(c), c.Param("programId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Workflow) PromoteAsset(c *gin.Context) {
	var in struct {
		AssessmentID string `json:"assessmentId"`
	}
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.PromoteAsset(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assetId"), in.AssessmentID, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *Workflow) ListFindings(c *gin.Context) {
	items, err := h.uc.ListFindings(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Workflow) CreateFinding(c *gin.Context) {
	var in inbound.CreateFindingReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.CreateFinding(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (h *Workflow) SubmitFindingForReview(c *gin.Context) {
	var in struct {
		Reason string `json:"reason"`
	}
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.SubmitFindingForReview(c.Request.Context(), middleware.PrincipalOf(c), c.Param("findingId"), in.Reason, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *Workflow) ReviewFindingOutcome(c *gin.Context) {
	var in inbound.FindingReviewOutcomeReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.ReviewFindingOutcome(c.Request.Context(), middleware.PrincipalOf(c), c.Param("findingId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *Workflow) ListFindingValidations(c *gin.Context) {
	items, err := h.uc.ListFindingValidations(c.Request.Context(), middleware.PrincipalOf(c), c.Param("findingId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Workflow) RecordFindingValidation(c *gin.Context) {
	var in inbound.FindingValidationReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.RecordFindingValidation(c.Request.Context(), middleware.PrincipalOf(c), c.Param("findingId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (h *Workflow) VerifyFinding(c *gin.Context) {
	var in inbound.VerifyFindingReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.VerifyFinding(c.Request.Context(), middleware.PrincipalOf(c), c.Param("findingId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *Workflow) ReopenFinding(c *gin.Context) {
	var in struct {
		Reason string `json:"reason"`
	}
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.ReopenFinding(c.Request.Context(), middleware.PrincipalOf(c), c.Param("findingId"), in.Reason, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *Workflow) ListAIProviders(c *gin.Context) {
	items, err := h.uc.ListAIProviders(c.Request.Context(), middleware.PrincipalOf(c), c.Query("programId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (h *Workflow) RequestAIAnalysis(c *gin.Context) {
	var in inbound.RequestAIAnalysisReq
	if !bind(c, &in) {
		return
	}
	item, err := h.uc.RequestAIAnalysis(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"), in, requestID(c))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (h *Workflow) ListAIOutputs(c *gin.Context) {
	items, err := h.uc.ListAIOutputs(c.Request.Context(), middleware.PrincipalOf(c), c.Param("assessmentId"))
	if err != nil {
		workflowFail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}
