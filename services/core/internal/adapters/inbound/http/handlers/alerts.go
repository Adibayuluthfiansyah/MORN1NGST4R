package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/middleware"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/response"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
)

// Alerts serves INT-02 (POST /api/v1/system-alerts/{alertId}/clear, TD-M5-03).
type Alerts struct{ uc inbound.Alerts }

func NewAlerts(uc inbound.Alerts) *Alerts { return &Alerts{uc: uc} }

type clearAlertBody struct {
	Reason string `json:"reason"`
}

func (h *Alerts) Clear(c *gin.Context) {
	p := middleware.PrincipalOf(c)
	if p == nil {
		response.Error(c, http.StatusUnauthorized, response.CodeUnauthenticated)
		return
	}
	alertID := strings.TrimSpace(c.Param("alertId"))
	if alertID == "" {
		response.Error(c, http.StatusBadRequest, response.CodeInvalidRequest)
		return
	}
	var body clearAlertBody
	if !bind(c, &body) {
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		response.Error(c, http.StatusUnprocessableEntity, response.CodeValidationFailed)
		return
	}
	view, err := h.uc.Clear(c.Request.Context(), p, alertID, body.Reason, requestID(c))
	if err != nil {
		switch {
		case errors.Is(err, inbound.ErrAlertNotFound):
			response.Error(c, http.StatusNotFound, response.CodeNotFound)
		case errors.Is(err, inbound.ErrAlertAlreadyCleared):
			response.Error(c, http.StatusConflict, response.CodeConflictState)
		case errors.Is(err, inbound.ErrAlertCauseUnresolved):
			response.Error(c, http.StatusConflict, response.CodeAlertCauseUnresolved)
		default:
			response.Error(c, http.StatusInternalServerError, response.CodeInternal)
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"id": view.ID, "kind": view.Kind, "raisedAt": view.CreatedAt.UTC(), "clearedAt": view.ClearedAt,
	})
}
