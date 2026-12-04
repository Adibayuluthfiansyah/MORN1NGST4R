// Package router builds the HTTP handler of the server. It is the only place
// that creates the Gin engine, so Gin does not appear in any other package of
// the process (structure.md section 7).
package router

import (
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/handlers"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/middleware"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/request"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/inbound/http/response"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
)

const BasePath = "/api/v1"

type Deps struct {
	Health inbound.Health
	// Auth is nil only in tests of the health routes. Without it no
	// authentication route exists.
	Auth inbound.Auth
	// Evidence is nil when the server runs without a database or an evidence
	// directory. Without it no evidence route exists.
	Evidence inbound.Evidence
	// Alerts serves INT-02 (POST /api/v1/system-alerts/{alertId}/clear, TD-M5-03).
	Alerts   inbound.Alerts
	Reports  inbound.ReportService
	Workflow inbound.Workflow
	// AllowedHosts is the exact Host allow-list. Empty denies everything.
	AllowedHosts []string
	// AllowedOrigins is the exact Origin allow-list of state-changing requests.
	AllowedOrigins []string
	Logger         *slog.Logger
}

func New(d Deps) http.Handler { return build(d) }

// build assembles the engine. afterRecovery handlers run directly after the
// Recovery middleware. Tests use it to prove that Recovery wraps everything
// below it.
func build(d Deps, afterRecovery ...gin.HandlerFunc) *gin.Engine {
	logger := d.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	// Nobody is a trusted proxy, and a request either matches a route exactly
	// or is a 404: forwarded headers and redirects never change the Host or the
	// path that a check saw.
	if err := engine.SetTrustedProxies(nil); err != nil {
		panic("router: " + err.Error())
	}
	engine.RedirectTrailingSlash = false
	engine.RedirectFixedPath = false
	engine.HandleMethodNotAllowed = true

	// Recovery is outermost, so no middleware below it can panic outside it. The
	// Host allow-list runs before routing, so an unknown path from a foreign
	// Host is still a 403.
	chain := []gin.HandlerFunc{middleware.Recovery(logger)}
	chain = append(chain, afterRecovery...)
	chain = append(chain,
		middleware.RequestID(),
		middleware.SecurityHeaders(),
		middleware.AccessLog(logger),
		middleware.AllowedHosts(d.AllowedHosts),
	)
	engine.Use(chain...)

	health := handlers.NewHealth(d.Health)
	v1 := engine.Group(BasePath)
	v1.GET("/health/live", health.Live)
	v1.GET("/health/ready", health.Ready)
	if d.Auth != nil {
		authRoutes(v1, d)
	}

	engine.NoRoute(func(c *gin.Context) {
		response.Error(c, http.StatusNotFound, response.CodeNotFound)
	})
	allow := allowedMethods(engine)
	engine.NoMethod(func(c *gin.Context) {
		if m := allow(c.Request.URL.Path); m != "" {
			c.Header("Allow", m)
		}
		response.Error(c, http.StatusMethodNotAllowed, response.CodeMethodNotAllowed)
	})
	return engine
}

// authRoutes registers the routes of docs/design/api/endpoint-specification.md
// section "Authentication and account", with the checks in the order of
// authentication-and-authorization.md section 2.
func authRoutes(v1 *gin.RouterGroup, d Deps) {
	h := handlers.NewAuth(d.Auth)
	var (
		perClient   = middleware.RateLimitClient(middleware.NewLimiter(30, time.Minute))
		perClientRd = middleware.RateLimitClient(middleware.NewLimiter(300, time.Minute))
		readLimit   = middleware.RateLimitSession(middleware.NewLimiter(300, time.Minute))
		writeLimit  = middleware.RateLimitSession(middleware.NewLimiter(60, time.Minute))
		reauthLimit = middleware.RateLimitSession(middleware.NewLimiter(30, time.Minute))
		jsonBody    = middleware.JSONBody(request.AuthBodyLimit)
		origin      = middleware.Origin(d.AllowedOrigins)
		anonCSRF    = middleware.CSRFAnon(d.Auth)
		session     = middleware.Session(d.Auth)
		sessionCSRF = middleware.CSRFSession()
		gate        = middleware.RecoveryGate(d.Auth)
	)

	// These two work while recovery is required.
	v1.GET("/session", perClientRd, h.State)
	v1.POST("/system/recovery/reconcile", jsonBody, perClient, origin, anonCSRF, h.Reconcile)

	g := v1.Group("", gate)
	g.POST("/setup/account", jsonBody, perClient, origin, anonCSRF, h.Setup)
	g.POST("/session/login", jsonBody, perClient, origin, anonCSRF, h.Login)
	g.POST("/recovery/reset", jsonBody, perClient, origin, anonCSRF, h.ResetPassword)

	g.GET("/sessions", session, readLimit, h.List)
	g.POST("/session/logout", session, writeLimit, origin, sessionCSRF, h.Logout)
	g.POST("/sessions/:sessionId/revoke", session, writeLimit, origin, sessionCSRF, h.Revoke)
	g.POST("/session/reauthenticate", jsonBody, session, reauthLimit, origin, sessionCSRF, h.Reauthenticate)
	g.POST("/account/password", jsonBody, session, writeLimit, origin, sessionCSRF, h.ChangePassword)
	g.POST("/account/recovery-code", jsonBody, session, writeLimit, origin, sessionCSRF, h.RotateRecoveryCode)

	if d.Evidence != nil {
		ev := handlers.NewEvidence(d.Evidence)
		downloadLimit := middleware.RateLimitSession(middleware.NewLimiter(30, time.Minute))
		g.GET("/assessments/:assessmentId/evidence", session, readLimit, ev.List)
		g.GET("/evidence/:evidenceId", session, readLimit, ev.Get)
		g.POST("/evidence/:evidenceId/integrity-checks", session, writeLimit, origin, sessionCSRF, ev.Check)
		g.GET("/evidence/:evidenceId/integrity-checks", session, readLimit, ev.Checks)
		g.GET("/evidence/:evidenceId/content", session, downloadLimit, ev.Content)
	}
	if d.Reports != nil {
		r := handlers.NewReports(d.Reports)
		downloadLimit := middleware.RateLimitSession(middleware.NewLimiter(30, time.Minute))
		g.POST("/assessments/:assessmentId/reports", jsonBody, session, writeLimit, origin, sessionCSRF, r.Create)
		g.GET("/assessments/:assessmentId/reports", session, readLimit, r.List)
		g.GET("/reports/:reportId", session, readLimit, r.Get)
		g.PUT("/reports/:reportId/findings", jsonBody, session, writeLimit, origin, sessionCSRF, r.SetFindings)
		g.POST("/reports/:reportId/generate", jsonBody, session, writeLimit, origin, sessionCSRF, r.Generate)
		g.POST("/reports/:reportId/finalize", jsonBody, session, writeLimit, origin, sessionCSRF, r.Finalize)
		g.GET("/reports/:reportId/content", session, downloadLimit, r.Export)
	}
	if d.Alerts != nil {
		al := handlers.NewAlerts(d.Alerts)
		g.POST("/system-alerts/:alertId/clear", jsonBody, session, writeLimit, origin, sessionCSRF, al.Clear)
	}
	if d.Workflow != nil {
		wf := handlers.NewWorkflow(d.Workflow)
		g.POST("/assessments/:assessmentId/evidence", session, writeLimit, origin, sessionCSRF, middleware.JSONBody(128<<10), wf.CaptureEvidence)
		g.POST("/assessments/:assessmentId/observations/import", session, writeLimit, origin, sessionCSRF, middleware.JSONBody(256<<10), wf.ImportObservations)
		g.GET("/assessments/:assessmentId/inventory-source", session, readLimit, wf.ReadInventorySource)
		g.GET("/programs", session, readLimit, wf.ListPrograms)
		g.POST("/programs", jsonBody, session, writeLimit, origin, sessionCSRF, wf.CreateProgram)
		g.GET("/programs/:programId/targets", session, readLimit, wf.ListTargets)
		g.POST("/programs/:programId/targets", jsonBody, session, writeLimit, origin, sessionCSRF, wf.CreateTarget)
		g.GET("/programs/:programId/scope-versions", session, readLimit, wf.ListScopeVersions)
		g.POST("/programs/:programId/scope-versions", jsonBody, session, writeLimit, origin, sessionCSRF, wf.PublishScopeVersion)
		g.GET("/programs/:programId/assessments", session, readLimit, wf.ListAssessments)
		g.POST("/programs/:programId/assessments", jsonBody, session, writeLimit, origin, sessionCSRF, wf.CreateAssessment)
		g.GET("/assessments/:assessmentId/status", session, readLimit, wf.GetAssessmentStatus)
		g.POST("/assessments/:assessmentId/target-validations", jsonBody, session, writeLimit, origin, sessionCSRF, wf.RecordTargetValidation)
		g.POST("/assessments/:assessmentId/ready", jsonBody, session, writeLimit, origin, sessionCSRF, wf.TransitionAssessment("ready"))
		g.POST("/assessments/:assessmentId/start", jsonBody, session, writeLimit, origin, sessionCSRF, wf.TransitionAssessment("start"))
		g.POST("/assessments/:assessmentId/pause", jsonBody, session, writeLimit, origin, sessionCSRF, wf.TransitionAssessment("pause"))
		g.POST("/assessments/:assessmentId/resume", jsonBody, session, writeLimit, origin, sessionCSRF, wf.TransitionAssessment("resume"))
		g.POST("/assessments/:assessmentId/complete", jsonBody, session, writeLimit, origin, sessionCSRF, wf.TransitionAssessment("complete"))
		g.POST("/assessments/:assessmentId/cancel", jsonBody, session, writeLimit, origin, sessionCSRF, wf.TransitionAssessment("cancel"))
		g.GET("/programs/:programId/assets", session, readLimit, wf.ListAssets)
		g.POST("/assets/:assetId/promote", jsonBody, session, writeLimit, origin, sessionCSRF, wf.PromoteAsset)
		g.GET("/assessments/:assessmentId/findings", session, readLimit, wf.ListFindings)
		g.POST("/assessments/:assessmentId/findings", jsonBody, session, writeLimit, origin, sessionCSRF, wf.CreateFinding)
		g.POST("/findings/:findingId/submit-for-review", jsonBody, session, writeLimit, origin, sessionCSRF, wf.SubmitFindingForReview)
		g.POST("/findings/:findingId/review-outcome", jsonBody, session, writeLimit, origin, sessionCSRF, wf.ReviewFindingOutcome)
		g.GET("/findings/:findingId/validations", session, readLimit, wf.ListFindingValidations)
		g.POST("/findings/:findingId/validations", jsonBody, session, writeLimit, origin, sessionCSRF, wf.RecordFindingValidation)
		g.POST("/findings/:findingId/verify", jsonBody, session, writeLimit, origin, sessionCSRF, wf.VerifyFinding)
		g.POST("/findings/:findingId/reopen", jsonBody, session, writeLimit, origin, sessionCSRF, wf.ReopenFinding)
		g.GET("/ai-providers", session, readLimit, wf.ListAIProviders)
		g.POST("/assessments/:assessmentId/ai-tasks", jsonBody, session, writeLimit, origin, sessionCSRF, wf.RequestAIAnalysis)
		g.GET("/assessments/:assessmentId/ai-outputs", session, readLimit, wf.ListAIOutputs)
	}
}

// allowedMethods returns a function that maps a request path to the Allow header
// of the routes that match it, parameters included.
func allowedMethods(engine *gin.Engine) func(path string) string {
	type route struct {
		segments []string
		method   string
	}
	var routes []route
	for _, r := range engine.Routes() {
		routes = append(routes, route{strings.Split(r.Path, "/"), r.Method})
	}
	return func(path string) string {
		parts := strings.Split(path, "/")
		var methods []string
		for _, r := range routes {
			if len(r.segments) != len(parts) {
				continue
			}
			match := true
			for i, seg := range r.segments {
				if !strings.HasPrefix(seg, ":") && seg != parts[i] || strings.HasPrefix(seg, ":") && parts[i] == "" {
					match = false
					break
				}
			}
			if match {
				methods = append(methods, r.method)
			}
		}
		sort.Strings(methods)
		return strings.Join(methods, ", ")
	}
}
