// workflow.go composes the existing M16/M18/M20/M21/M22/M22b/M23 use
// cases behind the single inbound.Workflow port for the M24 browser UI.
package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/assessment"
	appevidence "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/evidence"
	appfinding "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/inventory"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/program"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/validation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/finding"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type workflowDeps struct {
	Audit      outbound.AuditSink
	Reads      outbound.WorkflowReadStore
	Programs   *program.Service
	Validation *validation.Service
	Assessment *assessment.Service
	Inventory  *inventory.Service
	Findings   *appfinding.Service
	Evidence   *appevidence.Service
	// InventorySource reads an operator-prepared offline snapshot. It never
	// discovers hosts or probes a target. Nil means no source is configured.
	InventorySource outbound.InventorySourceReader
	NewID           func() string
	Now             func() time.Time
}

type workflowService struct{ d workflowDeps }

var _ inbound.Workflow = (*workflowService)(nil)

func newWorkflowService(d workflowDeps) *workflowService {
	if d.Now == nil {
		d.Now = func() time.Time { return time.Now().UTC() }
	}
	return &workflowService{d: d}
}

func (s *workflowService) CaptureWorkflowEvidence(ctx context.Context, p inbound.Principal, assessmentID string, in inbound.CaptureWorkflowEvidenceReq, requestID string) (evidence.Record, error) {
	if err := requireHuman(p); err != nil {
		return evidence.Record{}, err
	}
	if s.d.Evidence == nil || s.d.Audit == nil {
		return evidence.Record{}, inbound.ErrNotFound
	}
	if _, err := s.d.Assessment.Get(ctx, p, assessmentID); err != nil {
		return evidence.Record{}, err
	}
	if strings.TrimSpace(in.Content) == "" || len(in.Content) > 16<<10 {
		return evidence.Record{}, &inbound.ValidationError{Fields: []inbound.FieldError{{Field: "content", Code: "invalid"}}}
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return evidence.Record{}, err
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return evidence.Record{}, err
	}
	item, err := s.d.Evidence.Capture(ctx, inbound.CaptureInput{
		AssessmentID: assessmentID, Content: []byte(in.Content), ContentType: "text/plain",
		Kind: evidence.KindNote, Origin: evidence.HumanEntered, Sensitivity: evidence.Normal,
		Actor: who, RequestID: requestID,
	})
	if err != nil {
		return evidence.Record{}, err
	}
	return s.d.Evidence.Get(ctx, p, item.ID())
}

func (s *workflowService) ImportWorkflowObservations(ctx context.Context, p inbound.Principal, assessmentID string, in inbound.ImportWorkflowObservationsReq, requestID string) (int, error) {
	if err := requireHuman(p); err != nil {
		return 0, err
	}
	if s.d.Inventory == nil {
		return 0, inbound.ErrNotFound
	}
	if len(in.Hosts) == 0 || len(in.Hosts) > 1000 {
		return 0, &inbound.ValidationError{Fields: []inbound.FieldError{{Field: "hosts", Code: "invalid"}}}
	}
	a, err := s.d.Assessment.Get(ctx, p, assessmentID)
	if err != nil {
		return 0, err
	}
	count, err := s.d.Inventory.ImportSubdomainObservations(ctx, p, a.ProgramID, a.ID, in.RootDomain, requestID, in.Hosts)
	if errors.Is(err, outbound.ErrSubdomainImportDenied) {
		return 0, inbound.ErrForbidden
	}
	return count, err
}

// ReadInventorySource returns the prepared offline inventory snapshot for the
// assessment's program. It enforces assessment ownership and never discovers or
// probes anything; a missing source is a normal "not prepared" answer.
func (s *workflowService) ReadInventorySource(ctx context.Context, p inbound.Principal, assessmentID string) (inbound.InventorySourceView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.InventorySourceView{}, err
	}
	a, err := s.d.Assessment.Get(ctx, p, assessmentID)
	if err != nil {
		return inbound.InventorySourceView{}, err
	}
	view := inbound.InventorySourceView{ProgramID: a.ProgramID, Reason: "not_prepared"}
	if s.d.InventorySource == nil {
		return view, nil
	}
	content, available, err := s.d.InventorySource.ReadProgramInventory(ctx, a.ProgramID)
	if err != nil {
		return inbound.InventorySourceView{}, err
	}
	if !available {
		return view, nil
	}
	view.Available = true
	view.Reason = ""
	view.Content = content
	return view, nil
}

func requireHuman(p inbound.Principal) error {
	if p == nil || !p.Actor().IsHuman() || p.UserID() == "" {
		return inbound.ErrUnauthenticated
	}
	return nil
}

func (s *workflowService) ListPrograms(ctx context.Context, p inbound.Principal) ([]inbound.ProgramView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	rows, err := s.d.Reads.ListProgramsByOwner(ctx, p.UserID())
	if err != nil {
		return nil, err
	}
	out := make([]inbound.ProgramView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.ProgramView{
			ID: r.ID, Name: r.Name, Description: r.Description, Status: r.Status,
			RulesVersionID: r.RulesVersionID, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

func (s *workflowService) CreateProgram(ctx context.Context, p inbound.Principal, in inbound.CreateProgramReq, requestID string) (inbound.ProgramView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.ProgramView{}, err
	}
	res, err := s.d.Programs.RegisterProgram(ctx, p, program.RegisterProgramInput{
		Name: in.Name, Description: in.Description, ReferenceURL: in.ReferenceURL, RulesText: in.RulesText, RequestID: requestID,
	})
	if err != nil {
		return inbound.ProgramView{}, err
	}
	rows, err := s.d.Reads.ListProgramsByOwner(ctx, p.UserID())
	if err != nil {
		return inbound.ProgramView{}, err
	}
	for _, row := range rows {
		if row.ID == res.ProgramID {
			return inbound.ProgramView{
				ID: row.ID, Name: row.Name, Description: row.Description,
				Status: row.Status, RulesVersionID: row.RulesVersionID, CreatedAt: row.CreatedAt,
			}, nil
		}
	}
	return inbound.ProgramView{}, inbound.ErrNotFound
}

func (s *workflowService) ListTargets(ctx context.Context, p inbound.Principal, programID string) ([]inbound.TargetView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	ok, _, err := s.d.Reads.ProgramOwnedBy(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, inbound.ErrNotFound
	}
	rows, err := s.d.Reads.ListTargetsByProgram(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	out := make([]inbound.TargetView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.TargetView{
			ID: r.ID, ProgramID: r.ProgramID, Kind: r.Kind, CanonicalValue: r.CanonicalValue, DisplayValue: r.DisplayValue, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

func (s *workflowService) CreateTarget(ctx context.Context, p inbound.Principal, programID string, in inbound.CreateTargetReq, requestID string) (inbound.TargetView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.TargetView{}, err
	}
	ok, status, err := s.d.Reads.ProgramOwnedBy(ctx, p.UserID(), programID)
	if err != nil {
		return inbound.TargetView{}, err
	}
	if !ok {
		return inbound.TargetView{}, inbound.ErrNotFound
	}
	if status == "archived" {
		return inbound.TargetView{}, inbound.ErrProgramArchived
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "domain" || kind == "host" {
		kind = "hostname"
	}
	if kind != "hostname" && kind != "ip" && kind != "cidr" {
		return inbound.TargetView{}, &inbound.ValidationError{Fields: []inbound.FieldError{{Field: "kind", Code: "invalid"}}}
	}
	rec, err := s.d.Programs.RegisterTarget(ctx, p, program.RegisterTargetInput{
		ProgramID: programID, Kind: kind, Value: in.Value, RequestID: requestID,
	})
	if err != nil {
		return inbound.TargetView{}, err
	}
	return inbound.TargetView{
		ID: rec.ID, ProgramID: rec.ProgramID, Kind: rec.Kind, CanonicalValue: rec.CanonicalValue, DisplayValue: rec.DisplayValue, CreatedAt: s.d.Now().UTC(),
	}, nil
}

func (s *workflowService) ListScopeVersions(ctx context.Context, p inbound.Principal, programID string) ([]inbound.ScopeVersionView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	ok, _, err := s.d.Reads.ProgramOwnedBy(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, inbound.ErrNotFound
	}
	rows, err := s.d.Reads.ListScopeVersionsByProgram(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	out := make([]inbound.ScopeVersionView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.ScopeVersionView{
			ID: r.ID, ProgramID: r.ProgramID, VersionNo: r.VersionNo, RulesVersionID: r.RulesVersionID, Reason: r.Reason, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

func parseRuleKind(k string) (scope.RuleKind, error) {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "domain", "host", "hostname":
		return scope.KindDomain, nil
	case "wildcard", "wildcard_domain":
		return scope.KindWildcard, nil
	case "ip":
		return scope.KindIP, nil
	case "cidr":
		return scope.KindCIDR, nil
	default:
		return 0, &inbound.ValidationError{Fields: []inbound.FieldError{{Field: "kind", Code: "invalid"}}}
	}
}

func (s *workflowService) PublishScopeVersion(ctx context.Context, p inbound.Principal, programID string, in inbound.PublishScopeReq, requestID string) (inbound.ScopeVersionView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.ScopeVersionView{}, err
	}
	ok, status, err := s.d.Reads.ProgramOwnedBy(ctx, p.UserID(), programID)
	if err != nil {
		return inbound.ScopeVersionView{}, err
	}
	if !ok {
		return inbound.ScopeVersionView{}, inbound.ErrNotFound
	}
	if status == "archived" {
		return inbound.ScopeVersionView{}, inbound.ErrProgramArchived
	}
	rulesVerID := strings.TrimSpace(in.RulesVersionID)
	if rulesVerID == "" {
		progs, err := s.d.Reads.ListProgramsByOwner(ctx, p.UserID())
		if err == nil {
			for _, pr := range progs {
				if pr.ID == programID {
					rulesVerID = pr.RulesVersionID
					break
				}
			}
		}
	}
	rules := make([]program.RuleInput, 0, len(in.Rules))
	for _, r := range in.Rules {
		rk, err := parseRuleKind(r.Kind)
		if err != nil {
			return inbound.ScopeVersionView{}, err
		}
		rules = append(rules, program.RuleInput{Kind: rk, Exclude: r.Exclude, Value: r.Value, Ports: r.Ports})
	}
	res, err := s.d.Programs.PublishScopeVersion(ctx, p, program.PublishScopeInput{
		ProgramID: programID, RulesVersionID: rulesVerID, Rules: rules, Reason: in.Reason, RequestID: requestID,
	})
	if err != nil {
		return inbound.ScopeVersionView{}, err
	}
	return inbound.ScopeVersionView{
		ID: res.ScopeVersionID, ProgramID: programID, VersionNo: res.VersionNo, RulesVersionID: rulesVerID,
		Reason: strings.TrimSpace(in.Reason), CreatedAt: s.d.Now().UTC(),
	}, nil
}

func (s *workflowService) ListAssessments(ctx context.Context, p inbound.Principal, programID string) ([]inbound.AssessmentView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	ok, _, err := s.d.Reads.ProgramOwnedBy(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, inbound.ErrNotFound
	}
	rows, err := s.d.Reads.ListAssessmentsByProgram(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	out := make([]inbound.AssessmentView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.AssessmentView{
			ID: r.ID, ProgramID: r.ProgramID, Name: r.Name, Description: r.Description, Status: r.Status,
			CurrentValidationID: r.CurrentValidationID, TargetCount: r.TargetCount, EvidenceCount: r.EvidenceCount,
			FindingCount: r.FindingCount, ReportCount: r.ReportCount, Version: r.Version, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

func (s *workflowService) CreateAssessment(ctx context.Context, p inbound.Principal, programID string, in inbound.CreateAssessmentReq, requestID string) (inbound.AssessmentView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.AssessmentView{}, err
	}
	ok, status, err := s.d.Reads.ProgramOwnedBy(ctx, p.UserID(), programID)
	if err != nil {
		return inbound.AssessmentView{}, err
	}
	if !ok {
		return inbound.AssessmentView{}, inbound.ErrNotFound
	}
	if status == "archived" {
		return inbound.AssessmentView{}, inbound.ErrProgramArchived
	}
	rec, err := s.d.Programs.CreateDraftAssessment(ctx, p, program.CreateDraftAssessmentInput{
		ProgramID: programID, Name: in.Name, Description: in.Description, TargetIDs: in.TargetIDs, RequestID: requestID,
	})
	if err != nil {
		return inbound.AssessmentView{}, err
	}
	view, err := s.GetAssessmentStatus(ctx, p, rec.ID)
	if err != nil {
		return inbound.AssessmentView{}, err
	}
	view.Description = rec.Description
	return view, nil
}

func (s *workflowService) GetAssessmentStatus(ctx context.Context, p inbound.Principal, assessmentID string) (inbound.AssessmentView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.AssessmentView{}, err
	}
	sum, err := s.d.Assessment.StatusSummary(ctx, p, assessmentID)
	if err != nil {
		return inbound.AssessmentView{}, err
	}
	findingCount := 0
	for _, n := range sum.FindingsByStatus {
		findingCount += n
	}
	return inbound.AssessmentView{
		ID: sum.AssessmentID, ProgramID: sum.ProgramID, Name: sum.Name, Status: sum.Status,
		CurrentValidationID: sum.CurrentValidationID, ValidationCurrent: sum.ValidationCurrent,
		TargetCount: sum.TargetCount, EvidenceCount: sum.EvidenceCount, FindingCount: findingCount,
		ReportCount: sum.ReportCount, Version: sum.Version, CreatedAt: sum.CreatedAt,
	}, nil
}

func (s *workflowService) RecordTargetValidation(ctx context.Context, p inbound.Principal, assessmentID string, in inbound.RecordTargetValidationReq, requestID string) (string, error) {
	if err := requireHuman(p); err != nil {
		return "", err
	}
	a, err := s.d.Assessment.Get(ctx, p, assessmentID)
	if err != nil {
		return "", err
	}
	svs, err := s.d.Reads.ListScopeVersionsByProgram(ctx, p.UserID(), a.ProgramID)
	if err != nil {
		return "", err
	}
	if len(svs) == 0 {
		return "", inbound.ErrConflictState
	}
	targets, err := s.d.Reads.ListAssessmentTargets(ctx, p.UserID(), a.ID)
	if err != nil {
		return "", err
	}
	if len(targets) == 0 {
		return "", inbound.ErrConflictState
	}
	ps, err := s.d.Programs.EvaluatorPolicyState(ctx, a.ProgramID)
	if err != nil {
		return "", err
	}
	port := in.Port
	if port == 0 {
		port = 443
	}
	attest := strings.ToLower(strings.TrimSpace(in.AttestationKind))
	if attest == "" {
		attest = "standard"
	}
	if attest != "standard" && attest != "lab" {
		return "", &inbound.ValidationError{Fields: []inbound.FieldError{{Field: "attestationKind", Code: "invalid"}}}
	}
	tInputs := make([]validation.TargetInput, 0, len(targets))
	for _, t := range targets {
		tInputs = append(tInputs, validation.TargetInput{TargetID: t.ID, CanonicalValue: t.CanonicalValue, Port: port})
	}
	rec, _, err := s.d.Validation.RecordValidation(ctx, p, validation.RecordValidationInput{
		ProgramID: a.ProgramID, AssessmentID: a.ID, ScopeVersionID: svs[0].ID, RulesVersionID: svs[0].RulesVersionID,
		PolicySnapshotHash: ps.PolicySnapshot, Targets: tInputs, AttestationKind: attest, RequestID: requestID,
	})
	if err != nil {
		return "", mapFindingError(err)
	}
	return rec.ID, nil
}

func (s *workflowService) TransitionAssessment(ctx context.Context, p inbound.Principal, assessmentID, action, reason, requestID string) (inbound.AssessmentView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.AssessmentView{}, err
	}
	if _, err := s.d.Assessment.Transition(ctx, p, assessment.TransitionInput{
		AssessmentID: assessmentID, Action: action, Reason: reason, RequestID: requestID,
	}); err != nil {
		return inbound.AssessmentView{}, mapFindingError(err)
	}
	return s.GetAssessmentStatus(ctx, p, assessmentID)
}

func (s *workflowService) ListAssets(ctx context.Context, p inbound.Principal, programID string) ([]inbound.AssetView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	ok, _, err := s.d.Reads.ProgramOwnedBy(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, inbound.ErrNotFound
	}
	rows, err := s.d.Reads.ListAssetsByProgram(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	out := make([]inbound.AssetView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.AssetView{
			ID: r.ID, ProgramID: r.ProgramID, Kind: r.Kind, CanonicalValue: r.CanonicalValue,
			ScopeDecision: r.ScopeDecision, Origin: r.Origin, LastSeenAt: r.LastSeenAt,
		})
	}
	return out, nil
}

func (s *workflowService) PromoteAsset(ctx context.Context, p inbound.Principal, assetID, assessmentID, requestID string) (inbound.AssetView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.AssetView{}, err
	}
	if s.d.Inventory == nil {
		return inbound.AssetView{}, errors.New("workflow: inventory service unavailable")
	}
	a, err := s.d.Assessment.Get(ctx, p, assessmentID)
	if err != nil {
		return inbound.AssetView{}, err
	}
	svs, err := s.d.Reads.ListScopeVersionsByProgram(ctx, p.UserID(), a.ProgramID)
	if err != nil || len(svs) == 0 {
		return inbound.AssetView{}, errors.New("workflow: scope version required before promotion")
	}
	// The caller only knows the asset id, so Host is omitted and the stored
	// asset defines the destination. A domain asset carries no port, and 443
	// is the platform-wide default for a missing port (validation, assessment,
	// inventory); a stored port still wins inside Promote.
	res, err := s.d.Inventory.Promote(ctx, p, inventory.PromoteInput{
		AssetID: assetID, Port: 443,
		ScopeReq: inbound.ScopeRequest{
			Point: scope.PointE4,
			Job:   outbound.JobRecord{ProgramID: a.ProgramID, AssessmentID: assessmentID, ScopeVersionID: svs[0].ID},
		},
		RequestID: requestID,
	})
	if err != nil {
		return inbound.AssetView{}, err
	}
	decision := "in_scope"
	if !res.Promoted {
		reasons := append([]string(nil), res.ScopeDecision.Verdict.Reasons...)
		if res.AddressReason != "" {
			reasons = append(reasons, res.AddressReason)
		}
		if len(reasons) == 0 {
			reasons = []string{"denied"}
		}
		decision = "denied:" + strings.Join(reasons, ",")
	}
	return inbound.AssetView{
		ID: res.Asset.ID, ProgramID: res.Asset.ProgramID, Kind: string(res.Asset.Kind), CanonicalValue: res.Asset.CanonicalKey,
		ScopeDecision: decision, Origin: res.Asset.Origin, LastSeenAt: res.Asset.LastObservedAt,
	}, nil
}

func (s *workflowService) ListFindings(ctx context.Context, p inbound.Principal, assessmentID string) ([]inbound.FindingView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	if _, err := s.d.Assessment.Get(ctx, p, assessmentID); err != nil {
		return nil, err
	}
	rows, err := s.d.Reads.ListFindingsByAssessment(ctx, p.UserID(), assessmentID)
	if err != nil {
		return nil, err
	}
	out := make([]inbound.FindingView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.FindingView{
			ID: r.ID, ProgramID: r.ProgramID, AssessmentID: r.AssessmentID, Title: r.Title,
			VulnerabilityClass: r.VulnerabilityClass, AssetID: r.AssetID, EndpointID: r.EndpointID,
			ParameterName: r.ParameterName, Description: r.Description, Origin: r.Origin,
			Status: r.Status, VerificationID: r.VerificationID, ReportStatus: r.ReportStatus,
			Version: r.Version, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

func (s *workflowService) CreateFinding(ctx context.Context, p inbound.Principal, assessmentID string, in inbound.CreateFindingReq, requestID string) (inbound.FindingView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.FindingView{}, err
	}
	a, err := s.d.Assessment.Get(ctx, p, assessmentID)
	if err != nil {
		return inbound.FindingView{}, err
	}
	assetID := strings.TrimSpace(in.AssetID)
	canonicalTarget := strings.TrimSpace(in.CanonicalTarget)
	if assetID != "" {
		bound, err := s.d.Reads.AssetBoundToAssessment(ctx, p.UserID(), a.ProgramID, a.ID, assetID)
		if err != nil {
			return inbound.FindingView{}, err
		}
		if !bound {
			return inbound.FindingView{}, inbound.ErrNotFound
		}
	}
	if assetID == "" {
		targets, err := s.d.Reads.ListAssessmentTargets(ctx, p.UserID(), a.ID)
		if err != nil {
			return inbound.FindingView{}, err
		}
		if canonicalTarget == "" && len(targets) == 1 {
			canonicalTarget = targets[0].CanonicalValue
		}
		i := slices.IndexFunc(targets, func(target outbound.TargetListRow) bool {
			return target.CanonicalValue == canonicalTarget
		})
		if i < 0 {
			return inbound.FindingView{}, &inbound.ValidationError{Fields: []inbound.FieldError{{Field: "canonicalTarget", Code: "invalid"}}}
		}
		target := targets[i]
		assetID, err = s.d.Reads.EnsureDefaultAssetForTarget(ctx, p.UserID(), a.ProgramID, a.ID, target.ID)
		if errors.Is(err, outbound.ErrAssetNotFound) && s.d.Inventory != nil {
			kind := outbound.AssetDomain
			if target.Kind == "ip" {
				kind = outbound.AssetAddress
			}
			var assetRec outbound.AssetRecord
			assetRec, _, err = s.d.Inventory.Ingest(ctx, inventory.IngestInput{
				ProgramID: a.ProgramID, AssessmentID: a.ID, Kind: kind, CanonicalKey: target.CanonicalValue, Origin: "human",
			})
			assetID = assetRec.ID
		}
		if err != nil {
			return inbound.FindingView{}, mapFindingError(err)
		}
	}
	f, _, err := s.d.Findings.IngestObservation(ctx, appfinding.IngestInput{
		ProgramID: a.ProgramID, AssessmentID: a.ID, AssetID: assetID, CanonicalTarget: canonicalTarget,
		VulnerabilityClass: in.VulnerabilityClass, ParameterName: in.ParameterName,
		Title: in.Title, Description: in.Description, Origin: finding.OriginHuman,
		Principal: p, ActorKind: finding.ActorUser, ActorUserID: p.UserID(),
		EvidenceID: in.EvidenceID, RequestID: requestID,
	})
	if err != nil {
		return inbound.FindingView{}, mapFindingError(err)
	}
	return s.findingViewFromDomain(ctx, f)
}

func (s *workflowService) SubmitFindingForReview(ctx context.Context, p inbound.Principal, findingID, reason, requestID string) (inbound.FindingView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.FindingView{}, err
	}
	if _, _, ok, err := s.d.Reads.FindingOwnedBy(ctx, p.UserID(), findingID); err != nil {
		return inbound.FindingView{}, err
	} else if !ok {
		return inbound.FindingView{}, inbound.ErrNotFound
	}
	if strings.TrimSpace(reason) == "" {
		reason = "Submitted for human review"
	}
	f, err := s.d.Findings.Transition(ctx, appfinding.TransitionInput{
		FindingID: findingID, To: finding.StatusNeedsReview, Principal: p,
		ActorKind: finding.ActorUser, ActorUserID: p.UserID(), Reason: reason, RequestID: requestID,
	})
	if err != nil {
		return inbound.FindingView{}, mapFindingError(err)
	}
	return s.findingViewFromDomain(ctx, f)
}

func (s *workflowService) ReviewFindingOutcome(ctx context.Context, p inbound.Principal, findingID string, in inbound.FindingReviewOutcomeReq, requestID string) (inbound.FindingView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.FindingView{}, err
	}
	if _, _, ok, err := s.d.Reads.FindingOwnedBy(ctx, p.UserID(), findingID); err != nil {
		return inbound.FindingView{}, err
	} else if !ok {
		return inbound.FindingView{}, inbound.ErrNotFound
	}
	to, err := finding.ParseStatus(in.Outcome)
	if err != nil {
		return inbound.FindingView{}, err
	}
	f, err := s.d.Findings.Transition(ctx, appfinding.TransitionInput{
		FindingID: findingID, To: to, Principal: p,
		ActorKind: finding.ActorUser, ActorUserID: p.UserID(), Reason: in.Reason, RequestID: requestID,
	})
	if err != nil {
		return inbound.FindingView{}, mapFindingError(err)
	}
	return s.findingViewFromDomain(ctx, f)
}

func (s *workflowService) ListFindingValidations(ctx context.Context, p inbound.Principal, findingID string) ([]inbound.FindingValidationView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	if _, _, ok, err := s.d.Reads.FindingOwnedBy(ctx, p.UserID(), findingID); err != nil {
		return nil, err
	} else if !ok {
		return nil, inbound.ErrNotFound
	}
	rows, err := s.d.Reads.ListValidationsByFinding(ctx, p.UserID(), findingID)
	if err != nil {
		return nil, err
	}
	out := make([]inbound.FindingValidationView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.FindingValidationView{
			ID: r.ID, FindingID: r.FindingID, Kind: r.Kind, Result: r.Result,
			IsRecommendation: r.IsRecommendation, Origin: r.Origin, Notes: r.Notes, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

// RecordFindingValidation records a human validation result (FND-11). When
// ExpectedMarker is supplied with stored EvidenceIDs, it performs M22b offline
// stored-response review without resending any request, separating inconclusive
// from failed confirmation (not_reproduced).
func (s *workflowService) RecordFindingValidation(ctx context.Context, p inbound.Principal, findingID string, in inbound.FindingValidationReq, requestID string) (inbound.FindingValidationView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.FindingValidationView{}, err
	}
	_, assessmentID, ok, err := s.d.Reads.FindingOwnedBy(ctx, p.UserID(), findingID)
	if err != nil {
		return inbound.FindingValidationView{}, err
	}
	if !ok {
		return inbound.FindingValidationView{}, inbound.ErrNotFound
	}

	kind := finding.ValidationKind(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = finding.ValidationManualReview
	}
	result := finding.ValidationResult(strings.TrimSpace(in.Result))
	notes := strings.TrimSpace(in.Notes)

	marker := strings.TrimSpace(in.ExpectedMarker)
	links := in.EvidenceIDs
	if marker != "" {
		kind = finding.ValidationAutomatedRecommendation
		result = finding.ResultInconclusive
		links = nil // Leave the evidence available for a separate human review.
		notes = "Stored-response review could not draw a conclusion."
		if len(in.EvidenceIDs) == 1 && s.d.Evidence != nil {
			id := in.EvidenceIDs[0]
			record, getErr := s.d.Evidence.Get(ctx, p, id)
			if getErr == nil && record.Item.AssessmentID() == assessmentID {
				content, openErr := s.d.Evidence.Open(ctx, p, requestID, id, false)
				if openErr == nil && len(content.Data) != 0 {
					if strings.Contains(string(content.Data), marker) {
						result = finding.ResultReproduced
						notes = "The stored artifact contained the expected marker."
					} else {
						result = finding.ResultNotReproduced
						notes = "The stored artifact did not contain the expected marker."
					}
				}
			}
		}
	}
	if result == "" {
		result = finding.ResultInconclusive
	}

	rec, err := s.d.Findings.RecordValidation(ctx, appfinding.RecordValidationInput{
		FindingID: findingID, Kind: kind, Result: result, Origin: finding.OriginHuman,
		Notes: notes, Principal: p, ActorKind: finding.ActorUser, ActorUserID: p.UserID(),
		EvidenceIDs: links, RequestID: requestID,
	})
	if err != nil {
		return inbound.FindingValidationView{}, mapFindingError(err)
	}
	return inbound.FindingValidationView{
		ID: rec.ID, FindingID: rec.FindingID, Kind: string(rec.Kind), Result: string(rec.Result),
		IsRecommendation: rec.IsRecommendation, Origin: string(rec.Origin), Notes: rec.Notes, CreatedAt: rec.CreatedAt,
	}, nil
}

func (s *workflowService) VerifyFinding(ctx context.Context, p inbound.Principal, findingID string, in inbound.VerifyFindingReq, requestID string) (inbound.FindingView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.FindingView{}, err
	}
	if _, _, ok, err := s.d.Reads.FindingOwnedBy(ctx, p.UserID(), findingID); err != nil {
		return inbound.FindingView{}, err
	} else if !ok {
		return inbound.FindingView{}, inbound.ErrNotFound
	}
	f, err := s.d.Findings.Verify(ctx, appfinding.VerifyInput{
		FindingID: findingID, Principal: p, ActorKind: finding.ActorUser, ActorUserID: p.UserID(),
		ValidationID: in.ValidationID, EvidenceIDs: in.EvidenceIDs, Notes: in.Notes, RequestID: requestID,
	})
	if err != nil {
		return inbound.FindingView{}, mapFindingError(err)
	}
	return s.findingViewFromDomain(ctx, f)
}

func (s *workflowService) ReopenFinding(ctx context.Context, p inbound.Principal, findingID, reason, requestID string) (inbound.FindingView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.FindingView{}, err
	}
	if _, _, ok, err := s.d.Reads.FindingOwnedBy(ctx, p.UserID(), findingID); err != nil {
		return inbound.FindingView{}, err
	} else if !ok {
		return inbound.FindingView{}, inbound.ErrNotFound
	}
	f, err := s.d.Findings.Transition(ctx, appfinding.TransitionInput{
		FindingID: findingID, To: finding.StatusNeedsReview, Principal: p,
		ActorKind: finding.ActorUser, ActorUserID: p.UserID(), Reason: reason, RequestID: requestID,
	})
	if err != nil {
		return inbound.FindingView{}, mapFindingError(err)
	}
	return s.findingViewFromDomain(ctx, f)
}

func (s *workflowService) ListAIProviders(ctx context.Context, p inbound.Principal, programID string) ([]inbound.AIProviderView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	rows, err := s.d.Reads.ListAIProvidersByOwner(ctx, p.UserID(), programID)
	if err != nil {
		return nil, err
	}
	out := make([]inbound.AIProviderView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.AIProviderView{
			ID: r.ID, Label: r.Label, Adapter: r.Adapter, Endpoint: r.Endpoint,
			Model: r.Model, Locality: r.Locality, Enabled: r.Enabled,
			Disclosure: fmt.Sprintf("Provider %s (%s, %s): receives bounded metadata only; never dispatches tools, approves operations, or sets Verified.", r.Label, r.Model, r.Locality),
		})
	}
	return out, nil
}

func (s *workflowService) CreateAIProvider(ctx context.Context, p inbound.Principal, in inbound.CreateAIProviderReq, requestID string) (inbound.AIProviderView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.AIProviderView{}, err
	}
	return inbound.AIProviderView{}, errors.New("workflow: use configured provider registration with re-authentication")
}

func (s *workflowService) EnableAIProvider(ctx context.Context, p inbound.Principal, programID, providerID, requestID string) (inbound.AIProviderView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.AIProviderView{}, err
	}
	return inbound.AIProviderView{}, errors.New("workflow: enabling an AI provider requires explicit re-authentication grant")
}

func (s *workflowService) RequestAIAnalysis(ctx context.Context, p inbound.Principal, assessmentID string, _ inbound.RequestAIAnalysisReq, _ string) (inbound.AIOutputView, error) {
	if err := requireHuman(p); err != nil {
		return inbound.AIOutputView{}, err
	}
	if _, err := s.d.Assessment.Get(ctx, p, assessmentID); err != nil {
		return inbound.AIOutputView{}, err
	}
	// The provider service requires a claimed attempt and a valid disclosure grant.
	// Until that path is connected, a browser request has no provider authority.
	return inbound.AIOutputView{}, inbound.ErrConflictState
}

func (s *workflowService) ListAIOutputs(ctx context.Context, p inbound.Principal, assessmentID string) ([]inbound.AIOutputView, error) {
	if err := requireHuman(p); err != nil {
		return nil, err
	}
	if _, err := s.d.Assessment.Get(ctx, p, assessmentID); err != nil {
		return nil, err
	}
	rows, err := s.d.Reads.ListAIOutputsByAssessment(ctx, p.UserID(), assessmentID)
	if err != nil {
		return nil, err
	}
	out := make([]inbound.AIOutputView, 0, len(rows))
	for _, r := range rows {
		out = append(out, inbound.AIOutputView{
			ID: r.ID, AssessmentID: r.AssessmentID, ProviderID: r.ProviderID, Kind: r.Kind,
			Origin: r.Origin, IsRecommendation: r.IsRecommendation, Summary: r.Summary,
			RecommendedAction: r.RecommendedAction, EvidenceIDs: r.EvidenceIDs, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

func (s *workflowService) findingViewFromDomain(ctx context.Context, f finding.Finding) (inbound.FindingView, error) {
	reportStatus, err := s.d.Findings.ReportStatus(ctx, f.ID)
	if err != nil {
		return inbound.FindingView{}, mapFindingError(err)
	}
	return inbound.FindingView{
		ID: f.ID, ProgramID: f.ProgramID, AssessmentID: f.AssessmentID, Title: f.Title,
		VulnerabilityClass: f.VulnerabilityClass, AssetID: f.AssetID, EndpointID: f.EndpointID,
		ParameterName: f.ParameterName, Description: f.Description, Origin: string(f.Origin),
		Status: string(f.Status), VerificationID: f.VerificationID, ReportStatus: string(reportStatus),
		Version: f.Version, CreatedAt: f.CreatedAt,
	}, nil
}

func mapFindingError(err error) error {
	switch {
	case errors.Is(err, outbound.ErrAssessmentNotFound), errors.Is(err, outbound.ErrFindingNotFound),
		errors.Is(err, outbound.ErrAssetNotFound), errors.Is(err, outbound.ErrPlanItemNotFound):
		return inbound.ErrNotFound
	case errors.Is(err, outbound.ErrActorForbidden), errors.Is(err, finding.ErrActorForbidden):
		return inbound.ErrForbidden
	case errors.Is(err, outbound.ErrAssessmentProgramArchived):
		return inbound.ErrProgramArchived
	case errors.Is(err, outbound.ErrAssessmentTransition), errors.Is(err, outbound.ErrAssessmentConflict),
		errors.Is(err, outbound.ErrAssessmentJobsRunning), errors.Is(err, outbound.ErrValidationRequired),
		errors.Is(err, outbound.ErrAddressPolicyRequired), errors.Is(err, outbound.ErrRefusedExclusionsOpen),
		errors.Is(err, outbound.ErrAIProviderDenied),
		errors.Is(err, appfinding.ErrEvidenceRequired),
		errors.Is(err, appfinding.ErrEvidenceIntegrityFailed),
		errors.Is(err, appfinding.ErrEvidenceProgramMismatch),
		errors.Is(err, appfinding.ErrEvidenceValidationLink):
		return inbound.ErrConflictState
	case errors.Is(err, appfinding.ErrInvalidInput), errors.Is(err, appfinding.ErrNotesRequired):
		return &inbound.ValidationError{Fields: []inbound.FieldError{{Field: "request", Code: "invalid"}}}
	default:
		return err
	}
}
