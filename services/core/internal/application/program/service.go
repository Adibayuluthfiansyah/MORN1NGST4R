// Package program implements the M16 application use cases: program and rules
// registration, target registration, scope version publication with refused
// exclusion tracking, draft assessment creation, and the versioned policy store
// with re-authentication for widening changes and D-90 staleness invalidation.
package program

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type Deps struct {
	Store  outbound.ProgramStore
	Tx     outbound.Transactor
	Reauth inbound.Reauth
	Audit  outbound.AuditSink
	NewID  func() string
	Now    func() time.Time
}

type Service struct {
	d Deps
}

func New(d Deps) *Service {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Service{d: d}
}

func requireHuman(p inbound.Principal) (audit.Actor, error) {
	if p == nil {
		return audit.Actor{}, outbound.ErrActorForbidden
	}
	a := p.Actor()
	if !a.IsHuman() {
		return audit.Actor{}, outbound.ErrActorForbidden
	}
	return audit.FromActor(a)
}

type RegisterProgramInput struct {
	Name         string
	Description  string
	ReferenceURL string
	RulesText    string
	RequestID    string
}

type RegisterProgramResult struct {
	ProgramID      string
	RulesVersionID string
}

func (s *Service) RegisterProgram(ctx context.Context, p inbound.Principal, in RegisterProgramInput) (RegisterProgramResult, error) {
	who, err := requireHuman(p)
	if err != nil {
		return RegisterProgramResult{}, err
	}
	if strings.TrimSpace(in.Name) == "" || (strings.TrimSpace(in.ReferenceURL) == "" && strings.TrimSpace(in.RulesText) == "") {
		return RegisterProgramResult{}, errors.New("program: name and rules reference/text are required")
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return RegisterProgramResult{}, err
	}

	progID := s.d.NewID()
	rulesID := s.d.NewID()
	hash := sha256.Sum256([]byte(in.ReferenceURL + "\x00" + in.RulesText))

	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		if err := s.d.Store.InsertProgram(txCtx, outbound.ProgramRecord{
			ID: progID, OwnerUserID: p.UserID(), Name: strings.TrimSpace(in.Name), Description: strings.TrimSpace(in.Description), Status: "active",
		}, outbound.RulesVersionRecord{
			ID: rulesID, ProgramID: progID, VersionNo: 1, ReferenceURL: strings.TrimSpace(in.ReferenceURL),
			RulesText: strings.TrimSpace(in.RulesText), ContentSHA256: hash, RecordedBy: p.UserID(),
		}); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "program.created",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject:   audit.Subject{ProgramID: progID, EntityType: "program", EntityID: progID},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		if errors.Is(err, outbound.ErrUniqueViolation) {
			return RegisterProgramResult{}, inbound.ErrConflictState
		}
		return RegisterProgramResult{}, err
	}
	return RegisterProgramResult{ProgramID: progID, RulesVersionID: rulesID}, nil
}

type RegisterTargetInput struct {
	ProgramID string
	Kind      string // "hostname", "ip", "cidr"
	Value     string
	RequestID string
}

func (s *Service) RegisterTarget(ctx context.Context, p inbound.Principal, in RegisterTargetInput) (outbound.TargetRecord, error) {
	who, err := requireHuman(p)
	if err != nil {
		return outbound.TargetRecord{}, err
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.TargetRecord{}, err
	}

	var canonical string
	switch in.Kind {
	case "hostname":
		h, err := scope.ParseHost(in.Value)
		if err != nil {
			return outbound.TargetRecord{}, err
		}
		canonical = string(h)
	case "ip":
		a, err := scope.ParseAddr(in.Value)
		if err != nil {
			return outbound.TargetRecord{}, err
		}
		canonical = a.String()
	case "cidr":
		min, err := s.currentPrefixMin(ctx)
		if err != nil {
			return outbound.TargetRecord{}, err
		}
		pfx, err := scope.ParseInclusionPrefix(in.Value, min)
		if err != nil {
			return outbound.TargetRecord{}, err
		}
		canonical = pfx.String()
	default:
		return outbound.TargetRecord{}, fmt.Errorf("program: unsupported target kind %q", in.Kind)
	}

	rec := outbound.TargetRecord{
		ID:             s.d.NewID(),
		ProgramID:      in.ProgramID,
		Kind:           in.Kind,
		CanonicalValue: canonical,
		DisplayValue:   strings.TrimSpace(in.Value),
		CreatedBy:      p.UserID(),
	}
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		if err := s.d.Store.InsertTarget(txCtx, rec); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "target.registered",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject:   audit.Subject{ProgramID: in.ProgramID, EntityType: "target", EntityID: rec.ID},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return outbound.TargetRecord{}, err
	}
	return rec, nil
}

type RuleInput struct {
	Kind    scope.RuleKind
	Exclude bool
	Value   string
	Ports   string
}

type PublishScopeInput struct {
	ProgramID      string
	RulesVersionID string
	Rules          []RuleInput
	Widening       bool
	Reason         string
	ReauthGrantID  string
	RequestID      string
}

type PublishScopeResult struct {
	ScopeVersionID     string
	VersionNo          int
	RefusedExclusions  int
	RefusedExclusionID string
}

func (s *Service) PublishScopeVersion(ctx context.Context, p inbound.Principal, in PublishScopeInput) (PublishScopeResult, error) {
	who, err := requireHuman(p)
	if err != nil {
		return PublishScopeResult{}, err
	}
	if strings.TrimSpace(in.Reason) == "" {
		return PublishScopeResult{}, errors.New("program: scope version reason is required")
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return PublishScopeResult{}, err
	}
	min, err := s.currentPrefixMin(ctx)
	if err != nil {
		return PublishScopeResult{}, err
	}

	svID := s.d.NewID()
	var parsedRules []outbound.ScopeRuleRecord
	var refused []outbound.RefusedExclusionRecord
	h := sha256.New()

	for _, r := range in.Rules {
		built, rErr := scope.NewRule(r.Kind, r.Exclude, r.Value, r.Ports, min)
		if rErr != nil {
			var unsup *scope.UnsupportedExclusionError
			if errors.As(rErr, &unsup) {
				refused = append(refused, outbound.RefusedExclusionRecord{
					ID:             s.d.NewID(),
					ProgramID:      in.ProgramID,
					ScopeVersionID: svID,
					OriginalText:   r.Value,
					RefusalReason:  unsup.Error(),
					Status:         "open",
				})
				_, _ = h.Write([]byte("refused:" + r.Value + "\n"))
				continue
			}
			return PublishScopeResult{}, &inbound.ValidationError{Fields: []inbound.FieldError{{Field: "rules", Code: "invalid"}}}
		}
		rec := outbound.ScopeRuleRecord{
			ID:             s.d.NewID(),
			ProgramID:      in.ProgramID,
			ScopeVersionID: svID,
			Kind:           built.Kind().String(),
			Exclude:        built.Exclude(),
			CanonicalValue: built.Value(),
			PortsCanonical: built.Ports().String(),
		}
		parsedRules = append(parsedRules, rec)
		_, _ = fmt.Fprintf(h, "%s:%v:%s:%s\n", rec.Kind, rec.Exclude, rec.CanonicalValue, rec.PortsCanonical)
	}
	var contentHash [32]byte
	copy(contentHash[:], h.Sum(nil))

	var verNo int
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		var prevID string
		var nErr error
		verNo, prevID, nErr = s.d.Store.NextScopeVersionNo(txCtx, in.ProgramID)
		if nErr != nil {
			return nErr
		}
		if in.Widening {
			if s.d.Reauth == nil {
				return inbound.ErrReauthRequired
			}
			subHash, hErr := identity.SubjectHash(identity.PurposeScopeWidening, map[string]any{
				"programId": in.ProgramID,
				"versionNo": verNo,
			})
			if hErr != nil {
				return hErr
			}
			if err := s.d.Reauth.Consume(txCtx, p, inbound.ReauthUse{
				GrantID:     in.ReauthGrantID,
				Purpose:     identity.PurposeScopeWidening,
				SubjectHash: subHash,
			}); err != nil {
				return err
			}
		}
		sv := outbound.ScopeVersionRecord{
			ID:                  svID,
			ProgramID:           in.ProgramID,
			VersionNo:           verNo,
			RulesVersionID:      in.RulesVersionID,
			ContentHash:         contentHash,
			Widening:            in.Widening,
			SupersedesVersionID: prevID,
			CreatedBy:           p.UserID(),
			Reason:              strings.TrimSpace(in.Reason),
			ReauthGrantID:       in.ReauthGrantID,
		}
		if err := s.d.Store.InsertScopeVersion(txCtx, sv, parsedRules, refused); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "scope.version_published",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject:   audit.Subject{ProgramID: in.ProgramID, EntityType: "scope_version", EntityID: svID},
			Detail:    map[string]any{"note": strings.TrimSpace(in.Reason), "versionNo": verNo},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return PublishScopeResult{}, err
	}
	firstRefusedID := ""
	if len(refused) > 0 {
		firstRefusedID = refused[0].ID
	}
	return PublishScopeResult{ScopeVersionID: svID, VersionNo: verNo, RefusedExclusions: len(refused), RefusedExclusionID: firstRefusedID}, nil
}

// AcknowledgeRefusedExclusion transitions an open refused exclusion to
// acknowledged after consuming a fresh PurposeExclusionAcknowledgement grant,
// unblocking assessment readiness (M16 choice 10).
func (s *Service) AcknowledgeRefusedExclusion(ctx context.Context, p inbound.Principal, exclusionID string, targetSetHash [32]byte, reauthGrantID, requestID string) error {
	who, err := requireHuman(p)
	if err != nil {
		return err
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return err
	}
	return s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		if s.d.Reauth == nil {
			return inbound.ErrReauthRequired
		}
		subHash, err := identity.SubjectHash(identity.PurposeExclusionAcknowledgement, map[string]any{
			"exclusionId": exclusionID,
		})
		if err != nil {
			return err
		}
		if err := s.d.Reauth.Consume(txCtx, p, inbound.ReauthUse{
			GrantID:     reauthGrantID,
			Purpose:     identity.PurposeExclusionAcknowledgement,
			SubjectHash: subHash,
		}); err != nil {
			return err
		}
		progID, err := s.d.Store.AcknowledgeRefusedExclusion(txCtx, exclusionID, p.UserID(), reauthGrantID, targetSetHash, s.d.Now())
		if err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "scope.exclusion_acknowledged",
			Outcome:   audit.Success,
			RequestID: requestID,
			Subject:   audit.Subject{ProgramID: progID, EntityType: "refused_exclusion", EntityID: exclusionID},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
}

// ApprovalCeilings returns the policy-store ceilings for approval uses and
// lifetime checked by domain/approval (TD-M2-02).
func (s *Service) ApprovalCeilings(ctx context.Context, class operation.RiskClass) (approval.Ceilings, error) {
	// Start from D-45 defaults; tighten or apply stored approval_defaults JSON.
	var c approval.Ceilings
	switch class {
	case operation.ClassIntrusive:
		c = approval.Ceilings{MaxUses: 1, MaxLifetime: 15 * time.Minute}
	case operation.ClassLowImpact:
		c = approval.Ceilings{MaxUses: 5, MaxLifetime: 24 * time.Hour}
	default:
		return approval.Ceilings{}, outbound.ErrPolicyInvalid
	}
	rec, ok, err := s.d.Store.GetCurrentPolicySetting(ctx, "approval_defaults")
	if err != nil {
		return approval.Ceilings{}, err
	}
	if ok {
		var parsed struct {
			LowImpactMaxUses        int `json:"lowImpactMaxUses"`
			LowImpactMaxLifetimeSec int `json:"lowImpactMaxLifetimeSec"`
			IntrusiveMaxLifetimeSec int `json:"intrusiveMaxLifetimeSec"`
		}
		if err := json.Unmarshal(rec.ValueJSON, &parsed); err != nil {
			return approval.Ceilings{}, outbound.ErrPolicyInvalid
		}
		if class == operation.ClassLowImpact {
			if parsed.LowImpactMaxUses > 0 {
				c.MaxUses = parsed.LowImpactMaxUses
			}
			if parsed.LowImpactMaxLifetimeSec > 0 {
				c.MaxLifetime = time.Duration(parsed.LowImpactMaxLifetimeSec) * time.Second
			}
		} else if class == operation.ClassIntrusive {
			if parsed.IntrusiveMaxLifetimeSec > 0 {
				c.MaxLifetime = time.Duration(parsed.IntrusiveMaxLifetimeSec) * time.Second
			}
		}
	}
	return c, nil
}

// CheckPassiveSourcesEnabled enforces per-program passive source enablement
// against declared destinations (TD-M2-03 Part A). Missing or undeclared
// destinations fail closed.
func (s *Service) CheckPassiveSourcesEnabled(ctx context.Context, programID string, declaredDestinations []string) error {
	if programID == "" || len(declaredDestinations) == 0 {
		return outbound.ErrPassiveSourceNotEnabled
	}
	rec, ok, err := s.d.Store.GetCurrentPolicySetting(ctx, "risk_overrides")
	if err != nil {
		return err
	}
	if !ok {
		return outbound.ErrPassiveSourceNotEnabled
	}
	allowed, err := parsePassiveSourcePolicy(rec.ValueJSON)
	if err != nil {
		return err
	}
	for _, destination := range declaredDestinations {
		canonical, ok := passiveDestination(destination)
		if !ok || !allowed[programID][canonical] {
			return outbound.ErrPassiveSourceNotEnabled
		}
	}
	return nil
}

func parsePassiveSourcePolicy(raw []byte) (map[string]map[string]bool, error) {
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg == nil {
		return nil, outbound.ErrPolicyInvalid
	}
	const field = "passiveSources"
	for key := range cfg {
		// Recovery removes this exact JSON key. Reject case aliases so an
		// older policy cannot silently retain authority after reconciliation.
		if key != field && strings.EqualFold(key, field) {
			return nil, outbound.ErrPolicyInvalid
		}
	}
	var sourcesByProgram map[string][]string
	if value, exists := cfg[field]; exists {
		if err := json.Unmarshal(value, &sourcesByProgram); err != nil {
			return nil, outbound.ErrPolicyInvalid
		}
	}
	allowed := make(map[string]map[string]bool, len(sourcesByProgram))
	for programID, destinations := range sourcesByProgram {
		if strings.TrimSpace(programID) == "" {
			return nil, outbound.ErrPolicyInvalid
		}
		sources := make(map[string]bool, len(destinations))
		for _, destination := range destinations {
			canonical, ok := passiveDestination(destination)
			if !ok {
				return nil, outbound.ErrPolicyInvalid
			}
			sources[canonical] = true
		}
		allowed[programID] = sources
	}
	return allowed, nil
}

// Host-only declarations and declarations with an explicit port are distinct.
func passiveDestination(s string) (string, bool) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		canonical, err := scope.ParseHost(s)
		return string(canonical), err == nil
	}
	canonical, err := scope.ParseHost(host)
	if err != nil {
		return "", false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", false
	}
	return net.JoinHostPort(string(canonical), strconv.FormatUint(n, 10)), true
}

// EvaluatorPolicyState supplies the authoritative scope version ID,
// deterministic policy snapshot hash, and intrusive switch to application/scope
// (TD-M2-06, D-58, D-90).
func (s *Service) EvaluatorPolicyState(ctx context.Context, programID string) (scope.PolicyState, error) {
	svID, err := s.d.Store.GetLatestScopeVersionID(ctx, programID)
	if err != nil {
		return scope.PolicyState{}, err
	}
	settings, err := s.d.Store.ListCurrentPolicySettings(ctx)
	if err != nil {
		return scope.PolicyState{}, err
	}
	h := sha256.New()
	intrusiveEnabled := false
	for _, st := range settings {
		_, _ = fmt.Fprintf(h, "%s:%d:%s\n", st.SettingKey, st.VersionNo, string(st.ValueJSON))
		if st.SettingKey == "risk_overrides" {
			var cfg struct {
				IntrusiveEnabled bool `json:"intrusiveEnabled"`
			}
			if json.Unmarshal(st.ValueJSON, &cfg) == nil {
				intrusiveEnabled = cfg.IntrusiveEnabled
			}
		}
	}
	var snap [32]byte
	copy(snap[:], h.Sum(nil))
	return scope.PolicyState{
		ScopeVersionID:   svID,
		PolicySnapshot:   snap,
		IntrusiveEnabled: intrusiveEnabled,
	}, nil
}

type CreateDraftAssessmentInput struct {
	ProgramID   string
	Name        string
	Description string
	TargetIDs   []string
	RequestID   string
}

func (s *Service) CreateDraftAssessment(ctx context.Context, p inbound.Principal, in CreateDraftAssessmentInput) (outbound.AssessmentRecord, error) {
	who, err := requireHuman(p)
	if err != nil {
		return outbound.AssessmentRecord{}, err
	}
	if strings.TrimSpace(in.Name) == "" || len(in.TargetIDs) == 0 {
		return outbound.AssessmentRecord{}, errors.New("program: assessment name and at least one target are required")
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.AssessmentRecord{}, err
	}

	rec := outbound.AssessmentRecord{
		ID:          s.d.NewID(),
		ProgramID:   in.ProgramID,
		Name:        strings.TrimSpace(in.Name),
		Description: strings.TrimSpace(in.Description),
		Status:      "draft",
		CreatedBy:   p.UserID(),
	}
	reqID := in.RequestID
	if reqID == "" {
		reqID = s.d.NewID()
	}
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		if err := s.d.Store.InsertDraftAssessment(txCtx, rec, in.TargetIDs, s.d.NewID(), reqID); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "assessment.created",
			Outcome:   audit.Success,
			RequestID: reqID,
			Subject:   audit.Subject{ProgramID: in.ProgramID, AssessmentID: rec.ID, EntityType: "assessment", EntityID: rec.ID},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return outbound.AssessmentRecord{}, err
	}
	return rec, nil
}

// CheckAssessmentReadiness refuses readiness while any open refused exclusion
// exists for the program (M16 choice 10).
func (s *Service) CheckAssessmentReadiness(ctx context.Context, programID string) error {
	open, err := s.d.Store.CountOpenRefusedExclusions(ctx, programID)
	if err != nil {
		return err
	}
	if open > 0 {
		return outbound.ErrRefusedExclusionsOpen
	}
	return nil
}

type UpdatePolicyInput struct {
	SettingKey    string
	ValueJSON     []byte
	Reason        string
	ReauthGrantID string
	RequestID     string
}

// UpdatePolicySetting updates a versioned policy setting (human actor only),
// enforces the /24 and /48 CIDR minimum floors via scope.NewPrefixMin (D-87),
// requires fresh password re-entry for widening changes, invalidates stale
// validations and approvals (D-90), and writes an audit record with old/new
// values, actor, time, and reason.
func (s *Service) UpdatePolicySetting(ctx context.Context, p inbound.Principal, in UpdatePolicyInput) (outbound.PolicySettingRecord, error) {
	who, err := requireHuman(p)
	if err != nil {
		return outbound.PolicySettingRecord{}, err
	}
	if strings.TrimSpace(in.Reason) == "" || !json.Valid(in.ValueJSON) {
		return outbound.PolicySettingRecord{}, outbound.ErrPolicyInvalid
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.PolicySettingRecord{}, err
	}

	var created outbound.PolicySettingRecord
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		cur, exists, err := s.d.Store.GetCurrentPolicySetting(txCtx, in.SettingKey)
		if err != nil {
			return err
		}

		widening, err := validateAndClassifyPolicyChange(in.SettingKey, cur, exists, in.ValueJSON)
		if err != nil {
			return err
		}

		nextVer := 1
		supersedeID := ""
		if exists {
			nextVer = cur.VersionNo + 1
			supersedeID = cur.ID
		}
		if widening {
			if s.d.Reauth == nil {
				return inbound.ErrReauthRequired
			}
			subHash, hErr := identity.SubjectHash(identity.PurposePolicyWidening, map[string]any{
				"settingKey": in.SettingKey,
				"versionNo":  nextVer,
			})
			if hErr != nil {
				return hErr
			}
			if err := s.d.Reauth.Consume(txCtx, p, inbound.ReauthUse{
				GrantID:     in.ReauthGrantID,
				Purpose:     identity.PurposePolicyWidening,
				SubjectHash: subHash,
			}); err != nil {
				return err
			}
		}

		created = outbound.PolicySettingRecord{
			ID:            s.d.NewID(),
			SettingKey:    in.SettingKey,
			VersionNo:     nextVer,
			ValueJSON:     append([]byte(nil), in.ValueJSON...),
			Widening:      widening,
			ChangedBy:     p.UserID(),
			Reason:        strings.TrimSpace(in.Reason),
			ReauthGrantID: in.ReauthGrantID,
		}
		if err := s.d.Store.InsertPolicySetting(txCtx, created, supersedeID); err != nil {
			return err
		}
		if _, _, err := s.d.Store.InvalidateOnPolicyChange(txCtx, "policy_setting_changed:"+in.SettingKey, s.d.Now()); err != nil {
			return err
		}

		oldVal := "none"
		if exists {
			oldVal = string(cur.ValueJSON)
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "policy.changed",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject:   audit.Subject{EntityType: "policy_setting", EntityID: created.ID},
			Detail: map[string]any{
				"settingKey": in.SettingKey,
				"versionNo":  nextVer,
				"oldValue":   oldVal,
				"newValue":   string(in.ValueJSON),
				"widening":   widening,
				"note":       strings.TrimSpace(in.Reason),
			},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return outbound.PolicySettingRecord{}, err
	}
	return created, nil
}

func (s *Service) currentPrefixMin(ctx context.Context) (scope.PrefixMin, error) {
	v4 := scope.MinPrefixLenV4
	v6 := scope.MinPrefixLenV6
	if cur4, ok, err := s.d.Store.GetCurrentPolicySetting(ctx, "cidr_minimum_v4"); err != nil {
		return scope.PrefixMin{}, err
	} else if ok {
		if n, err := strconv.Atoi(strings.TrimSpace(string(cur4.ValueJSON))); err == nil {
			v4 = n
		}
	}
	if cur6, ok, err := s.d.Store.GetCurrentPolicySetting(ctx, "cidr_minimum_v6"); err != nil {
		return scope.PrefixMin{}, err
	} else if ok {
		if n, err := strconv.Atoi(strings.TrimSpace(string(cur6.ValueJSON))); err == nil {
			v6 = n
		}
	}
	return scope.NewPrefixMin(v4, v6)
}

func validateAndClassifyPolicyChange(key string, cur outbound.PolicySettingRecord, exists bool, newRaw []byte) (bool, error) {
	switch key {
	case "cidr_minimum_v4":
		n, err := strconv.Atoi(strings.TrimSpace(string(newRaw)))
		if err != nil {
			return false, outbound.ErrPolicyInvalid
		}
		if _, err := scope.NewPrefixMin(n, scope.MinPrefixLenV6); err != nil {
			return false, err
		}
		if exists {
			oldN, _ := strconv.Atoi(strings.TrimSpace(string(cur.ValueJSON)))
			return n < oldN, nil
		}
		return false, nil
	case "cidr_minimum_v6":
		n, err := strconv.Atoi(strings.TrimSpace(string(newRaw)))
		if err != nil {
			return false, outbound.ErrPolicyInvalid
		}
		if _, err := scope.NewPrefixMin(scope.MinPrefixLenV4, n); err != nil {
			return false, err
		}
		if exists {
			oldN, _ := strconv.Atoi(strings.TrimSpace(string(cur.ValueJSON)))
			return n < oldN, nil
		}
		return false, nil
	case "risk_overrides":
		// Existing risk overrides still require fresh re-authentication.
		_, err := parsePassiveSourcePolicy(newRaw)
		return true, err
	default:
		// Any other setting change is treated as widening unless known narrowing.
		return true, nil
	}
}
