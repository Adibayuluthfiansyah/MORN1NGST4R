// Package validation implements M18 Target Authorization Validation (D-89,
// D-90, D-91, TD-M2-07): mechanical scope evaluation + shared AddressPolicy
// check stored with separate reasons and matched_scope_rule_id, bound to the
// canonical target-set hash, rules version, scope version, and policy snapshot,
// with human-only attestation (never called proof of ownership) and 24-hour expiry.
package validation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const ValidationLifetime = 24 * time.Hour

type PolicyStateReader interface {
	EvaluatorPolicyState(ctx context.Context, programID string) (scope.PolicyState, error)
}

type Deps struct {
	PolicyState   PolicyStateReader
	Store         outbound.ValidationStore
	Tx            outbound.Transactor
	Audit         outbound.AuditSink
	AddressPolicy outbound.AddressPolicy
	Resolver      outbound.DNSResolver
	NewID         func() string
	Now           func() time.Time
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

type TargetInput struct {
	TargetID       string
	CanonicalValue string
	Port           uint16
}

type RecordValidationInput struct {
	ProgramID              string
	AssessmentID           string
	ScopeVersionID         string
	RulesVersionID         string
	PolicySnapshotHash     [32]byte
	Targets                []TargetInput
	AttestationKind        string // "standard" or "lab"
	AttestationTextVersion string
	RequestID              string
}

// CanonicalTargetSetHash computes the deterministic SHA-256 over the sorted
// canonical target identities, values, and effective ports (M18).
func CanonicalTargetSetHash(targets []TargetInput) [32]byte {
	vals := make([]string, len(targets))
	for i, t := range targets {
		port := t.Port
		if port == 0 {
			port = 443
		}
		vals[i] = fmt.Sprintf("%q:%q:%d", t.TargetID, strings.ToLower(strings.TrimSpace(t.CanonicalValue)), port)
	}
	slices.Sort(vals)
	h := sha256.New()
	for _, v := range vals {
		h.Write([]byte(v))
		h.Write([]byte{'\n'})
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// RecordValidation evaluates every target through both domain/scope.Evaluate
// and the shared outbound.AddressPolicy (storing their reasons separately),
// requires a human attestation, and commits the validation record + audit event
// in one transaction (M18, D-89, D-91).
func (s *Service) RecordValidation(ctx context.Context, p inbound.Principal, in RecordValidationInput) (outbound.TargetValidationRecord, []outbound.TargetValidationItemRecord, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.TargetValidationRecord{}, nil, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return outbound.TargetValidationRecord{}, nil, err
	}
	if in.ProgramID == "" || in.AssessmentID == "" || in.ScopeVersionID == "" || in.RulesVersionID == "" || len(in.Targets) == 0 {
		return outbound.TargetValidationRecord{}, nil, errors.New("validation: program, assessment, scope version, rules version, and targets are required")
	}
	if in.AttestationKind != "standard" && in.AttestationKind != "lab" {
		return outbound.TargetValidationRecord{}, nil, fmt.Errorf("validation: invalid attestation_kind %q", in.AttestationKind)
	}
	attestVer := strings.TrimSpace(in.AttestationTextVersion)
	if attestVer == "" {
		if in.AttestationKind == "lab" {
			attestVer = "lab-attestation-v1"
		} else {
			attestVer = "authorization-attestation-v1"
		}
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.TargetValidationRecord{}, nil, err
	}
	rules, err := s.d.Store.LoadValidationRules(ctx, in.ProgramID, in.ScopeVersionID, in.RulesVersionID)
	if err != nil {
		return outbound.TargetValidationRecord{}, nil, err
	}

	now := s.d.Now().UTC()
	valID := s.d.NewID()
	targetSetHash := CanonicalTargetSetHash(in.Targets)

	items := make([]outbound.TargetValidationItemRecord, 0, len(in.Targets))
	for _, tgt := range in.Targets {
		item := s.evaluateTarget(ctx, valID, in, rules, tgt, now)
		items = append(items, item)
	}

	rec := outbound.TargetValidationRecord{
		ID:                     valID,
		ProgramID:              in.ProgramID,
		AssessmentID:           in.AssessmentID,
		ScopeVersionID:         in.ScopeVersionID,
		RulesVersionID:         in.RulesVersionID,
		TargetSetHash:          targetSetHash,
		AttestationKind:        in.AttestationKind,
		AttestationTextVersion: attestVer,
		AttestedBy:             p.UserID(),
		AttestedAt:             now,
		Status:                 "current",
		PolicySnapshotHash:     in.PolicySnapshotHash,
		ExpiresAt:              now.Add(ValidationLifetime),
	}

	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		policy, err := s.currentPolicy(txCtx, rec.ProgramID)
		if err != nil {
			return err
		}
		if policy.ScopeVersionID != rec.ScopeVersionID || policy.PolicySnapshot != rec.PolicySnapshotHash {
			return errors.New("validation: scope or policy snapshot is stale")
		}
		if err := s.d.Store.InsertValidation(txCtx, rec, items); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "validation.recorded",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject: audit.Subject{
				ProgramID:      in.ProgramID,
				AssessmentID:   in.AssessmentID,
				ScopeVersionID: in.ScopeVersionID,
				EntityType:     "target_validation",
				EntityID:       valID,
			},
			Detail: map[string]any{
				"attestationKind":        rec.AttestationKind,
				"attestationTextVersion": rec.AttestationTextVersion,
				"targetCount":            len(items),
			},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return outbound.TargetValidationRecord{}, nil, err
	}
	return rec, items, nil
}

func (s *Service) evaluateTarget(ctx context.Context, valID string, in RecordValidationInput, rules scope.RuleSet, tgt TargetInput, now time.Time) outbound.TargetValidationItemRecord {
	port := tgt.Port
	if port == 0 {
		port = 443
	}
	// 1. Mechanical scope decision (D-91 captures DecidingRuleID).
	var (
		scopeAllowed  bool
		scopeReason   string
		matchedRuleID string
	)
	if parsed, perr := scope.ParseTarget(tgt.CanonicalValue, port); perr != nil {
		scopeAllowed = false
		scopeReason = "invalid_target"
	} else {
		scopeDec := rules.Evaluate(parsed)
		scopeAllowed = scopeDec.Allowed
		scopeReason = string(scopeDec.Reason)
		matchedRuleID = scopeDec.MatchedRuleID
	}

	// 2. Shared AddressPolicy decision (D-89): stored separately; unavailable policy -> deny!
	addrAllowed := false
	addrReason := "deny_address_policy_unavailable"
	labRegID := ""

	if s.d.AddressPolicy != nil {
		addrs, wasLiteral, resolveErr := s.resolveTargetAddrs(ctx, tgt.CanonicalValue)
		if resolveErr != nil || len(addrs) == 0 {
			addrAllowed = false
			addrReason = "dns_resolution_failed"
		} else {
			origin := outbound.OriginValidation
			if in.AttestationKind == "lab" {
				origin = outbound.OriginInitialTarget
			}
			allOK := true
			firstDeny := ""
			for _, ip := range addrs {
				dec, err := s.d.AddressPolicy.Evaluate(ctx, outbound.AddressCheckRequest{
					ProgramID:    in.ProgramID,
					AssessmentID: in.AssessmentID,
					Origin:       origin,
					Addr:         ip,
					Port:         port,
					WasLiteralIP: wasLiteral,
					Now:          now,
				})
				if err != nil || !dec.Allowed {
					allOK = false
					if err != nil {
						firstDeny = "deny_address_policy_unavailable"
					} else {
						firstDeny = string(dec.Reason)
					}
					break
				}
				if dec.LabGrantID != "" {
					labRegID = dec.LabGrantID
				}
			}
			if allOK {
				addrAllowed = true
				addrReason = "allowed"
			} else {
				addrAllowed = false
				addrReason = firstDeny
			}
		}
	}

	decision := "deny"
	if scopeAllowed && addrAllowed {
		decision = "allow"
	}
	return outbound.TargetValidationItemRecord{
		ID:                 s.d.NewID(),
		ValidationID:       valID,
		TargetID:           tgt.TargetID,
		CanonicalValue:     tgt.CanonicalValue,
		Port:               port,
		Decision:           decision,
		ScopeReason:        scopeReason,
		AddressReason:      addrReason,
		Reasons:            []string{"scope:" + scopeReason, "address:" + addrReason, fmt.Sprintf("port:%d", port)},
		MatchedScopeRuleID: matchedRuleID,
		LabRegistrationID:  labRegID,
	}
}

func (s *Service) resolveTargetAddrs(ctx context.Context, canonical string) ([]netip.Addr, bool, error) {
	if ip, err := netip.ParseAddr(canonical); err == nil {
		return []netip.Addr{ip}, true, nil
	}
	if pfx, err := netip.ParsePrefix(canonical); err == nil {
		return []netip.Addr{pfx.Masked().Addr()}, true, nil
	}
	if s.d.Resolver == nil {
		return nil, false, errors.New("resolver unavailable")
	}
	ips, err := s.d.Resolver.LookupNetIP(ctx, canonical)
	return ips, false, err
}

func (s *Service) currentPolicy(ctx context.Context, programID string) (scope.PolicyState, error) {
	if s.d.PolicyState == nil {
		return scope.PolicyState{}, errors.New("validation: policy state unavailable")
	}
	policy, err := s.d.PolicyState.EvaluatorPolicyState(ctx, programID)
	if err == nil && (policy.ScopeVersionID == "" || policy.PolicySnapshot == [32]byte{}) {
		return scope.PolicyState{}, errors.New("validation: policy state incomplete")
	}
	return policy, err
}

// CurrentState supplies scope.ValidationState{ID, Current} to the policy
// decision function (TD-M2-07, D-90). Any change in scope version, rules
// version, policy snapshot, target set, lab invalidation, or expiry prevents use.
// The caller supplies the target-set hash computed from the current assessment.
func (s *Service) CurrentState(ctx context.Context, assessmentID, scopeVersionID, rulesVersionID string, policySnapshotHash, targetSetHash [32]byte, now time.Time) (scope.ValidationState, error) {
	rec, found, err := s.d.Store.LatestValidationForAssessment(ctx, assessmentID)
	if err != nil {
		return scope.ValidationState{}, err
	}
	if !found {
		return scope.ValidationState{Current: false}, nil
	}
	current := targetSetHash != [32]byte{} && rec.TargetSetHash == targetSetHash && rec.Status == "current" &&
		now.UTC().Before(rec.ExpiresAt.UTC()) &&
		rec.ScopeVersionID == scopeVersionID &&
		rec.RulesVersionID == rulesVersionID &&
		rec.PolicySnapshotHash == policySnapshotHash
	if current {
		policy, err := s.currentPolicy(ctx, rec.ProgramID)
		if err != nil {
			return scope.ValidationState{}, err
		}
		current = policy.ScopeVersionID == rec.ScopeVersionID && policy.PolicySnapshot == rec.PolicySnapshotHash
	}
	if current {
		verified, items, err := s.d.Store.GetValidation(ctx, rec.ID)
		if err != nil {
			return scope.ValidationState{}, err
		}
		current = verified.Status == "current" && len(items) != 0
		if current {
			if err := s.d.Store.CheckAssessmentTargets(ctx, rec.ProgramID, rec.AssessmentID, items); err != nil {
				if !errors.Is(err, outbound.ErrValidationTargetSetMismatch) {
					return scope.ValidationState{}, err
				}
				current = false
			}
		}
		for _, item := range items {
			if item.Decision != "allow" {
				current = false
				break
			}
		}
	}
	return scope.ValidationState{
		ID:      rec.ID,
		Current: current,
	}, nil
}

// InvalidateOnScopeChange marks current validations for programID stale.
func (s *Service) InvalidateOnScopeChange(ctx context.Context, programID string) (int, error) {
	return s.d.Store.InvalidateValidationsForProgram(ctx, programID, "scope_change", s.d.Now())
}

// InvalidateOnRulesChange marks current validations for programID stale.
func (s *Service) InvalidateOnRulesChange(ctx context.Context, programID string) (int, error) {
	return s.d.Store.InvalidateValidationsForProgram(ctx, programID, "rules_change", s.d.Now())
}

// InvalidateOnLabChange marks current validations for assessmentID stale.
func (s *Service) InvalidateOnLabChange(ctx context.Context, assessmentID string) (int, error) {
	return s.d.Store.InvalidateValidationsForAssessment(ctx, assessmentID, "lab_change", s.d.Now())
}
