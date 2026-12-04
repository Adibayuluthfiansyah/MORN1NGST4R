// Package inventory implements M20 Asset and Endpoint Inventory (D-76, D-89,
// TD-M2-11): domains, addresses, services, HTTP services, technologies,
// endpoints, and parameters with origin and append-only observation history.
// Promotion to a testable target (E4) runs through the M7 application/scope
// evaluator together with the shared AddressPolicy, records the audit event,
// and leaves denied assets as observations. No scheduler or scanner exists here.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type Deps struct {
	ImportScope   outbound.SubdomainImportScope
	Tx            outbound.Transactor
	Store         outbound.InventoryStore
	Evaluator     inbound.ScopeEvaluator // M7 application/scope evaluator (sole caller of scope.Decide)
	AddressPolicy outbound.AddressPolicy // Shared M9/M17 address policy (D-89)
	Resolver      outbound.DNSResolver
	Audit         outbound.AuditSink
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

// IngestInput uses the host as CanonicalKey for technology observations and the
// endpoint URL for parameters. Metadata supplies the name and, for a parameter,
// its location. Parameter values are outside the inventory projection.
type IngestInput struct {
	ProgramID      string
	AssessmentID   string
	Kind           outbound.AssetKind
	CanonicalKey   string
	Origin         string
	EvidenceID     string
	JobID          string
	AttemptID      string
	ScopeVersionID string
	Metadata       map[string]any
}

// Ingest records a discovered asset/endpoint as status="observation" and appends
// an immutable observation row. Repeated ingestion of the same canonical key
// appends a new observation without overwriting earlier observations (D-76).
func (s *Service) Ingest(ctx context.Context, in IngestInput) (outbound.AssetRecord, outbound.AssetObservationRecord, error) {
	if in.ProgramID == "" || in.AssessmentID == "" || strings.TrimSpace(in.CanonicalKey) == "" || strings.TrimSpace(in.Origin) == "" {
		return outbound.AssetRecord{}, outbound.AssetObservationRecord{}, errors.New("inventory: program, assessment, canonical key, and origin are required")
	}
	if !validAssetKind(in.Kind) {
		return outbound.AssetRecord{}, outbound.AssetObservationRecord{}, fmt.Errorf("inventory: invalid asset kind %q", in.Kind)
	}
	now := s.d.Now().UTC()
	key := strings.TrimSpace(in.CanonicalKey)
	switch in.Kind {
	case outbound.AssetHTTPService, outbound.AssetEndpoint, outbound.AssetParameter:
		// URL paths and parameter names can be case-sensitive.
	default:
		key = strings.ToLower(key)
	}
	assetID := s.d.NewID()
	obsID := s.d.NewID()
	asset := outbound.AssetRecord{
		ID:              assetID,
		ProgramID:       in.ProgramID,
		AssessmentID:    in.AssessmentID,
		Kind:            in.Kind,
		CanonicalKey:    key,
		Origin:          strings.TrimSpace(in.Origin),
		Status:          outbound.AssetStatusObservation,
		Metadata:        cloneMap(in.Metadata),
		FirstObservedAt: now,
		LastObservedAt:  now,
	}
	obs := outbound.AssetObservationRecord{
		ID:             obsID,
		AssetID:        assetID,
		ProgramID:      in.ProgramID,
		AssessmentID:   in.AssessmentID,
		Origin:         strings.TrimSpace(in.Origin),
		EvidenceID:     in.EvidenceID,
		JobID:          in.JobID,
		AttemptID:      in.AttemptID,
		ScopeVersionID: in.ScopeVersionID,
		Metadata:       cloneMap(in.Metadata),
		ObservedAt:     now,
	}
	saved, err := s.d.Store.UpsertAssetAndAppendObservation(ctx, asset, obs)
	if err != nil {
		return outbound.AssetRecord{}, outbound.AssetObservationRecord{}, err
	}
	obs.AssetID = saved.ID
	return saved, obs, nil
}

type PromoteInput struct {
	AssetID   string
	Host      string
	Port      uint16
	ScopeReq  inbound.ScopeRequest // Point forced to scope.PointE4
	RequestID string
}

type PromoteResult struct {
	Asset         outbound.AssetRecord
	Promoted      bool
	ScopeDecision inbound.ScopeResult
	AddressReason string
}

// Promote evaluates a discovered asset at E4 through the M7 application/scope
// evaluator together with the shared AddressPolicy (D-89, TD-M2-11), audits the
// result, and keeps the asset in status="observation" if either check denies.
func (s *Service) Promote(ctx context.Context, p inbound.Principal, in PromoteInput) (PromoteResult, error) {
	if p == nil || !p.Actor().IsHuman() {
		return PromoteResult{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return PromoteResult{}, err
	}
	if s.d.Evaluator == nil {
		return PromoteResult{}, errors.New("inventory: scope evaluator unavailable")
	}
	asset, err := s.d.Store.GetAsset(ctx, in.AssetID)
	if err != nil {
		return PromoteResult{}, err
	}
	host, port, err := promotionTarget(asset, in.Port)
	if err != nil {
		return PromoteResult{}, err
	}
	// The stored asset is the only source of the target. A caller may pass the
	// host/port it believes it is promoting; a mismatch is refused. An empty
	// host means "use the stored asset host" (the workflow path, which only
	// knows the asset id). The program/assessment binding is always enforced.
	if (in.Host != "" && host != in.Host) || (in.Port != 0 && port != in.Port) ||
		in.ScopeReq.Job.ProgramID != asset.ProgramID || in.ScopeReq.Job.AssessmentID != asset.AssessmentID {
		return PromoteResult{}, errors.New("inventory: requested target or scope does not match stored asset")
	}

	now := s.d.Now().UTC()
	// 1. Evaluate scope at E4 through M7 application/scope evaluator (TD-M2-11).
	req := in.ScopeReq
	req.Point = scope.PointE4
	scopeRes, err := s.d.Evaluator.Evaluate(ctx, req)
	if err != nil {
		return PromoteResult{}, err
	}
	op := scopeRes.Input.Operation
	if scopeRes.Allowed() && (op.AssessmentID() != asset.AssessmentID || op.Target() != host || op.Port() != port) {
		return PromoteResult{}, errors.New("inventory: scope decision does not match stored asset")
	}

	// 2. Evaluate shared AddressPolicy (D-89). Missing policy or DNS error -> deny.
	addrAllowed, addrReason := s.checkAddressPolicy(ctx, asset.ProgramID, asset.AssessmentID, host, port, now)

	if !scopeRes.Allowed() || !addrAllowed {
		if ev, aerr := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "asset.promoted",
			Outcome:   audit.Denied,
			Reason:    firstNonEmpty(addrReason, "scope_denied"),
			RequestID: in.RequestID,
			Subject: audit.Subject{
				ProgramID:    asset.ProgramID,
				AssessmentID: asset.AssessmentID,
				DecisionID:   scopeRes.DecisionID,
				EntityType:   "asset",
				EntityID:     asset.ID,
			},
			Detail: map[string]any{"scopeAllowed": scopeRes.Allowed(), "addressReason": addrReason},
		}); aerr == nil && s.d.Audit != nil {
			_ = s.d.Audit.Record(ctx, ev)
		}
		// Denied asset stays status="observation".
		return PromoteResult{
			Asset:         asset,
			Promoted:      false,
			ScopeDecision: scopeRes,
			AddressReason: addrReason,
		}, nil
	}

	// Promotion and its required audit must commit together.
	if s.d.Audit == nil || s.d.Tx == nil {
		return PromoteResult{}, errors.New("inventory: promotion requires audit and a transaction")
	}
	scopeVersionID := scopeRes.Input.Policy.ScopeVersionID
	if scopeVersionID == "" {
		return PromoteResult{}, outbound.ErrPromotionScopeChanged
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return PromoteResult{}, err
	}
	ev, err := audit.New(s.d.NewID(), audit.Input{
		Actor:     who,
		Action:    "asset.promoted",
		Outcome:   audit.Success,
		RequestID: in.RequestID,
		Subject: audit.Subject{
			ProgramID:      asset.ProgramID,
			AssessmentID:   asset.AssessmentID,
			ScopeVersionID: scopeVersionID,
			DecisionID:     scopeRes.DecisionID,
			EntityType:     "asset",
			EntityID:       asset.ID,
		},
		Detail: map[string]any{"addressReason": addrReason},
	})
	if err != nil {
		return PromoteResult{}, err
	}
	var promoted outbound.AssetRecord
	if err := s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		var err error
		promoted, err = s.d.Store.MarkPromoted(txCtx, asset.ID, scopeVersionID, p.UserID(), now)
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	}); err != nil {
		return PromoteResult{}, err
	}

	return PromoteResult{
		Asset:         promoted,
		Promoted:      true,
		ScopeDecision: scopeRes,
		AddressReason: addrReason,
	}, nil
}

func promotionTarget(asset outbound.AssetRecord, requestedPort uint16) (string, uint16, error) {
	host, port, explicitPort := asset.CanonicalKey, requestedPort, ""
	switch asset.Kind {
	case outbound.AssetDomain, outbound.AssetAddress:
	case outbound.AssetService:
		var err error
		host, explicitPort, err = net.SplitHostPort(asset.CanonicalKey)
		if err != nil || explicitPort == "" {
			return "", 0, errors.New("inventory: stored service has no valid host and port")
		}
	case outbound.AssetEndpoint, outbound.AssetHTTPService:
		u, err := url.Parse(asset.CanonicalKey)
		if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "", 0, errors.New("inventory: invalid stored endpoint URL")
		}
		host, explicitPort = u.Hostname(), u.Port()
		port = 80
		if u.Scheme == "https" {
			port = 443
		}
	default:
		return "", 0, errors.New("inventory: asset kind has no independently identifiable destination")
	}
	if explicitPort != "" {
		parsed, err := strconv.ParseUint(explicitPort, 10, 16)
		if err != nil {
			return "", 0, err
		}
		port = uint16(parsed)
	}
	target, err := scope.ParseTarget(host, port)
	if err != nil {
		return "", 0, err
	}
	if target.Addr.IsValid() {
		return target.Addr.String(), port, nil
	}
	return string(target.Host), port, nil
}

func (s *Service) checkAddressPolicy(ctx context.Context, programID, assessmentID, host string, port uint16, now time.Time) (bool, string) {
	if s.d.AddressPolicy == nil {
		return false, "deny_address_policy_unavailable"
	}
	if port == 0 {
		port = 443
	}
	var (
		addrs      []netip.Addr
		wasLiteral bool
	)
	if ip, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		addrs = []netip.Addr{ip}
		wasLiteral = true
	} else {
		if s.d.Resolver == nil {
			return false, "dns_resolution_failed"
		}
		ips, err := s.d.Resolver.LookupNetIP(ctx, strings.TrimSpace(host))
		if err != nil || len(ips) == 0 {
			return false, "dns_resolution_failed"
		}
		addrs = ips
	}
	for _, ip := range addrs {
		dec, err := s.d.AddressPolicy.Evaluate(ctx, outbound.AddressCheckRequest{
			ProgramID:    programID,
			AssessmentID: assessmentID,
			Origin:       outbound.OriginValidation,
			Addr:         ip,
			Port:         port,
			WasLiteralIP: wasLiteral,
			Now:          now,
		})
		if err != nil {
			return false, "deny_address_policy_unavailable"
		}
		if !dec.Allowed {
			return false, string(dec.Reason)
		}
	}
	return true, "allowed"
}

func validAssetKind(k outbound.AssetKind) bool {
	switch k {
	case outbound.AssetDomain, outbound.AssetAddress, outbound.AssetService,
		outbound.AssetHTTPService, outbound.AssetTechnology, outbound.AssetEndpoint, outbound.AssetParameter:
		return true
	default:
		return false
	}
}

func cloneMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" && a != "allowed" {
		return a
	}
	return b
}
