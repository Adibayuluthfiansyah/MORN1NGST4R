// Package lab implements the M17 lab registration and lifecycle use cases
// (D-32, D-47, D-89): binding lab ranges to program, assessment, target, and
// scope version; validating ranges against the single shared AddressPolicy;
// requiring explicit ports for loopback/local-interface targets; and enforcing
// audited expiry and revocation that immediately stops dependent egress/jobs.
package lab

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type Deps struct {
	Store         outbound.LabStore
	Tx            outbound.Transactor
	Reauth        inbound.Reauth
	Audit         outbound.AuditSink
	AddressPolicy outbound.AddressPolicy
	// OnRevoke is invoked whenever a lab is revoked or expires so active proxy
	// tunnels and dependent jobs stop within the <= 30s G-revoke budget.
	// Returning an error leaves the invalidation recoverable via ReconcileInvalidations.
	OnRevoke func(ctx context.Context, assessmentID, reason string) error
	NewID    func() string
	Now      func() time.Time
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

type RegisterLabInput struct {
	ProgramID              string
	AssessmentID           string
	TargetID               string
	Kind                   string // "address", "cidr", "hostname"
	Ranges                 []netip.Prefix
	AllowedPorts           []uint16
	ScopeVersionID         string
	AttestationTextVersion string
	ExpiresAt              time.Time
	ReauthGrantID          string
	RequestID              string
}

func (s *Service) RegisterLab(ctx context.Context, p inbound.Principal, in RegisterLabInput) (outbound.LabRegistrationRecord, error) {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.LabRegistrationRecord{}, outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return outbound.LabRegistrationRecord{}, err
	}
	if s.d.AddressPolicy == nil {
		return outbound.LabRegistrationRecord{}, outbound.ErrAddressPolicyUnavailable
	}
	if in.ProgramID == "" || in.AssessmentID == "" || in.TargetID == "" || in.ScopeVersionID == "" || len(in.Ranges) == 0 {
		return outbound.LabRegistrationRecord{}, errors.New("lab: program, assessment, target, scope version, and ranges are required")
	}
	if in.Kind != "address" && in.Kind != "cidr" && in.Kind != "hostname" {
		return outbound.LabRegistrationRecord{}, fmt.Errorf("lab: invalid kind %q", in.Kind)
	}
	now := s.d.Now().UTC()
	if !in.ExpiresAt.After(now) {
		return outbound.LabRegistrationRecord{}, errors.New("lab: expires_at must be in the future")
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.LabRegistrationRecord{}, err
	}

	portsRequired := false
	labID := s.d.NewID()
	rangeRecs := make([]outbound.LabRangeRecord, 0, len(in.Ranges))
	portsCanon := formatCanonicalPorts(in.AllowedPorts)

	for _, rawPfx := range in.Ranges {
		if !rawPfx.IsValid() {
			return outbound.LabRegistrationRecord{}, outbound.ErrLabForbiddenClass
		}
		pfx := rawPfx.Masked()
		// Enforce CIDR minimum floor (D-38, D-47, D-87): /24 IPv4, /48 IPv6.
		if pfx.Addr().Is4() && pfx.Bits() < scope.MinPrefixLenV4 {
			return outbound.LabRegistrationRecord{}, scope.ErrPrefixTooShort
		}
		if pfx.Addr().Is6() && pfx.Bits() < scope.MinPrefixLenV6 {
			return outbound.LabRegistrationRecord{}, scope.ErrPrefixTooShort
		}

		// Consult the single shared AddressPolicy (D-89) using OriginValidation
		// so forbidden classes (D-72 metadata, link-local, multicast, unspecified,
		// broadcast, reserved, embedded-IPv4/SIIT, D-54 own endpoints) are refused.
		checkPort := uint16(80)
		if len(in.AllowedPorts) > 0 {
			checkPort = in.AllowedPorts[0]
		}
		dec, err := s.d.AddressPolicy.Evaluate(ctx, outbound.AddressCheckRequest{
			ProgramID:    in.ProgramID,
			AssessmentID: in.AssessmentID,
			Origin:       outbound.OriginValidation,
			Addr:         pfx.Addr(),
			Port:         checkPort,
			WasLiteralIP: true,
			Now:          now,
		})
		if err != nil {
			return outbound.LabRegistrationRecord{}, err
		}
		switch dec.Reason {
		case outbound.DenyLoopback, outbound.DenyLocalInterface:
			portsRequired = true
		case outbound.DenyPrivate, outbound.DenySharedAddress, outbound.DenyUniqueLocal:
			// Lab-eligible non-public classes.
		default:
			return outbound.LabRegistrationRecord{}, fmt.Errorf("%w: %s", outbound.ErrLabForbiddenClass, dec.Reason)
		}

		rangeRecs = append(rangeRecs, outbound.LabRangeRecord{
			ID:                s.d.NewID(),
			LabRegistrationID: labID,
			RangeCIDR:         pfx,
			PortsCanonical:    portsCanon,
		})
	}

	if portsRequired && len(in.AllowedPorts) == 0 {
		return outbound.LabRegistrationRecord{}, outbound.ErrLabPortsRequired
	}

	attestVer := in.AttestationTextVersion
	if attestVer == "" {
		attestVer = "lab-v1"
	}
	reg := outbound.LabRegistrationRecord{
		ID:                     labID,
		ProgramID:              in.ProgramID,
		AssessmentID:           in.AssessmentID,
		TargetID:               in.TargetID,
		Kind:                   in.Kind,
		PortsCanonical:         portsCanon,
		PortsRequired:          portsRequired,
		ScopeVersionID:         in.ScopeVersionID,
		AttestationTextVersion: attestVer,
		RegisteredBy:           p.UserID(),
		ReauthGrantID:          in.ReauthGrantID,
		ExpiresAt:              in.ExpiresAt.UTC(),
		Status:                 "active",
	}

	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		if s.d.Reauth == nil {
			return inbound.ErrReauthRequired
		}
		subHash, hErr := identity.SubjectHash(identity.PurposeLabRegistration, map[string]any{
			"programId":    in.ProgramID,
			"assessmentId": in.AssessmentID,
			"targetId":     in.TargetID,
		})
		if hErr != nil {
			return hErr
		}
		if err := s.d.Reauth.Consume(txCtx, p, inbound.ReauthUse{
			GrantID:     in.ReauthGrantID,
			Purpose:     identity.PurposeLabRegistration,
			SubjectHash: subHash,
		}); err != nil {
			return err
		}
		if err := s.d.Store.InsertLabRegistration(txCtx, reg, rangeRecs); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "lab.registered",
			Outcome:   audit.Success,
			RequestID: in.RequestID,
			Subject:   audit.Subject{ProgramID: in.ProgramID, AssessmentID: in.AssessmentID, EntityType: "lab_registration", EntityID: labID},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, ev)
	})
	if err != nil {
		return outbound.LabRegistrationRecord{}, err
	}
	return reg, nil
}

func (s *Service) RevokeLab(ctx context.Context, p inbound.Principal, labID, reason, requestID string) error {
	if p == nil || !p.Actor().IsHuman() {
		return outbound.ErrActorForbidden
	}
	who, err := audit.FromActor(p.Actor())
	if err != nil {
		return err
	}
	if strings.TrimSpace(reason) == "" {
		return errors.New("lab: revoke reason is required")
	}
	var assessmentID, programID string
	err = s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		var rErr error
		now := s.d.Now()
		assessmentID, programID, rErr = s.d.Store.RevokeLabRegistration(txCtx, labID, p.UserID(), strings.TrimSpace(reason), now)
		if rErr != nil {
			return rErr
		}
		if _, err := s.d.Store.InvalidateJobsForAssessment(txCtx, assessmentID, "lab_revoked", now); err != nil {
			return err
		}
		ev, err := audit.New(s.d.NewID(), audit.Input{
			Actor:     who,
			Action:    "lab.revoked",
			Outcome:   audit.Success,
			RequestID: requestID,
			Subject:   audit.Subject{ProgramID: programID, AssessmentID: assessmentID, EntityType: "lab_registration", EntityID: labID},
			Detail:    map[string]any{"note": strings.TrimSpace(reason)},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Record(txCtx, ev)
	})
	if err != nil {
		return err
	}
	if s.d.OnRevoke != nil && assessmentID != "" {
		if err := s.d.OnRevoke(ctx, assessmentID, "lab_revoked:"+strings.TrimSpace(reason)); err != nil {
			return fmt.Errorf("lab: revoked in db, active egress revoke failed (retryable): %w", err)
		}
	}
	return nil
}

func (s *Service) ExpireDueLabs(ctx context.Context) (int, error) {
	now := s.d.Now()
	var expired []outbound.ExpiredLabRecord
	err := s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		var eErr error
		expired, eErr = s.d.Store.ExpireDueLabs(txCtx, now)
		if eErr != nil {
			return eErr
		}
		seenAssess := map[string]struct{}{}
		for _, rec := range expired {
			if _, ok := seenAssess[rec.AssessmentID]; !ok {
				seenAssess[rec.AssessmentID] = struct{}{}
				if _, err := s.d.Store.InvalidateJobsForAssessment(txCtx, rec.AssessmentID, "lab_expired", now); err != nil {
					return err
				}
			}
			ev, err := audit.New(s.d.NewID(), audit.Input{
				Actor:   audit.System(),
				Action:  "lab.expired",
				Outcome: audit.Success,
				Subject: audit.Subject{ProgramID: rec.ProgramID, AssessmentID: rec.AssessmentID, EntityType: "lab_registration", EntityID: rec.LabID},
			})
			if err != nil {
				return err
			}
			if err := s.d.Audit.Record(txCtx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if s.d.OnRevoke != nil {
		seenAssess := map[string]struct{}{}
		var firstErr error
		for _, rec := range expired {
			if _, ok := seenAssess[rec.AssessmentID]; ok {
				continue
			}
			seenAssess[rec.AssessmentID] = struct{}{}
			if err := s.d.OnRevoke(ctx, rec.AssessmentID, "lab_expired"); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return len(expired), fmt.Errorf("lab: expired in db, active egress revoke failed (retryable): %w", firstErr)
		}
	}
	return len(expired), nil
}

// ReconcileInvalidations recovers any pending job stop-requests or OnRevoke
// deliveries for assessments whose labs are revoked/expired (crash/retry recovery).
func (s *Service) ReconcileInvalidations(ctx context.Context) (int, error) {
	assessments, err := s.d.Store.ListAssessmentsNeedingLabInvalidation(ctx)
	if err != nil {
		return 0, err
	}
	now := s.d.Now()
	reconciled := 0
	for _, assessID := range assessments {
		if _, err := s.d.Store.InvalidateJobsForAssessment(ctx, assessID, "lab_inactive_reconciled", now); err != nil {
			return reconciled, err
		}
		if s.d.OnRevoke != nil {
			if err := s.d.OnRevoke(ctx, assessID, "lab_inactive_reconciled"); err != nil {
				return reconciled, err
			}
		}
		reconciled++
	}
	return reconciled, nil
}

func formatCanonicalPorts(ports []uint16) string {
	if len(ports) == 0 {
		return ""
	}
	cp := append([]uint16(nil), ports...)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	parts := make([]string, len(cp))
	for i, p := range cp {
		parts[i] = strconv.Itoa(int(p))
	}
	return strings.Join(parts, ",")
}
