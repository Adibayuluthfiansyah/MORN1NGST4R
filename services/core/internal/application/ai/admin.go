package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/identity"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type ConfigureInput struct {
	Name, Adapter, Endpoint, Model, RequestID, ReauthGrantID string
	Address                                                  netip.Addr
	Key                                                      []byte
}

func (s *Service) Configure(ctx context.Context, p inbound.Principal, in ConfigureInput) (outbound.AIProviderConfig, error) {
	who, err := human(p)
	if err != nil {
		return outbound.AIProviderConfig{}, err
	}
	if err := s.adminGate(ctx); err != nil {
		return outbound.AIProviderConfig{}, err
	}
	backend := s.d.Providers[in.Adapter]
	label := strings.TrimSpace(in.Name)
	if backend == nil || label == "" || len(label) > 128 || strings.ContainsAny(label, "\r\n\x00") ||
		(in.Adapter == "loopback" && len(in.Key) != 0) || len(in.Key) > 4096 || bytes.ContainsAny(in.Key, "\r\n\x00") {
		return outbound.AIProviderConfig{}, outbound.ErrAIProviderDenied
	}
	if len(in.Key) > 0 && (strings.Contains(in.Endpoint, string(in.Key)) || strings.Contains(in.Model, string(in.Key)) ||
		strings.Contains(label, string(in.Key))) {
		return outbound.AIProviderConfig{}, outbound.ErrAIProviderDenied
	}
	cfg := outbound.AIProviderConfig{ID: s.d.NewID(), Adapter: in.Adapter, Endpoint: in.Endpoint, Model: in.Model, Address: in.Address, Version: 1}
	checked, err := backend.Prepare(ctx, cfg, outbound.AIProviderRequest{Kind: outbound.AIAnalysisNote})
	if err != nil {
		return outbound.AIProviderConfig{}, err
	}
	cfg.Locality = checked.Locality
	if cfg.Locality != "loopback" && cfg.Locality != "remote" {
		return outbound.AIProviderConfig{}, outbound.ErrAIProviderDenied
	}
	hash, err := ConfigReauthSubject(cfg.Adapter, cfg.Endpoint, cfg.Model, cfg.Address)
	if err != nil {
		return outbound.AIProviderConfig{}, err
	}
	if len(in.Key) > 0 {
		if s.d.Credentials == nil {
			return outbound.AIProviderConfig{}, outbound.ErrCredentialStoreUnavailable
		}
		cfg.CredentialRef = s.d.NewID()
	}

	event, err := audit.New(s.d.NewID(), audit.Input{
		Actor: who, Action: "ai.provider_configured", Outcome: audit.Success, RequestID: in.RequestID,
		Subject: audit.Subject{EntityType: "ai_provider", EntityID: cfg.ID},
	})
	if err != nil {
		return outbound.AIProviderConfig{}, err
	}
	var keyStored, writesComplete bool
	err = s.d.Admin.InAIConfigTx(ctx, func(txCtx context.Context) error {
		if err := s.consume(txCtx, p, in.ReauthGrantID, hash); err != nil {
			return err
		}
		if cfg.CredentialRef != "" {
			if err := s.d.Credentials.Put(txCtx, cfg.CredentialRef, in.Key); err != nil {
				return err
			}
			keyStored = true
		}
		if err := s.d.Admin.AddAIProvider(txCtx, cfg, p.UserID(), label); err != nil {
			return err
		}
		if err := s.d.Audit.Require(txCtx, event); err != nil {
			return err
		}
		writesComplete = true
		return nil
	})
	if err != nil {
		// When commit is uncertain, keep the item because a persisted row may reference it.
		if keyStored && !writesComplete {
			err = errors.Join(err, s.d.Credentials.Delete(context.WithoutCancel(ctx), cfg.CredentialRef))
		}
		return outbound.AIProviderConfig{}, err
	}
	return cfg, nil
}

func ConfigReauthSubject(adapter, endpoint, model string, address netip.Addr) ([32]byte, error) {
	return identity.SubjectHash(identity.PurposeProviderEnablement, map[string]any{
		"action": "configure", "adapter": adapter, "endpoint": endpoint, "model": model, "address": address.String(),
	})
}

func EnablementReauthSubject(programID, providerID string, digest [32]byte) ([32]byte, error) {
	return identity.SubjectHash(identity.PurposeProviderEnablement, map[string]any{
		"action": "enable", "programId": programID, "providerId": providerID, "disclosureHash": hex.EncodeToString(digest[:]),
	})
}

func (s *Service) ProviderDisclosure(ctx context.Context, p inbound.Principal, programID, providerID string) (string, error) {
	if _, err := human(p); err != nil {
		return "", err
	}
	if s.d.Admin == nil {
		return "", outbound.ErrAIProviderDenied
	}
	cfg, err := s.d.Admin.AIProviderForProgramOwner(ctx, p.UserID(), programID, providerID)
	if err != nil {
		return "", err
	}
	return Disclosure(cfg), nil
}

func (s *Service) Enable(ctx context.Context, p inbound.Principal, programID, providerID, requestID, reauthGrantID string, digest [32]byte) error {
	who, err := human(p)
	if err != nil {
		return err
	}
	if err := s.adminGate(ctx); err != nil {
		return err
	}
	return s.d.Tx.InTx(ctx, func(txCtx context.Context) error {
		cfg, err := s.d.Admin.AIProviderForProgramOwner(txCtx, p.UserID(), programID, providerID)
		if err != nil {
			return err
		}
		if digest != sha256.Sum256([]byte(Disclosure(cfg))) {
			return outbound.ErrAIProviderDenied
		}
		subject, err := EnablementReauthSubject(programID, providerID, digest)
		if err != nil {
			return err
		}
		if err := s.consume(txCtx, p, reauthGrantID, subject); err != nil {
			return err
		}
		if err := s.d.Admin.SetAIProviderConsent(txCtx, p.UserID(), programID, cfg, digest, reauthGrantID); err != nil {
			return err
		}
		event, err := audit.New(s.d.NewID(), audit.Input{
			Actor: who, Action: "ai.provider_enabled", Outcome: audit.Success, RequestID: requestID,
			Subject: audit.Subject{ProgramID: programID, EntityType: "ai_provider", EntityID: providerID},
			Detail:  map[string]any{"disclosureHash": hex.EncodeToString(digest[:])},
		})
		if err != nil {
			return err
		}
		return s.d.Audit.Require(txCtx, event)
	})
}

func (s *Service) Disable(ctx context.Context, p inbound.Principal, programID, providerID, requestID string) error {
	who, err := human(p)
	if err != nil {
		return err
	}
	if s.d.Admin == nil || s.d.Audit == nil || s.d.NewID == nil {
		return outbound.ErrAIProviderDenied
	}
	event, err := audit.New(s.d.NewID(), audit.Input{
		Actor: who, Action: "ai.provider_disabled", Outcome: audit.Success, RequestID: requestID,
		Subject: audit.Subject{ProgramID: programID, EntityType: "ai_provider", EntityID: providerID},
	})
	if err != nil {
		return err
	}
	if err := s.d.Admin.RevokeAIProviderConsent(ctx, p.UserID(), programID, providerID); err != nil {
		return err
	}
	return s.d.Audit.Record(ctx, event)
}

func (s *Service) adminGate(ctx context.Context) error {
	if s.d.Admin == nil || s.d.Tx == nil || s.d.Audit == nil || s.d.NewID == nil {
		return outbound.ErrAIProviderDenied
	}
	return s.d.Audit.Gate(ctx)
}

func (s *Service) consume(ctx context.Context, p inbound.Principal, grantID string, subject [32]byte) error {
	if s.d.Reauth == nil || grantID == "" {
		return inbound.ErrReauthRequired
	}
	return s.d.Reauth.Consume(ctx, p, inbound.ReauthUse{GrantID: grantID, Purpose: identity.PurposeProviderEnablement, SubjectHash: subject})
}

func human(p inbound.Principal) (audit.Actor, error) {
	if p == nil || !p.Actor().IsHuman() || p.Actor().ID() != p.UserID() {
		return audit.Actor{}, outbound.ErrActorForbidden
	}
	return audit.FromActor(p.Actor())
}
