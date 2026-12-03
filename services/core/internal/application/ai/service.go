// Package ai coordinates bounded proposals from configured model providers.
package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const maxPayloadBytes = 64 << 10

type Deps struct {
	Admin       outbound.AIAdminStore
	Tx          outbound.Transactor
	Reauth      inbound.Reauth
	Store       outbound.AIExecutionStore
	Audit       outbound.AuditSink
	Credentials outbound.CredentialStore
	Providers   map[string]outbound.AIProvider
	NewID       func() string
}

type Service struct{ d Deps }

func New(d Deps) *Service { return &Service{d: d} }

// Disclosure is the server-generated description the program owner approves.
// It binds the immutable endpoint, peer, model, and the effective locality.
func Disclosure(cfg outbound.AIProviderConfig) string {
	b, _ := json.Marshal(struct {
		Provider, Endpoint, Address, Model, Locality string
		Data                                         string
	}{cfg.ID, cfg.Endpoint, cfg.Address.String(), cfg.Model, cfg.Locality,
		"Proposal type and counts of assets and observations. No target names, evidence content or target credentials."})
	return string(b)
}

func (s *Service) Generate(ctx context.Context, attempt outbound.AIAttempt) (outbound.AIProposal, error) {
	if s == nil || s.d.Store == nil || s.d.Audit == nil || s.d.NewID == nil ||
		attempt.JobID == "" || attempt.RequestID == "" || attempt.ClaimEpoch < 1 || attempt.RecoveryGeneration == 0 {
		return outbound.AIProposal{}, outbound.ErrAIProviderDenied
	}
	who, err := audit.Worker(attempt.Worker)
	if err != nil {
		return outbound.AIProposal{}, outbound.ErrAIProviderDenied
	}
	if err := s.d.Audit.Gate(ctx); err != nil {
		return outbound.AIProposal{}, err
	}
	grant, err := s.d.Store.LoadAIGrant(ctx, attempt)
	if err != nil {
		return outbound.AIProposal{}, err
	}
	cfg := grant.Provider
	provider := s.d.Providers[cfg.Adapter]
	if provider == nil || cfg.Version < 1 || grant.ProgramID == "" || grant.AssessmentID == "" ||
		!validKind(grant.Kind) || grant.Assets < 0 || grant.Observations < 0 ||
		grant.Disclosure != sha256.Sum256([]byte(Disclosure(cfg))) {
		return outbound.AIProposal{}, outbound.ErrAIProviderDenied
	}
	prepared, err := provider.Prepare(ctx, cfg, outbound.AIProviderRequest{
		Kind: grant.Kind, Assets: grant.Assets, Observations: grant.Observations,
	})
	if err != nil {
		return outbound.AIProposal{}, err
	}
	if len(prepared.Body) == 0 || len(prepared.Body) > maxPayloadBytes || prepared.Locality != cfg.Locality ||
		(prepared.Locality != "loopback" && prepared.Locality != "remote") {
		return outbound.AIProposal{}, outbound.ErrAIProviderDenied
	}
	prepared.Body = bytes.Clone(prepared.Body)

	var key []byte
	if cfg.CredentialRef != "" {
		if s.d.Credentials == nil || prepared.Locality != "remote" {
			return outbound.AIProposal{}, outbound.ErrCredentialStoreUnavailable
		}
		key, err = s.d.Credentials.Get(ctx, cfg.CredentialRef)
		if err != nil {
			return outbound.AIProposal{}, err
		}
		defer clear(key)
		if len(key) == 0 || bytes.Contains(prepared.Body, key) {
			return outbound.AIProposal{}, outbound.ErrAIProviderDenied
		}
	}
	transmission := outbound.AITransmission{
		ID: s.d.NewID(), Bytes: int64(len(prepared.Body)), Digest: sha256.Sum256(prepared.Body), Locality: prepared.Locality,
	}
	detail, err := (audit.AITransmission{
		Provider: "provider-" + cfg.ID, Bytes: transmission.Bytes, ContentSHA256: hex.EncodeToString(transmission.Digest[:]),
	}).Detail()
	if err != nil {
		return outbound.AIProposal{}, err
	}
	detail["claimEpoch"] = attempt.ClaimEpoch
	event, err := audit.New(s.d.NewID(), audit.Input{
		Actor: who, Action: "ai.transmission", Outcome: audit.Success, RequestID: attempt.RequestID,
		Subject: audit.Subject{ProgramID: grant.ProgramID, AssessmentID: grant.AssessmentID, JobID: attempt.JobID, EntityType: "ai_provider", EntityID: cfg.ID},
		Detail:  detail,
	})
	if err != nil {
		return outbound.AIProposal{}, err
	}
	if err := s.d.Store.RecordAITransmission(ctx, attempt, grant, transmission, event); err != nil {
		return outbound.AIProposal{}, err
	}
	if err := ctx.Err(); err != nil {
		return outbound.AIProposal{}, err
	}
	raw, err := provider.Send(ctx, cfg, prepared, key, func(wireCtx context.Context) error {
		if err := s.d.Audit.Gate(wireCtx); err != nil {
			return err
		}
		current, err := s.d.Store.LoadAIGrant(wireCtx, attempt)
		if err != nil {
			return err
		}
		if current != grant {
			return outbound.ErrAIProviderDenied
		}
		return nil
	})
	if err != nil {
		return outbound.AIProposal{}, err
	}
	body, err := proposalBody(raw, grant.Kind)
	if err != nil || (len(key) != 0 && strings.Contains(body, string(key))) {
		return outbound.AIProposal{}, outbound.ErrAIResponseInvalid
	}
	proposal := outbound.AIProposal{
		ID: s.d.NewID(), ProgramID: grant.ProgramID, AssessmentID: grant.AssessmentID, JobID: attempt.JobID,
		ProviderID: cfg.ID, Kind: grant.Kind, Origin: "ai", Body: body,
	}
	if err := s.d.Store.SaveAIProposal(ctx, attempt, grant, proposal); err != nil {
		return outbound.AIProposal{}, err
	}
	return proposal, nil
}

func validKind(kind outbound.AIProposalKind) bool {
	return kind == outbound.AIAnalysisNote || kind == outbound.AIReportDraft
}

func proposalBody(raw []byte, want outbound.AIProposalKind) (string, error) {
	if len(raw) > maxPayloadBytes || !utf8.Valid(raw) {
		return "", outbound.ErrAIResponseInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return "", outbound.ErrAIResponseInvalid
	}
	fields := make(map[string]string, 2)
	for dec.More() {
		token, err := dec.Token()
		field, ok := token.(string)
		if _, duplicate := fields[field]; err != nil || !ok || duplicate || (field != "kind" && field != "body") {
			return "", outbound.ErrAIResponseInvalid
		}
		var value string
		if err := dec.Decode(&value); err != nil {
			return "", outbound.ErrAIResponseInvalid
		}
		fields[field] = value
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') {
		return "", outbound.ErrAIResponseInvalid
	}
	if _, err := dec.Token(); err != io.EOF || fields["kind"] != string(want) ||
		strings.TrimSpace(fields["body"]) == "" || strings.ContainsRune(fields["body"], 0) {
		return "", outbound.ErrAIResponseInvalid
	}
	return fields["body"], nil
}
