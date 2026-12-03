package ai_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/ai"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type fakeAIStore struct {
	steps                                 []string
	grant                                 outbound.AIGrant
	denied, auditFailed, revokeAfterAudit bool
}

func (f *fakeAIStore) LoadAIGrant(context.Context, outbound.AIAttempt) (outbound.AIGrant, error) {
	if f.denied {
		return outbound.AIGrant{}, outbound.ErrAIProviderDenied
	}
	return f.grant, nil
}

func (f *fakeAIStore) RecordAITransmission(_ context.Context, _ outbound.AIAttempt, _ outbound.AIGrant, _ outbound.AITransmission, _ audit.Event) error {
	if f.auditFailed {
		return outbound.ErrAuditNotRecorded
	}
	f.steps = append(f.steps, "audit committed")
	if f.revokeAfterAudit {
		f.denied = true
	}
	return nil
}

func (f *fakeAIStore) SaveAIProposal(_ context.Context, _ outbound.AIAttempt, _ outbound.AIGrant, result outbound.AIProposal) error {
	if result.Origin != "ai" || result.Kind != outbound.AIAnalysisNote {
		return outbound.ErrAIResponseInvalid
	}
	f.steps = append(f.steps, "proposal saved")
	return nil
}

type fakeProvider struct {
	store    *fakeAIStore
	response string
}

func (f fakeProvider) Prepare(_ context.Context, _ outbound.AIProviderConfig, in outbound.AIProviderRequest) (outbound.AIPreparedRequest, error) {
	if in.Kind != outbound.AIAnalysisNote || in.Assets != 4 || in.Observations != 6 {
		return outbound.AIPreparedRequest{}, outbound.ErrAIProviderDenied
	}
	return outbound.AIPreparedRequest{Body: []byte("synthetic metadata"), Locality: "loopback"}, nil
}

func (f fakeProvider) Send(ctx context.Context, _ outbound.AIProviderConfig, _ outbound.AIPreparedRequest, _ []byte, beforeWire func(context.Context) error) ([]byte, error) {
	if err := beforeWire(ctx); err != nil {
		return nil, err
	}
	f.store.steps = append(f.store.steps, "provider called")
	return []byte(f.response), nil
}

type auditGate struct{ err error }

func (a auditGate) Gate(context.Context) error { return a.err }
func (a auditGate) Require(context.Context, audit.Event) error {
	return errors.New("use committed store for transmissions")
}
func (a auditGate) Record(context.Context, audit.Event) error { return nil }

func TestAIProposalRequiresCommittedAuditAndCarriesNoAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, response                        string
		denied, auditFailed, revokeAfterAudit bool
		wantErr                               error
		steps                                 []string
	}{
		{name: "success", response: `{"kind":"analysis_note","body":"Summary of fixture counts"}`, steps: []string{"audit committed", "provider called", "proposal saved"}},
		{name: "disabled", denied: true, wantErr: outbound.ErrAIProviderDenied},
		{name: "revoked after audit", revokeAfterAudit: true, wantErr: outbound.ErrAIProviderDenied, steps: []string{"audit committed"}},
		{name: "audit failure", auditFailed: true, wantErr: outbound.ErrAuditNotRecorded},
		{name: "tool call rejected", response: `{"kind":"analysis_note","body":"text","tool":{"name":"shell"}}`, wantErr: outbound.ErrAIResponseInvalid, steps: []string{"audit committed", "provider called"}},
		{name: "verified rejected", response: `{"kind":"verified","body":"text"}`, wantErr: outbound.ErrAIResponseInvalid, steps: []string{"audit committed", "provider called"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeAIStore{grant: outbound.AIGrant{
				Provider:  outbound.AIProviderConfig{ID: "018fc730-5e84-7834-8f6a-1bb651096ca1", Adapter: "loopback", Locality: "loopback", Version: 1},
				ProgramID: "018fc730-5e84-7834-8f6a-1bb651096ca2", AssessmentID: "018fc730-5e84-7834-8f6a-1bb651096ca3",
				Kind: outbound.AIAnalysisNote, Disclosure: [32]byte{1}, Assets: 4, Observations: 6,
			}, denied: tc.denied, auditFailed: tc.auditFailed, revokeAfterAudit: tc.revokeAfterAudit}
			store.grant.Disclosure = sha256.Sum256([]byte(ai.Disclosure(store.grant.Provider)))
			svc := ai.New(ai.Deps{
				Store: store, Audit: auditGate{}, Providers: map[string]outbound.AIProvider{"loopback": fakeProvider{store: store, response: tc.response}},
				NewID: func() string { return "018fc730-5e84-7834-8f6a-1bb651096ca4" },
			})
			proposal, err := svc.Generate(t.Context(), outbound.AIAttempt{
				JobID: "018fc730-5e84-7834-8f6a-1bb651096ca5", RequestID: "018fc730-5e84-7834-8f6a-1bb651096ca6", Worker: "fixture", ClaimEpoch: 1, RecoveryGeneration: 1,
			})
			if !errors.Is(err, tc.wantErr) || !reflect.DeepEqual(store.steps, tc.steps) {
				t.Fatalf("Generate err=%v steps=%v, want %v and %v", err, store.steps, tc.wantErr, tc.steps)
			}
			if err == nil && (proposal.Origin != "ai" || proposal.ProviderID != store.grant.Provider.ID) {
				t.Fatal("proposal missing attribution")
			}
		})
	}
}
