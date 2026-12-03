package ai

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type recordingPolicy struct{ calls int }

func (p *recordingPolicy) Evaluate(context.Context, outbound.AddressCheckRequest) (outbound.AddressDecision, error) {
	p.calls++
	return outbound.AddressDecision{Allowed: true}, nil
}

func TestRemoteDNSChangeRefusesBeforeDialOrDisclosure(t *testing.T) {
	pin := netip.MustParseAddrPort("203.0.113.42:443")
	policy := &recordingPolicy{}
	p := NewOpenAICompatible(policy)
	p.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{pin.Addr(), netip.MustParseAddr("203.0.113.43")}, nil
	}
	cfg := outbound.AIProviderConfig{
		Adapter: "openai_compatible", Endpoint: "https://provider.example.test/v1/chat/completions",
		Model: "fixture", Address: pin.Addr(),
	}
	prepared, err := p.Prepare(t.Context(), cfg, outbound.AIProviderRequest{Kind: outbound.AIAnalysisNote})
	if err != nil {
		t.Fatal(err)
	}
	var wires int
	_, err = p.Send(t.Context(), cfg, prepared, []byte("fixture bearer"), func(context.Context) error {
		wires++
		return nil
	})
	if !errors.Is(err, outbound.ErrAIProviderDenied) || policy.calls != 0 || wires != 0 {
		t.Fatalf("changed DNS: err=%v, policy checks=%d, wire guards=%d", err, policy.calls, wires)
	}
}
