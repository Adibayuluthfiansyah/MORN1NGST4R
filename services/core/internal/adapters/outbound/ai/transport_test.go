package ai_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	provider "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/ai"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func TestLoopbackProviderChecksPeerAndDoesNotFollowRedirects(t *testing.T) {
	var downstreamCalls atomic.Int32
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		downstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer downstream.Close()
	var redirect atomic.Bool
	var requests atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if redirect.Load() {
			http.Redirect(w, r, downstream.URL, http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"kind\":\"analysis_note\",\"body\":\"fixture\"}"}}]}`))
	}))
	defer site.Close()
	cfg := outbound.AIProviderConfig{
		Adapter: "loopback", Endpoint: site.URL + "/v1/chat/completions", Model: "fixture",
		Address: netip.MustParseAddr("127.0.0.1"),
	}
	p := provider.NewLoopback(func(context.Context, outbound.AIProviderConfig) bool { return true })
	input := outbound.AIProviderRequest{Kind: outbound.AIAnalysisNote, Assets: 4}
	prepared, err := p.Prepare(t.Context(), cfg, input)
	if err != nil || prepared.Locality != "loopback" {
		t.Fatalf("prepare on verified loopback: locality=%q err=%v", prepared.Locality, err)
	}
	if got, err := p.Send(t.Context(), cfg, prepared, nil, func(context.Context) error { return nil }); err != nil || len(got) == 0 {
		t.Fatalf("send on verified loopback: bytes=%d err=%v", len(got), err)
	}
	other := cfg
	other.Address = netip.MustParseAddr("127.0.0.2")
	if _, err := p.Send(t.Context(), other, prepared, nil, func(context.Context) error { return nil }); err == nil || requests.Load() != 1 {
		t.Fatalf("wrong pinned peer: err=%v requests=%d", err, requests.Load())
	}
	other = cfg
	other.Endpoint = downstream.URL + "/v1/chat/completions"
	if _, err := p.Send(t.Context(), other, prepared, nil, func(context.Context) error { return nil }); err == nil || downstreamCalls.Load() != 0 {
		t.Fatalf("changed endpoint accepted prepared request: err=%v downstream=%d", err, downstreamCalls.Load())
	}
	redirect.Store(true)
	if _, err := p.Send(t.Context(), cfg, prepared, nil, func(context.Context) error { return nil }); err == nil || downstreamCalls.Load() != 0 {
		t.Fatalf("redirect: err=%v downstream=%d", err, downstreamCalls.Load())
	}
	unverified, err := provider.NewLoopback(nil).Prepare(t.Context(), cfg, input)
	if err != nil || unverified.Locality != "remote" {
		t.Fatalf("unverified forwarding locality=%q err=%v", unverified.Locality, err)
	}
}
