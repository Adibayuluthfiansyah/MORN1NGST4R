// Package ai calls configured AI endpoints and returns untrusted proposal bytes.
package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/posix"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const (
	requestTimeout = 10 * time.Second
	maxReply       = 128 << 10
)

// ForwardingCheck supplies positive proof that a specific configured local
// endpoint has cloud forwarding disabled. A missing check gives remote locality.
type ForwardingCheck func(context.Context, outbound.AIProviderConfig) bool

type Provider struct {
	loopback   bool
	forwarding ForwardingCheck
	policy     outbound.AddressPolicy
	lookup     func(context.Context, string, string) ([]netip.Addr, error)
}

func NewLoopback(check ForwardingCheck) *Provider {
	return &Provider{loopback: true, forwarding: check}
}

func NewOpenAICompatible(policy outbound.AddressPolicy) *Provider {
	return &Provider{policy: policy, lookup: net.DefaultResolver.LookupNetIP}
}

func (p *Provider) Prepare(ctx context.Context, cfg outbound.AIProviderConfig, in outbound.AIProviderRequest) (outbound.AIPreparedRequest, error) {
	if _, _, err := p.endpoint(cfg); err != nil {
		return outbound.AIPreparedRequest{}, err
	}
	if (in.Kind != outbound.AIAnalysisNote && in.Kind != outbound.AIReportDraft) || in.Assets < 0 || in.Observations < 0 {
		return outbound.AIPreparedRequest{}, outbound.ErrAIProviderDenied
	}
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	body, err := json.Marshal(struct {
		Model    string    `json:"model"`
		Messages []message `json:"messages"`
	}{cfg.Model, []message{
		{"system", "Return only a JSON object with kind and body. Produce a short, non-actionable proposal. Report counts as supplied. Do not invent findings, actions, or authority."},
		{"user", fmt.Sprintf("kind=%s assets=%d observations=%d", in.Kind, in.Assets, in.Observations)},
	}})
	if err != nil {
		return outbound.AIPreparedRequest{}, outbound.ErrAIProviderDenied
	}
	locality := p.locality(ctx, cfg)
	return outbound.AIPreparedRequest{Body: body, Locality: locality, Binding: requestBinding(cfg, locality, body)}, nil
}

func (p *Provider) Send(ctx context.Context, cfg outbound.AIProviderConfig, request outbound.AIPreparedRequest, key []byte, beforeWire func(context.Context) error) ([]byte, error) {
	u, pin, err := p.endpoint(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	if beforeWire == nil || request.Binding != requestBinding(cfg, request.Locality, request.Body) || request.Locality != p.locality(ctx, cfg) || (p.loopback && len(key) != 0) ||
		bytes.ContainsAny(key, "\r\n\x00") || len(request.Body) == 0 || len(request.Body) > 64<<10 {
		return nil, outbound.ErrAIProviderDenied
	}

	dial := func(ctx context.Context, network string) (net.Conn, error) {
		if !p.loopback {
			if err := p.verifyRemote(ctx, u.Hostname(), pin); err != nil {
				return nil, err
			}
		}
		conn, err := posix.DialChecked(ctx, network, pin.String(), requestTimeout, func(_ context.Context, actual string) error {
			if actual != pin.String() {
				return outbound.ErrAIProviderDenied
			}
			return nil
		})
		if err != nil {
			return nil, outbound.ErrAIProviderDenied
		}
		peer, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil || peer != pin {
			_ = conn.Close()
			return nil, outbound.ErrAIProviderDenied
		}
		return conn, nil
	}
	checkWire := func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		if err := beforeWire(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	transport := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := dial(ctx, network)
			if err != nil {
				return nil, err
			}
			return checkWire(ctx, conn)
		},
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := dial(ctx, network)
			if err != nil {
				return nil, err
			}
			secure := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()})
			if err := secure.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, outbound.ErrAIProviderDenied
			}
			return checkWire(ctx, secure)
		},
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(request.Body))
	if err != nil {
		return nil, outbound.ErrAIProviderDenied
	}
	req.GetBody = nil // An audited proposal request is sent at most once.
	req.Header.Set("Content-Type", "application/json")
	if len(key) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(key))
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, outbound.ErrAIProviderDenied
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, outbound.ErrAIProviderDenied
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReply+1))
	if err != nil || len(raw) > maxReply {
		return nil, outbound.ErrAIResponseInvalid
	}
	var envelope struct {
		Choices []struct {
			Message struct {
				Content      string            `json:"content"`
				ToolCalls    []json.RawMessage `json:"tool_calls"`
				FunctionCall json.RawMessage   `json:"function_call"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || len(envelope.Choices) != 1 {
		return nil, outbound.ErrAIResponseInvalid
	}
	msg := envelope.Choices[0].Message
	if msg.Content == "" || len(msg.ToolCalls) != 0 || (len(msg.FunctionCall) > 0 && string(msg.FunctionCall) != "null") {
		return nil, outbound.ErrAIResponseInvalid
	}
	return []byte(msg.Content), nil
}

func requestBinding(cfg outbound.AIProviderConfig, locality string, body []byte) [32]byte {
	encoded, _ := json.Marshal(struct {
		Config   outbound.AIProviderConfig
		Locality string
		Digest   [32]byte
	}{cfg, locality, sha256.Sum256(body)})
	return sha256.Sum256(encoded)
}

func (p *Provider) endpoint(cfg outbound.AIProviderConfig) (*url.URL, netip.AddrPort, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Path == "" || len(cfg.Endpoint) > 2048 || len(cfg.Model) == 0 || len(cfg.Model) > 128 ||
		strings.ContainsAny(cfg.Model, "\x00\r\n") || !cfg.Address.IsValid() || cfg.Address.Zone() != "" || cfg.Address.Is4In6() {
		return nil, netip.AddrPort{}, outbound.ErrAIProviderDenied
	}
	port := uint16(443)
	if p.loopback {
		host, err := netip.ParseAddr(u.Hostname())
		if cfg.Adapter != "loopback" || err != nil || host != cfg.Address || !host.IsLoopback() ||
			(u.Scheme != "http" && u.Scheme != "https") {
			return nil, netip.AddrPort{}, outbound.ErrAIProviderDenied
		}
		if u.Scheme == "http" {
			port = 80
		}
	} else if cfg.Adapter != "openai_compatible" || u.Scheme != "https" || p.policy == nil || cfg.Address.IsLoopback() {
		return nil, netip.AddrPort{}, outbound.ErrAIProviderDenied
	}
	if u.Port() != "" {
		num, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || num == 0 {
			return nil, netip.AddrPort{}, outbound.ErrAIProviderDenied
		}
		port = uint16(num)
	}
	return u, netip.AddrPortFrom(cfg.Address, port), nil
}

func (p *Provider) locality(ctx context.Context, cfg outbound.AIProviderConfig) string {
	if p.loopback && p.forwarding != nil && p.forwarding(ctx, cfg) {
		return "loopback"
	}
	return "remote"
}

func (p *Provider) verifyRemote(ctx context.Context, host string, pin netip.AddrPort) error {
	literal, err := netip.ParseAddr(host)
	if err == nil {
		if literal != pin.Addr() {
			return outbound.ErrAIProviderDenied
		}
	} else {
		canonical, err := scope.ParseHost(host)
		if err != nil || string(canonical) != host {
			return outbound.ErrAIProviderDenied
		}
		if p.lookup == nil {
			return outbound.ErrAIProviderDenied
		}
		answers, err := p.lookup(ctx, "ip", host)
		if err != nil || len(answers) == 0 {
			return outbound.ErrAIProviderDenied
		}
		for _, candidate := range answers {
			if candidate.Unmap() != pin.Addr() {
				return outbound.ErrAIProviderDenied
			}
		}
	}
	decision, err := p.policy.Evaluate(ctx, outbound.AddressCheckRequest{
		Origin: outbound.OriginValidation, CanonicalHost: host, Addr: pin.Addr(), Port: pin.Port(),
		WasLiteralIP: literal.IsValid(), Now: time.Now(),
	})
	if err != nil || !decision.Allowed {
		return outbound.ErrAIProviderDenied
	}
	return nil
}
