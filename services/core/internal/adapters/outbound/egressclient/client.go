package egressclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/posix"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const (
	defaultMaxRedirects = 5
	hardMaxRedirects    = 10
	defaultDialTimeout  = 10 * time.Second
	defaultRespTimeout  = 30 * time.Second
)

// Config configures the first-party HTTP egress enforcement client (D-40, D-41).
type Config struct {
	Policy       outbound.AddressPolicy
	Scope        outbound.ScopeChecker
	Resolver     outbound.DNSResolver
	Audit        outbound.EgressAuditSink
	MaxRedirects int
	DialTimeout  time.Duration
	Timeout      time.Duration
	// DialAddr is an optional hook for offline tests to route a validated
	// netip.AddrPort to an isolated local listener without external egress.
	DialAddr func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
}

// RequestSpec describes one caller-authorized outbound HTTP request.
type RequestSpec struct {
	ProgramID    string
	AssessmentID string
	JobID        string
	Method       string
	RawURL       string
	Headers      http.Header
	Body         io.Reader
	// InitialOrigin defaults to outbound.OriginInitialTarget when empty.
	InitialOrigin outbound.TargetOrigin
	// DisableRedirects prevents following 3xx responses (used by egressproxy).
	DisableRedirects bool
}

// Client is a pure HTTP enforcement transport: resolve once, evaluate all
// A+AAAA answers, pin the validated IP on dial, verify connect target, and
// manually re-evaluate every redirect hop.
type Client struct {
	policy       outbound.AddressPolicy
	scope        outbound.ScopeChecker
	resolver     outbound.DNSResolver
	audit        outbound.EgressAuditSink
	maxRedirects int
	dialTimeout  time.Duration
	timeout      time.Duration
	dialAddr     func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
}

// New constructs a Client. Missing Policy, Scope, or Resolver fails closed at
// request time.
func New(cfg Config) *Client {
	maxRedir := cfg.MaxRedirects
	if maxRedir <= 0 {
		maxRedir = defaultMaxRedirects
	}
	if maxRedir > hardMaxRedirects {
		maxRedir = hardMaxRedirects
	}
	dialTO := cfg.DialTimeout
	if dialTO <= 0 {
		dialTO = defaultDialTimeout
	}
	reqTO := cfg.Timeout
	if reqTO <= 0 {
		reqTO = defaultRespTimeout
	}
	return &Client{
		policy:       cfg.Policy,
		scope:        cfg.Scope,
		resolver:     cfg.Resolver,
		audit:        cfg.Audit,
		maxRedirects: maxRedir,
		dialTimeout:  dialTO,
		timeout:      reqTO,
		dialAddr:     cfg.DialAddr,
	}
}

// VerifyDialTarget re-parses an ip:port connect target and re-evaluates it
// against AddressPolicy (defense-in-depth at connect time, D-40, D-54).
func (c *Client) VerifyDialTarget(ctx context.Context, baseReq outbound.AddressCheckRequest, address string) error {
	if c == nil || c.policy == nil {
		return fmt.Errorf("%w: address policy unavailable", outbound.ErrEgressDenied)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: non-literal dial target %q", outbound.ErrEgressDenied, address)
	}
	req := baseReq
	req.Addr = ap.Addr()
	req.Port = ap.Port()
	dec, err := c.policy.Evaluate(ctx, req)
	if err != nil || !dec.Allowed {
		return fmt.Errorf("%w: connect-time recheck denied (%s)", outbound.ErrEgressDenied, dec.Reason)
	}
	return nil
}

// DialPinned enforces the final pre-dial AddressPolicy check (including D-54
// application-owned endpoints and pinned literal IP:port) before dialing and
// at the socket boundary, then re-verifies the connected peer on real dials.
func (c *Client) DialPinned(ctx context.Context, network string, baseReq outbound.AddressCheckRequest, pinnedAP netip.AddrPort) (net.Conn, error) {
	if err := c.VerifyDialTarget(ctx, baseReq, pinnedAP.String()); err != nil {
		return nil, err
	}
	if c.dialAddr != nil {
		return c.dialAddr(ctx, network, pinnedAP)
	}
	conn, err := posix.DialChecked(ctx, network, pinnedAP.String(), c.dialTimeout, func(ctx context.Context, address string) error {
		return c.VerifyDialTarget(ctx, baseReq, address)
	})
	if err != nil {
		return nil, err
	}
	if err := c.VerifyDialTarget(ctx, baseReq, conn.RemoteAddr().String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Do executes the request with per-hop scope, DNS, address-policy, pinned-dial,
// and manual redirect enforcement.
func (c *Client) Do(ctx context.Context, spec RequestSpec) (*http.Response, error) {
	if c == nil || c.policy == nil || c.scope == nil || c.resolver == nil {
		return nil, fmt.Errorf("%w: egress client dependencies incomplete", outbound.ErrEgressDenied)
	}
	method := spec.Method
	if method == "" {
		method = http.MethodGet
	}
	origin := spec.InitialOrigin
	if origin == "" {
		origin = outbound.OriginInitialTarget
	}

	curRawURL := spec.RawURL
	curHeaders := cloneHeaders(spec.Headers)
	curBody := spec.Body

	maxHops := c.maxRedirects
	if spec.DisableRedirects {
		maxHops = 0
	}

	var prevOriginKey string
	for hop := 0; hop <= maxHops; hop++ {
		if hop > 0 {
			origin = outbound.OriginRedirect
		}
		target, err := ParseHTTPURL(curRawURL)
		if err != nil {
			c.recordAudit(ctx, spec, origin, "egress.url_denied", "", 0, "", false, err.Error())
			return nil, err
		}

		originKey := fmt.Sprintf("%s://%s:%d", target.Scheme, target.Host, target.Port)
		if hop > 0 && originKey != prevOriginKey {
			curHeaders.Del("Authorization")
			curHeaders.Del("Cookie")
			curHeaders.Del("Proxy-Authorization")
		}
		prevOriginKey = originKey

		// 1. Scope check before any DNS or dial.
		if err := c.scope.Check(ctx, outbound.ScopeCheckRequest{
			ProgramID:    spec.ProgramID,
			AssessmentID: spec.AssessmentID,
			JobID:        spec.JobID,
			Origin:       origin,
			Scheme:       target.Scheme,
			Host:         target.Host,
			Port:         target.Port,
		}); err != nil {
			c.recordAudit(ctx, spec, origin, "egress.scope_denied", target.Host, target.Port, "", false, err.Error())
			return nil, fmt.Errorf("%w: %v", outbound.ErrEgressDenied, err)
		}

		// 2. Resolve once and validate EVERY returned address (D-40).
		pinnedIP, err := c.resolveAndValidate(ctx, spec, origin, target)
		if err != nil {
			return nil, err
		}

		// 3. Execute single hop over pinned IP with DisableKeepAlives and no
		// automatic redirects.
		resp, err := c.doSingleHop(ctx, spec, origin, target, pinnedIP, method, curHeaders, curBody)
		if err != nil {
			return nil, err
		}

		if spec.DisableRedirects || !isRedirectStatus(resp.StatusCode) {
			return resp, nil
		}

		// Manual redirect handling (D-40).
		locs := resp.Header.Values("Location")
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if hop == maxHops {
			c.recordAudit(ctx, spec, outbound.OriginRedirect, "egress.redirect_limit", target.Host, target.Port, pinnedIP.String(), false, "max redirects exceeded")
			return nil, fmt.Errorf("%w: max redirects exceeded", outbound.ErrEgressDenied)
		}
		if len(locs) != 1 || strings.TrimSpace(locs[0]) == "" {
			c.recordAudit(ctx, spec, outbound.OriginRedirect, "egress.redirect_invalid", target.Host, target.Port, pinnedIP.String(), false, "missing or duplicate Location header")
			return nil, fmt.Errorf("%w: invalid Location header", outbound.ErrEgressDenied)
		}
		nextRaw, err := resolveRedirectLocation(target.URL, locs[0])
		if err != nil {
			c.recordAudit(ctx, spec, outbound.OriginRedirect, "egress.redirect_denied", target.Host, target.Port, pinnedIP.String(), false, err.Error())
			return nil, err
		}
		curRawURL = nextRaw
		if resp.StatusCode == http.StatusSeeOther || ((resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound) && method == http.MethodPost) {
			method = http.MethodGet
			curBody = nil
		}
	}

	return nil, fmt.Errorf("%w: max redirects exceeded", outbound.ErrEgressDenied)
}

func (c *Client) resolveAndValidate(ctx context.Context, spec RequestSpec, origin outbound.TargetOrigin, target ParsedTarget) (netip.Addr, error) {
	var addrs []netip.Addr
	if target.WasLiteralIP {
		addrs = []netip.Addr{target.LiteralAddr}
	} else {
		var err error
		addrs, err = c.resolver.LookupNetIP(ctx, target.Host)
		if err != nil || len(addrs) == 0 {
			c.recordAudit(ctx, spec, origin, "egress.dns_failed", target.Host, target.Port, "", false, "dns resolution failed or empty")
			return netip.Addr{}, fmt.Errorf("%w: dns lookup failed", outbound.ErrEgressDenied)
		}
	}

	// Evaluate EVERY returned A and AAAA address; one denied denies the whole request.
	for _, a := range addrs {
		dec, err := c.policy.Evaluate(ctx, outbound.AddressCheckRequest{
			ProgramID:     spec.ProgramID,
			AssessmentID:  spec.AssessmentID,
			JobID:         spec.JobID,
			Origin:        origin,
			CanonicalHost: target.Host,
			Addr:          a,
			Port:          target.Port,
			WasLiteralIP:  target.WasLiteralIP,
		})
		if err != nil || !dec.Allowed {
			reason := string(dec.Reason)
			if err != nil {
				reason = err.Error()
			}
			c.recordAudit(ctx, spec, origin, "egress.address_denied", target.Host, target.Port, a.String(), false, reason)
			return netip.Addr{}, fmt.Errorf("%w: address %s denied (%s)", outbound.ErrEgressDenied, a, reason)
		}
	}
	return addrs[0].Unmap(), nil
}

func (c *Client) doSingleHop(
	ctx context.Context,
	spec RequestSpec,
	origin outbound.TargetOrigin,
	target ParsedTarget,
	pinnedIP netip.Addr,
	method string,
	headers http.Header,
	body io.Reader,
) (*http.Response, error) {
	pinnedAP := netip.AddrPortFrom(pinnedIP, target.Port)
	baseCheck := outbound.AddressCheckRequest{
		ProgramID:     spec.ProgramID,
		AssessmentID:  spec.AssessmentID,
		JobID:         spec.JobID,
		Origin:        origin,
		CanonicalHost: target.Host,
		WasLiteralIP:  target.WasLiteralIP,
	}

	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: target.Host,
		},
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			return c.DialPinned(dialCtx, network, baseCheck, pinnedAP)
		},
	}

	httpClient := &http.Client{
		Transport: tr,
		Timeout:   c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, method, target.URL.String(), body)
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %v", outbound.ErrEgressDenied, err)
	}
	req.Header = cloneHeaders(headers)
	req.Host = target.URL.Host

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	c.recordAudit(ctx, spec, origin, "egress.hop_allowed", target.Host, target.Port, pinnedIP.String(), true, "allowed")
	return resp, nil
}

func resolveRedirectLocation(base *url.URL, rawLoc string) (string, error) {
	for i := 0; i < len(rawLoc); i++ {
		c := rawLoc[i]
		if c == '\\' || c <= 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: forbidden character in Location header", outbound.ErrEgressDenied)
		}
	}
	locURL, err := url.Parse(rawLoc)
	if err != nil {
		return "", fmt.Errorf("%w: malformed Location header", outbound.ErrEgressDenied)
	}
	resolved := base.ResolveReference(locURL)
	return resolved.String(), nil
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func cloneHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vals := range h {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func (c *Client) recordAudit(ctx context.Context, spec RequestSpec, origin outbound.TargetOrigin, eventType, host string, port uint16, addr string, allowed bool, reason string) {
	if c.audit == nil {
		return
	}
	_ = c.audit.RecordEgress(ctx, outbound.EgressEvent{
		JobID:        spec.JobID,
		ProgramID:    spec.ProgramID,
		AssessmentID: spec.AssessmentID,
		Origin:       origin,
		EventType:    eventType,
		Host:         host,
		Port:         port,
		Addr:         addr,
		Allowed:      allowed,
		Reason:       reason,
	})
}
