package egressclient_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressclient"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type fakeResolver struct {
	mu      sync.Mutex
	calls   int
	answers map[string][][]netip.Addr
	err     error
}

func TestDialPinnedRechecksAtSocketBoundary(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	target := listener.Addr().(*net.TCPAddr).AddrPort()
	checks := 0
	client := egressclient.New(egressclient.Config{Policy: fakePolicy{eval: func(req outbound.AddressCheckRequest) (outbound.AddressDecision, error) {
		checks++
		return outbound.AddressDecision{Allowed: checks == 1 && req.Addr == target.Addr() && req.Port == target.Port()}, nil
	}}})
	conn, err := client.DialPinned(t.Context(), "tcp4", outbound.AddressCheckRequest{}, target)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, outbound.ErrEgressDenied) || checks != 2 {
		t.Fatalf("dial returned %v after %d policy checks", err, checks)
	}
	if err := listener.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.AcceptTCP()
	if err == nil {
		accepted.Close()
		t.Fatal("listener accepted a connection denied by the socket-boundary policy check")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("accept returned %v, want timeout", err)
	}
}

func (r *fakeResolver) LookupNetIP(_ context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	seq := r.answers[host]
	if len(seq) == 0 {
		return nil, errors.New("nxdomain")
	}
	idx := r.calls - 1
	if idx >= len(seq) {
		idx = len(seq) - 1
	}
	return seq[idx], nil
}

func (r *fakeResolver) CallCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

type fakeScope struct {
	allow func(outbound.ScopeCheckRequest) error
}

func (s fakeScope) Check(_ context.Context, req outbound.ScopeCheckRequest) error {
	if s.allow == nil {
		return nil
	}
	return s.allow(req)
}

type fakePolicy struct {
	eval func(outbound.AddressCheckRequest) (outbound.AddressDecision, error)
}

func (p fakePolicy) Evaluate(_ context.Context, req outbound.AddressCheckRequest) (outbound.AddressDecision, error) {
	return p.eval(req)
}

type recordingAudit struct {
	mu     sync.Mutex
	events []outbound.EgressEvent
}

func (a *recordingAudit) RecordEgress(_ context.Context, ev outbound.EgressEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
	return nil
}

// syntheticPublicPolicy allows 93.184.216.34 and 93.184.216.35 as global unicast,
// allows 127.0.0.1 ONLY for OriginInitialTarget when labPort matches, and denies everything else.
func syntheticPublicPolicy(labPort uint16) outbound.AddressPolicy {
	pub1 := netip.MustParseAddr("93.184.216.34")
	pub2 := netip.MustParseAddr("93.184.216.35")
	lo := netip.MustParseAddr("127.0.0.1")
	return fakePolicy{eval: func(req outbound.AddressCheckRequest) (outbound.AddressDecision, error) {
		if req.Addr == pub1 || req.Addr == pub2 {
			return outbound.AddressDecision{Allowed: true, Reason: outbound.AllowGlobalUnicast}, nil
		}
		if req.Addr == lo && labPort != 0 && req.Port == labPort && req.Origin == outbound.OriginInitialTarget {
			return outbound.AddressDecision{Allowed: true, Reason: outbound.AllowLabExemption, LabGrantID: "lab-1"}, nil
		}
		return outbound.AddressDecision{Allowed: false, Reason: outbound.DenyPrivate}, nil
	}}
}

func TestEgressClientFailsClosedOnMissingDependencies(t *testing.T) {
	c := egressclient.New(egressclient.Config{})
	_, err := c.Do(context.Background(), egressclient.RequestSpec{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Method: http.MethodGet, RawURL: "http://allowed.test/",
	})
	if !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("missing deps err = %v, want %v", err, outbound.ErrEgressDenied)
	}
}

func TestEgressClientRejectsAmbiguousURLsAndShorthandIPs(t *testing.T) {
	var dials atomic.Int32
	c := egressclient.New(egressclient.Config{
		Policy:   syntheticPublicPolicy(0),
		Scope:    fakeScope{},
		Resolver: &fakeResolver{},
		DialAddr: func(_ context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("must not dial")
		},
	})
	badURLs := []string{
		"file:///etc/passwd",
		"gopher://allowed.test/",
		"http://" + "u" + ":" + "p" + "@allowed.test/",
		"http://u@allowed.test/",
		`http://allowed.test\@127.0.0.1/`,
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://2130706433/",
		"http://127.1/",
		"http://allowed.test:0/",
	}
	for _, u := range badURLs {
		_, err := c.Do(context.Background(), egressclient.RequestSpec{
			ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
			Method: http.MethodGet, RawURL: u,
		})
		if err == nil {
			t.Fatalf("expected denial for ambiguous URL %q, got nil", u)
		}
	}
	if dials.Load() != 0 {
		t.Fatalf("dials = %d, want 0", dials.Load())
	}
}

func TestEgressClientResolvesOnceAndPinsIPAgainstRebinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pinned-ok:" + r.Host))
	}))
	defer srv.Close()

	srvAddr := srv.Listener.Addr().(*net.TCPAddr)
	resolver := &fakeResolver{
		answers: map[string][][]netip.Addr{
			"rebind.test": {
				{netip.MustParseAddr("93.184.216.34")},
				{netip.MustParseAddr("127.0.0.1")}, // second lookup would be SSRF
			},
		},
	}

	var dialed []netip.AddrPort
	c := egressclient.New(egressclient.Config{
		Policy:   syntheticPublicPolicy(0),
		Scope:    fakeScope{},
		Resolver: resolver,
		// Route the pinned synthetic public IP to the local httptest listener (zero external egress).
		DialAddr: func(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
			dialed = append(dialed, ap)
			var d net.Dialer
			return d.DialContext(ctx, network, srvAddr.String())
		},
	})

	resp, err := c.Do(context.Background(), egressclient.RequestSpec{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Method: http.MethodGet, RawURL: "http://rebind.test:8080/check",
	})
	if err != nil {
		t.Fatalf("Do error: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "pinned-ok:rebind.test:8080" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if resolver.CallCount() != 1 {
		t.Fatalf("resolver calls = %d, want 1 (resolve once)", resolver.CallCount())
	}
	if len(dialed) != 1 || dialed[0] != netip.MustParseAddrPort("93.184.216.34:8080") {
		t.Fatalf("dialed = %v, want [93.184.216.34:8080]", dialed)
	}
}

func TestEgressClientDeniesMixedDNSAnswers(t *testing.T) {
	var dials atomic.Int32
	resolver := &fakeResolver{
		answers: map[string][][]netip.Addr{
			"mixed.test": {
				{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")},
			},
		},
	}
	audit := &recordingAudit{}
	c := egressclient.New(egressclient.Config{
		Policy:   syntheticPublicPolicy(0),
		Scope:    fakeScope{},
		Resolver: resolver,
		Audit:    audit,
		DialAddr: func(_ context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("must not dial")
		},
	})

	_, err := c.Do(context.Background(), egressclient.RequestSpec{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Method: http.MethodGet, RawURL: "http://mixed.test/",
	})
	if !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("mixed DNS err = %v, want %v", err, outbound.ErrEgressDenied)
	}
	if dials.Load() != 0 {
		t.Fatalf("dials = %d, want 0", dials.Load())
	}
}

func TestEgressClientVerifyDialTargetRechecksConnectTarget(t *testing.T) {
	c := egressclient.New(egressclient.Config{
		Policy:   syntheticPublicPolicy(0),
		Scope:    fakeScope{},
		Resolver: &fakeResolver{},
	})
	baseReq := outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Origin: outbound.OriginInitialTarget,
	}
	if err := c.VerifyDialTarget(context.Background(), baseReq, "169.254.169.254:80"); !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("VerifyDialTarget on denied IP = %v, want %v", err, outbound.ErrEgressDenied)
	}
	if err := c.VerifyDialTarget(context.Background(), baseReq, "93.184.216.34:443"); err != nil {
		t.Fatalf("VerifyDialTarget on allowed IP = %v, want nil", err)
	}
}

func TestEgressClientManualRedirectReevaluatesEveryHopAndBlocksLabRedirect(t *testing.T) {
	var seenAuthOnSecondHop string
	var srvPort uint16
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/to-lab":
			http.Redirect(w, r, "http://127.0.0.1:"+strings.Split(r.Host, ":")[1]+"/lab-secret", http.StatusFound)
		case "/to-file":
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(http.StatusFound)
		case "/to-loop":
			http.Redirect(w, r, "/to-loop", http.StatusFound)
		case "/to-allowed-cross-origin":
			http.Redirect(w, r, "http://other.test:8080/final", http.StatusFound)
		case "/final":
			seenAuthOnSecondHop = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("final-ok"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	srvAddr := srv.Listener.Addr().(*net.TCPAddr)
	srvPort = uint16(srvAddr.Port)

	resolver := &fakeResolver{
		answers: map[string][][]netip.Addr{
			"start.test": {{netip.MustParseAddr("93.184.216.34")}},
			"other.test": {{netip.MustParseAddr("93.184.216.35")}},
		},
	}

	c := egressclient.New(egressclient.Config{
		Policy:       syntheticPublicPolicy(srvPort),
		Scope:        fakeScope{},
		Resolver:     resolver,
		MaxRedirects: 3,
		DialAddr: func(ctx context.Context, network string, _ netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srvAddr.String())
		},
	})

	// 1. Redirect to metadata -> denied.
	if _, err := c.Do(context.Background(), egressclient.RequestSpec{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Method: http.MethodGet, RawURL: "http://start.test:8080/to-metadata",
	}); !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("redirect to metadata err = %v, want %v", err, outbound.ErrEgressDenied)
	}

	// 2. Redirect into a registered lab loopback target -> denied (OriginRedirect!).
	if _, err := c.Do(context.Background(), egressclient.RequestSpec{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Method: http.MethodGet, RawURL: "http://start.test:" + strings.Split(srvAddr.String(), ":")[1] + "/to-lab",
	}); !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("redirect to lab target err = %v, want %v", err, outbound.ErrEgressDenied)
	}

	// 3. Redirect to non-http scheme -> denied.
	if _, err := c.Do(context.Background(), egressclient.RequestSpec{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Method: http.MethodGet, RawURL: "http://start.test:8080/to-file",
	}); !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("redirect to file:// err = %v, want %v", err, outbound.ErrEgressDenied)
	}

	// 4. Redirect loop > MaxRedirects -> denied.
	if _, err := c.Do(context.Background(), egressclient.RequestSpec{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Method: http.MethodGet, RawURL: "http://start.test:8080/to-loop",
	}); !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("redirect loop err = %v, want %v", err, outbound.ErrEgressDenied)
	}

	// 5. Allowed cross-origin redirect succeeds AND strips Authorization header.
	resp, err := c.Do(context.Background(), egressclient.RequestSpec{
		ProgramID: "p1", AssessmentID: "a1", JobID: "j1",
		Method: http.MethodGet, RawURL: "http://start.test:8080/to-allowed-cross-origin",
		Headers: http.Header{"Authorization": []string{"Bearer secret-token"}},
	})
	if err != nil {
		t.Fatalf("allowed cross-origin redirect err = %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "final-ok" {
		t.Fatalf("unexpected final response: %d %q", resp.StatusCode, string(body))
	}
	if seenAuthOnSecondHop != "" {
		t.Fatalf("Authorization leaked across origins: %q", seenAuthOnSecondHop)
	}
}
