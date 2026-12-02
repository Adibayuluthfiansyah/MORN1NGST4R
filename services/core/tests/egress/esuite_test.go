package egress_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressproxy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressrelay"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/unavailable"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type staticOwn struct{ snap outbound.OwnEndpointSnapshot }

func (s staticOwn) Snapshot(context.Context) (outbound.OwnEndpointSnapshot, error) {
	return s.snap, nil
}

type allowAllScope struct{}

func (allowAllScope) Check(context.Context, outbound.ScopeCheckRequest) error { return nil }

type mapResolver map[string][]netip.Addr

func (m mapResolver) LookupNetIP(_ context.Context, host string) ([]netip.Addr, error) {
	a := m[host]
	if len(a) == 0 {
		return nil, errors.New("nxdomain")
	}
	return a, nil
}

// TestESuiteEndToEndOfflineThroughRelayProxyAndRealAddressPolicy verifies the
// wired M9 Phase A stack (egressrelay -> Unix socket -> egressproxy -> real
// IANA-backed addresspolicy + fail-closed unavailable.LabAuthorizer) with zero
// external egress.
func TestESuiteEndToEndOfflineThroughRelayProxyAndRealAddressPolicy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("e2e-ok"))
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().(*net.TCPAddr)

	policy := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints: staticOwn{snap: outbound.OwnEndpointSnapshot{
			Complete: true,
			Endpoints: []outbound.OwnEndpoint{
				{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, Label: "api"},
			},
		}},
		LabAuthorizer: unavailable.LabAuthorizer{},
		LocalInterfaceAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})

	pub := netip.MustParseAddr("93.184.216.34")
	var dials atomic.Int32
	mgr := egressproxy.NewManager()
	handle, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-e2e", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: shortTempDir(t),
		Policy:     policy,
		Scope:      allowAllScope{},
		Resolver: mapResolver{
			"allowed.test":  {pub},
			"metadata.test": {netip.MustParseAddr("168.63.129.16")}, // D-72 Azure WireServer
			"mixed.test":    {pub, netip.MustParseAddr("100.100.100.200")},
			"siit.test":     {netip.MustParseAddr("::ffff:0:1.2.3.4")},
		},
		DialAddr: func(ctx context.Context, network string, _ netip.AddrPort) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr.String())
		},
	})
	if err != nil {
		t.Fatalf("StartJobProxy: %v", err)
	}
	defer handle.Close()

	relayCtx, relayCancel := context.WithCancel(context.Background())
	defer relayCancel()
	relay, err := egressrelay.Start(relayCtx, egressrelay.Config{
		ListenAddr: "127.0.0.1:0",
		UnixSocket: handle.SocketPath(),
		MaxConns:   8,
	})
	if err != nil {
		t.Fatalf("Start relay: %v", err)
	}
	defer relay.Close()

	sendViaRelay := func(raw string) string {
		t.Helper()
		c, err := net.DialTimeout("tcp", relay.Addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial relay: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, raw); err != nil {
			t.Fatalf("write relay: %v", err)
		}
		b, _ := io.ReadAll(c)
		return string(b)
	}

	// 1. Positive path: allowed global unicast succeeds through relay -> proxy -> upstream.
	resp := sendViaRelay("GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 ") || !strings.Contains(resp, "e2e-ok") {
		t.Fatalf("allowed through relay = %q, want 200 e2e-ok", resp)
	}
	dialsAfterAllow := dials.Load()

	// 2. Denied paths (E1 metadata, E3 mixed, D-88 SIIT, E6 Host override, E7 own endpoint) -> 403, 0 new dials.
	for _, raw := range []string{
		"GET http://metadata.test/ HTTP/1.1\r\nHost: metadata.test\r\nConnection: close\r\n\r\n",
		"GET http://mixed.test/ HTTP/1.1\r\nHost: mixed.test\r\nConnection: close\r\n\r\n",
		"GET http://siit.test/ HTTP/1.1\r\nHost: siit.test\r\nConnection: close\r\n\r\n",
		"GET http://allowed.test/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n",
		"GET http://127.0.0.1:8080/ HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n",
	} {
		r := sendViaRelay(raw)
		if !strings.HasPrefix(r, "HTTP/1.1 403 ") {
			t.Fatalf("expected 403 for %q, got %q", raw, r)
		}
	}
	if dials.Load() != dialsAfterAllow {
		t.Fatalf("denied requests caused %d unexpected upstream dials", dials.Load()-dialsAfterAllow)
	}

	// 3. E9 active CONNECT tunnel through relay revoked immediately by Manager.Revoke.
	c, err := net.DialTimeout("tcp", relay.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial relay for CONNECT: %v", err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200 ") {
		t.Fatalf("CONNECT status = %q (err=%v), want 200", line, err)
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" {
			break
		}
	}
	if err := mgr.Revoke("job-e2e", "stop_requested"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
	one := make([]byte, 1)
	if _, err := br.Read(one); err == nil {
		t.Fatalf("expected revoked CONNECT tunnel to close")
	}
}

type fakeLabAuth struct {
	grant outbound.LabGrant
}

func (f fakeLabAuth) AuthorizeInitialTarget(context.Context, outbound.LabCheckRequest) (outbound.LabGrant, bool, error) {
	return f.grant, true, nil
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "eg-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func TestEgressProxyLabExemptionBoundToTrustedInitialTargetHTTPAndConnect(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("lab-ok"))
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().(*net.TCPAddr)
	labPort := uint16(upAddr.Port)

	labPolicy := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints: staticOwn{snap: outbound.OwnEndpointSnapshot{Complete: true}},
		LabAuthorizer: fakeLabAuth{grant: outbound.LabGrant{
			ID:             "lab-grant-1",
			ProgramID:      "p1",
			AssessmentID:   "a1",
			Kind:           outbound.LabKindIP,
			PermittedRange: netip.MustParsePrefix("127.0.0.1/32"),
			AllowedPorts:   []uint16{labPort},
			ExpiresAt:      time.Now().UTC().Add(time.Hour),
		}},
		LocalInterfaceAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})

	sendRaw := func(sockPath, raw string) string {
		t.Helper()
		c, err := net.DialTimeout("unix", sockPath, 2*time.Second)
		if err != nil {
			t.Fatalf("dial unix: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, raw); err != nil {
			t.Fatalf("write: %v", err)
		}
		b, _ := io.ReadAll(c)
		return string(b)
	}

	// 1. HTTP: bound InitialTarget succeeds once; follow-up request fails closed (0 new dials).
	var httpDials atomic.Int32
	mgr := egressproxy.NewManager()
	hHTTP, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-lab-http", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: shortTempDir(t),
		Policy:     labPolicy,
		Scope:      allowAllScope{},
		Resolver:   mapResolver{},
		InitialTarget: &egressproxy.InitialTarget{
			Host: "127.0.0.1", Port: labPort, WasLiteralIP: true,
		},
		DialAddr: func(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
			httpDials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, ap.String())
		},
	})
	if err != nil {
		t.Fatalf("StartJobProxy HTTP lab: %v", err)
	}
	defer hHTTP.Close()

	reqHTTP := "GET http://" + upAddr.String() + "/ HTTP/1.1\r\nHost: " + upAddr.String() + "\r\nConnection: close\r\n\r\n"
	if resp := sendRaw(hHTTP.SocketPath(), reqHTTP); !strings.HasPrefix(resp, "HTTP/1.1 200 ") || !strings.Contains(resp, "lab-ok") {
		t.Fatalf("initial HTTP lab request = %q, want 200 lab-ok", resp)
	}
	if httpDials.Load() != 1 {
		t.Fatalf("httpDials after initial = %d, want 1", httpDials.Load())
	}
	// Follow-up HTTP request cannot prove initial-target origin -> denied with 0 new dials.
	if resp := sendRaw(hHTTP.SocketPath(), reqHTTP); !strings.HasPrefix(resp, "HTTP/1.1 403 ") {
		t.Fatalf("follow-up HTTP lab request = %q, want 403", resp)
	}
	if httpDials.Load() != 1 {
		t.Fatalf("follow-up HTTP lab request dialed upstream (dials=%d)", httpDials.Load())
	}

	// 2. CONNECT: bound InitialTarget succeeds once; follow-up CONNECT fails closed (0 new dials).
	var connDials atomic.Int32
	hConn, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-lab-conn", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: shortTempDir(t),
		Policy:     labPolicy,
		Scope:      allowAllScope{},
		Resolver:   mapResolver{},
		InitialTarget: &egressproxy.InitialTarget{
			Host: "127.0.0.1", Port: labPort, WasLiteralIP: true,
		},
		DialAddr: func(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
			connDials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, ap.String())
		},
	})
	if err != nil {
		t.Fatalf("StartJobProxy CONNECT lab: %v", err)
	}
	defer hConn.Close()

	c1, err := net.DialTimeout("unix", hConn.SocketPath(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial unix CONNECT: %v", err)
	}
	_, _ = io.WriteString(c1, "CONNECT "+upAddr.String()+" HTTP/1.1\r\nHost: "+upAddr.String()+"\r\n\r\n")
	br1 := bufio.NewReader(c1)
	line1, err := br1.ReadString('\n')
	_ = c1.Close()
	if err != nil || !strings.HasPrefix(line1, "HTTP/1.1 200 ") {
		t.Fatalf("initial CONNECT lab = %q (err=%v), want 200", line1, err)
	}
	if connDials.Load() != 1 {
		t.Fatalf("connDials after initial = %d, want 1", connDials.Load())
	}
	// Follow-up CONNECT must be denied with 0 new dials.
	if resp := sendRaw(hConn.SocketPath(), "CONNECT "+upAddr.String()+" HTTP/1.1\r\nHost: "+upAddr.String()+"\r\n\r\n"); !strings.HasPrefix(resp, "HTTP/1.1 403 ") {
		t.Fatalf("follow-up CONNECT lab = %q, want 403", resp)
	}
	if connDials.Load() != 1 {
		t.Fatalf("follow-up CONNECT lab dialed upstream (dials=%d)", connDials.Load())
	}

	// 3. Unbound InitialTarget (nil) denies even the first lab request (strict policy).
	var unboundDials atomic.Int32
	hUnbound, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-lab-unbound", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: shortTempDir(t),
		Policy:     labPolicy,
		Scope:      allowAllScope{},
		Resolver:   mapResolver{},
		DialAddr: func(ctx context.Context, network string, ap netip.AddrPort) (net.Conn, error) {
			unboundDials.Add(1)
			return nil, errors.New("must not dial")
		},
	})
	if err != nil {
		t.Fatalf("StartJobProxy unbound: %v", err)
	}
	defer hUnbound.Close()

	if resp := sendRaw(hUnbound.SocketPath(), reqHTTP); !strings.HasPrefix(resp, "HTTP/1.1 403 ") {
		t.Fatalf("unbound lab HTTP = %q, want 403", resp)
	}
	if unboundDials.Load() != 0 {
		t.Fatalf("unbound lab request dialed upstream")
	}
}

type flippingOwnEndpoints struct {
	calls     atomic.Int32
	flipAfter int32
	flipTo    outbound.OwnEndpointSnapshot
}

func (f *flippingOwnEndpoints) Snapshot(context.Context) (outbound.OwnEndpointSnapshot, error) {
	if f.calls.Add(1) > f.flipAfter {
		return f.flipTo, nil
	}
	return outbound.OwnEndpointSnapshot{Complete: true}, nil
}

func TestPreDialPolicyFlipBlocksHTTPAndConnectBeforeUpstreamDial(t *testing.T) {
	pub := netip.MustParseAddr("93.184.216.34")
	runCase := func(t *testing.T, name, rawReq string, port uint16) {
		t.Helper()
		own := &flippingOwnEndpoints{
			flipAfter: 1, // 1st check (initial validation) allows; 2nd check (pre-dial) denies via D-54 own endpoint
			flipTo: outbound.OwnEndpointSnapshot{
				Complete: true,
				Endpoints: []outbound.OwnEndpoint{
					{Addr: pub, Port: port, Label: "dynamic-owned"},
				},
			},
		}
		policy := addresspolicy.New(addresspolicy.Config{
			OwnEndpoints:  own,
			LabAuthorizer: unavailable.LabAuthorizer{},
			LocalInterfaceAddrs: func() ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
		})
		var dials atomic.Int32
		mgr := egressproxy.NewManager()
		h, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
			JobID: "job-flip-" + name, AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
			RuntimeDir: shortTempDir(t),
			Policy:     policy,
			Scope:      allowAllScope{},
			Resolver:   mapResolver{"allowed.test": {pub}},
			DialAddr: func(_ context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
				dials.Add(1)
				return nil, errors.New("must not dial after pre-dial policy flip")
			},
		})
		if err != nil {
			t.Fatalf("%s StartJobProxy: %v", name, err)
		}
		defer h.Close()

		c, err := net.DialTimeout("unix", h.SocketPath(), 2*time.Second)
		if err != nil {
			t.Fatalf("%s dial unix: %v", name, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, rawReq)
		respBytes, _ := io.ReadAll(c)
		resp := string(respBytes)
		if !strings.HasPrefix(resp, "HTTP/1.1 403 ") {
			t.Fatalf("%s resp = %q, want 403 after pre-dial policy flip", name, resp)
		}
		if dials.Load() != 0 {
			t.Fatalf("%s dialed upstream %d times despite pre-dial D-54 policy flip", name, dials.Load())
		}
	}

	runCase(t, "http", "GET http://allowed.test:8080/ HTTP/1.1\r\nHost: allowed.test:8080\r\nConnection: close\r\n\r\n", 8080)
	runCase(t, "connect", "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n", 443)
}

// TestRealDialCheckedControlContextEnforcesPolicyOnHTTPAndConnect exercises
// the real posix.DialChecked (net.Dialer.ControlContext) path with DialAddr == nil
// against a local disposable loopback listener (zero external egress).
func TestRealDialCheckedControlContextEnforcesPolicyOnHTTPAndConnect(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ctrl-ok"))
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().(*net.TCPAddr)
	labPort := uint16(upAddr.Port)

	labGrant := outbound.LabGrant{
		ID:             "lab-ctrl-1",
		ProgramID:      "p1",
		AssessmentID:   "a1",
		Kind:           outbound.LabKindIP,
		PermittedRange: netip.MustParsePrefix("127.0.0.1/32"),
		AllowedPorts:   []uint16{labPort},
		ExpiresAt:      time.Now().UTC().Add(time.Hour),
	}

	// 1. Positive path over real Dialer.ControlContext (DialAddr == nil): HTTP 200 OK.
	allowPolicy := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  staticOwn{snap: outbound.OwnEndpointSnapshot{Complete: true}},
		LabAuthorizer: fakeLabAuth{grant: labGrant},
		LocalInterfaceAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	mgr := egressproxy.NewManager()
	hAllow, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-ctrl-allow", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: shortTempDir(t),
		Policy:     allowPolicy,
		Scope:      allowAllScope{},
		Resolver:   mapResolver{},
		InitialTarget: &egressproxy.InitialTarget{
			Host: "127.0.0.1", Port: labPort, WasLiteralIP: true,
		},
		// DialAddr intentionally nil -> exercises real posix.DialChecked + ControlContext.
	})
	if err != nil {
		t.Fatalf("StartJobProxy allow: %v", err)
	}
	defer hAllow.Close()

	sendRaw := func(sockPath, raw string) string {
		t.Helper()
		c, err := net.DialTimeout("unix", sockPath, 2*time.Second)
		if err != nil {
			t.Fatalf("dial unix: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, raw)
		b, _ := io.ReadAll(c)
		return string(b)
	}

	reqHTTP := "GET http://" + upAddr.String() + "/ HTTP/1.1\r\nHost: " + upAddr.String() + "\r\nConnection: close\r\n\r\n"
	if resp := sendRaw(hAllow.SocketPath(), reqHTTP); !strings.HasPrefix(resp, "HTTP/1.1 200 ") || !strings.Contains(resp, "ctrl-ok") {
		t.Fatalf("real DialChecked HTTP = %q, want 200 ctrl-ok", resp)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits after allowed HTTP = %d, want 1", hits.Load())
	}

	// 2. Negative path: flip D-54 own-endpoint snapshot on the 3rd evaluation
	// (1=initial validation, 2=pre-dial VerifyDialTarget, 3=kernel Dialer.ControlContext).
	// Both HTTP and CONNECT must fail closed with 403 and 0 new upstream hits.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"http", reqHTTP},
		{"connect", "CONNECT " + upAddr.String() + " HTTP/1.1\r\nHost: " + upAddr.String() + "\r\n\r\n"},
	} {
		hitsBefore := hits.Load()
		own := &flippingOwnEndpoints{
			flipAfter: 2, // flips right inside Dialer.ControlContext!
			flipTo: outbound.OwnEndpointSnapshot{
				Complete: true,
				Endpoints: []outbound.OwnEndpoint{
					{Addr: netip.MustParseAddr("127.0.0.1"), Port: labPort, Label: "owned-at-connect"},
				},
			},
		}
		flipPolicy := addresspolicy.New(addresspolicy.Config{
			OwnEndpoints:  own,
			LabAuthorizer: fakeLabAuth{grant: labGrant},
			LocalInterfaceAddrs: func() ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
		})
		hFlip, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
			JobID: "job-ctrl-flip-" + tc.name, AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
			RuntimeDir: shortTempDir(t),
			Policy:     flipPolicy,
			Scope:      allowAllScope{},
			Resolver:   mapResolver{},
			InitialTarget: &egressproxy.InitialTarget{
				Host: "127.0.0.1", Port: labPort, WasLiteralIP: true,
			},
			// DialAddr intentionally nil -> exercises real posix.DialChecked + ControlContext.
		})
		if err != nil {
			t.Fatalf("%s StartJobProxy: %v", tc.name, err)
		}
		resp := sendRaw(hFlip.SocketPath(), tc.raw)
		_ = hFlip.Close()
		if !strings.HasPrefix(resp, "HTTP/1.1 403 ") {
			t.Fatalf("%s ControlContext flip resp = %q, want 403", tc.name, resp)
		}
		if hits.Load() != hitsBefore {
			t.Fatalf("%s reached disposable upstream despite ControlContext denial", tc.name)
		}
		if own.calls.Load() < 3 {
			t.Fatalf("%s expected >= 3 policy evaluations (including ControlContext), got %d", tc.name, own.calls.Load())
		}
	}
}

// TestTwoActiveJobsIsolatedSocketsRevokingOnePreservesOther proves two
// concurrent jobs get distinct private Unix sockets and revoking job A tears
// down job A immediately without disturbing job B's active CONNECT tunnel.
func TestTwoActiveJobsIsolatedSocketsRevokingOnePreservesOther(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	pub := netip.MustParseAddr("93.184.216.34")
	policy := addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  staticOwn{snap: outbound.OwnEndpointSnapshot{Complete: true}},
		LabAuthorizer: unavailable.LabAuthorizer{},
		LocalInterfaceAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	mgr := egressproxy.NewManager()
	rtDir := shortTempDir(t)
	startJob := func(jobID string) outbound.JobEgressHandle {
		h, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
			JobID: jobID, AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
			RuntimeDir: rtDir, Policy: policy, Scope: allowAllScope{},
			Resolver: mapResolver{"allowed.test": {pub}},
			DialAddr: func(ctx context.Context, network string, _ netip.AddrPort) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, echoLn.Addr().String())
			},
		})
		if err != nil {
			t.Fatalf("StartJobProxy(%s): %v", jobID, err)
		}
		return h
	}
	hA := startJob("job-A")
	defer hA.Close()
	hB := startJob("job-B")
	defer hB.Close()
	if hA.SocketPath() == hB.SocketPath() {
		t.Fatalf("two jobs shared socket path %q", hA.SocketPath())
	}

	openTunnel := func(sock string) (net.Conn, *bufio.Reader) {
		c, err := net.DialTimeout("unix", sock, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", sock, err)
		}
		_, _ = io.WriteString(c, "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n")
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "HTTP/1.1 200 ") {
			t.Fatalf("CONNECT = %q (err=%v), want 200", line, err)
		}
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" {
				break
			}
		}
		return c, br
	}

	cA, brA := openTunnel(hA.SocketPath())
	defer cA.Close()
	cB, brB := openTunnel(hB.SocketPath())
	defer cB.Close()

	// Revoke job A -> job A's tunnel closes immediately.
	if err := mgr.Revoke("job-A", "stop_A"); err != nil {
		t.Fatalf("Revoke(job-A): %v", err)
	}
	_ = cA.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := brA.Read(make([]byte, 1)); err == nil {
		t.Fatalf("expected job-A tunnel to close after Revoke(job-A)")
	}

	// Job B's active tunnel must remain completely intact and functional!
	_ = cB.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(cB, "still-alive"); err != nil {
		t.Fatalf("write job-B tunnel after job-A revoke: %v", err)
	}
	got := make([]byte, len("still-alive"))
	if _, err := io.ReadFull(brB, got); err != nil || string(got) != "still-alive" {
		t.Fatalf("job-B tunnel echo = %q (err=%v), want still-alive", string(got), err)
	}
}
