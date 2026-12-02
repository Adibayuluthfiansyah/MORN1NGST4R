package egressproxy_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressproxy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type fakePolicy struct {
	allow map[netip.Addr]bool
}

func (p fakePolicy) Evaluate(_ context.Context, req outbound.AddressCheckRequest) (outbound.AddressDecision, error) {
	if p.allow[req.Addr] {
		return outbound.AddressDecision{Allowed: true, Reason: outbound.AllowGlobalUnicast}, nil
	}
	return outbound.AddressDecision{Allowed: false, Reason: outbound.DenyPrivate}, nil
}

type fakeScope struct{}

func (fakeScope) Check(context.Context, outbound.ScopeCheckRequest) error { return nil }

type fakeResolver struct {
	answers map[string][]netip.Addr
}

func (r fakeResolver) LookupNetIP(_ context.Context, host string) ([]netip.Addr, error) {
	a := r.answers[host]
	if len(a) == 0 {
		return nil, errors.New("nxdomain")
	}
	return a, nil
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

func (a *recordingAudit) hasEvent(eventType string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ev := range a.events {
		if ev.EventType == eventType {
			return true
		}
	}
	return false
}

func sendRawUnix(t *testing.T, sockPath, raw string) string {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatalf("write raw: %v", err)
	}
	out, _ := io.ReadAll(conn)
	return string(out)
}

func TestEgressProxySocketPermissionsAndLifecycle(t *testing.T) {
	mgr := egressproxy.NewManager()
	pub := netip.MustParseAddr("93.184.216.34")
	handle, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-1", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: t.TempDir(),
		Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
		Scope:      fakeScope{},
		Resolver:   fakeResolver{answers: map[string][]netip.Addr{"allowed.test": {pub}}},
	})
	if err != nil {
		t.Fatalf("StartJobProxy: %v", err)
	}

	sockInfo, err := os.Stat(handle.SocketPath())
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket perm = %o, want 600", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(handle.SocketPath()))
	if err != nil {
		t.Fatalf("stat socket dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("socket dir perm = %o, want 700", perm)
	}

	if err := handle.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(handle.SocketPath()); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after Close: %v", err)
	}
}

func TestEgressProxyRefusesAndAuditsHostHeaderOverride(t *testing.T) {
	var dials atomic.Int32
	audit := &recordingAudit{}
	pub := netip.MustParseAddr("93.184.216.34")

	mgr := egressproxy.NewManager()
	handle, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-e6", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: t.TempDir(),
		Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
		Scope:      fakeScope{},
		Resolver:   fakeResolver{answers: map[string][]netip.Addr{"allowed.test": {pub}}},
		Audit:      audit,
		DialAddr: func(_ context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("must not dial")
		},
	})
	if err != nil {
		t.Fatalf("StartJobProxy: %v", err)
	}
	defer handle.Close()

	// 1. Absolute URI allowed.test with Host override to metadata IP -> 403, 0 dials, audited.
	resp := sendRawUnix(t, handle.SocketPath(), "GET http://allowed.test/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 403 ") {
		t.Fatalf("host override resp = %q, want HTTP/1.1 403", resp)
	}
	if !audit.hasEvent("egress.host_override_denied") {
		t.Fatalf("expected egress.host_override_denied audit event")
	}

	// 2. Duplicate Host header -> 403.
	resp = sendRawUnix(t, handle.SocketPath(), "GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\nHost: evil.test\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 403 ") {
		t.Fatalf("duplicate host resp = %q, want HTTP/1.1 403", resp)
	}

	// 3. Conflicting Transfer-Encoding + Content-Length -> 400.
	resp = sendRawUnix(t, handle.SocketPath(), "POST http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 400 ") {
		t.Fatalf("smuggling resp = %q, want HTTP/1.1 400", resp)
	}

	if dials.Load() != 0 {
		t.Fatalf("upstream dials = %d, want 0", dials.Load())
	}
}

func TestEgressProxyAllowsValidHTTPForwardAndDeniesMixedConnect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer srv.Close()
	srvAddr := srv.Listener.Addr().(*net.TCPAddr)

	pub := netip.MustParseAddr("93.184.216.34")
	var dials atomic.Int32
	mgr := egressproxy.NewManager()
	handle, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-ok", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: t.TempDir(),
		Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
		Scope:      fakeScope{},
		Resolver: fakeResolver{answers: map[string][]netip.Addr{
			"allowed.test": {pub},
			"mixed.test":   {pub, netip.MustParseAddr("10.0.0.1")},
		}},
		DialAddr: func(ctx context.Context, network string, _ netip.AddrPort) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, srvAddr.String())
		},
	})
	if err != nil {
		t.Fatalf("StartJobProxy: %v", err)
	}
	defer handle.Close()

	// Positive path: valid HTTP forward returns 200 OK.
	resp := sendRawUnix(t, handle.SocketPath(), "GET http://allowed.test/hello HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 ") || !strings.Contains(resp, "proxied-ok") {
		t.Fatalf("allowed HTTP forward resp = %q, want 200 proxied-ok", resp)
	}

	// Negative path: CONNECT to mixed DNS -> 403 and no additional dial.
	before := dials.Load()
	resp = sendRawUnix(t, handle.SocketPath(), "CONNECT mixed.test:443 HTTP/1.1\r\nHost: mixed.test:443\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 403 ") {
		t.Fatalf("mixed CONNECT resp = %q, want 403", resp)
	}
	if dials.Load() != before {
		t.Fatalf("mixed CONNECT dialed upstream")
	}
}

func TestEgressProxyRevokeClosesActiveConnectTunnelImmediately(t *testing.T) {
	// Local synthetic echo server standing in for an allowed upstream TLS peer.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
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
	audit := &recordingAudit{}
	mgr := egressproxy.NewManager()
	handle, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-e9", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: t.TempDir(),
		Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
		Scope:      fakeScope{},
		Resolver:   fakeResolver{answers: map[string][]netip.Addr{"tunnel.test": {pub}}},
		Audit:      audit,
		DialAddr: func(ctx context.Context, network string, _ netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartJobProxy: %v", err)
	}
	defer handle.Close()

	conn, err := net.DialTimeout("unix", handle.SocketPath(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(statusLine, "HTTP/1.1 200 ") {
		t.Fatalf("CONNECT status = %q (err=%v), want 200", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// Prove tunnel is live.
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatalf("write tunnel: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Fatalf("tunnel echo = %q (err=%v), want ping", string(got), err)
	}

	// Revoke job and prove active tunnel closes in < 1s (well within 30s G-revoke).
	start := time.Now()
	if err := mgr.Revoke("job-e9", "lab_revoked"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	one := make([]byte, 1)
	if _, err := br.Read(one); err == nil {
		t.Fatalf("expected tunnel EOF/error after Revoke, got nil")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("revocation took %v, want < 1s", elapsed)
	}
	if !audit.hasEvent("egress.job_revoked") {
		t.Fatalf("expected egress.job_revoked audit event")
	}
}

func TestEgressProxyEnforcesHeaderBounds(t *testing.T) {
	pub := netip.MustParseAddr("93.184.216.34")
	mgr := egressproxy.NewManager()
	handle, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-bounds", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir:     t.TempDir(),
		Policy:         fakePolicy{allow: map[netip.Addr]bool{pub: true}},
		Scope:          fakeScope{},
		Resolver:       fakeResolver{answers: map[string][]netip.Addr{"allowed.test": {pub}}},
		MaxHeaderBytes: 512,
	})
	if err != nil {
		t.Fatalf("StartJobProxy: %v", err)
	}
	defer handle.Close()

	big := fmt.Sprintf("GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\nX-Pad: %s\r\n\r\n", strings.Repeat("A", 1024))
	resp := sendRawUnix(t, handle.SocketPath(), big)
	if !strings.HasPrefix(resp, "HTTP/1.1 431 ") && !strings.HasPrefix(resp, "HTTP/1.1 400 ") {
		t.Fatalf("oversized header resp = %q, want 431 or 400", resp)
	}
}

func TestCloseAttemptOverlapAndStaleCleanup(t *testing.T) {
	pub := netip.MustParseAddr("93.184.216.34")
	mgr := egressproxy.NewManager()
	runtimeDir := t.TempDir()

	// 1. Overlapping CloseAttempt(att-1) while StartJobProxy(att-1) is in flight
	// aborts publication, cleans up the socket, and still permits att-2 to start.
	entered := make(chan struct{})
	release := make(chan struct{})
	startErrCh := make(chan error, 1)
	go func() {
		_, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
			JobID: "job-overlap", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
			RuntimeDir: runtimeDir,
			Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
			Scope:      fakeScope{},
			Resolver:   fakeResolver{answers: map[string][]netip.Addr{"allowed.test": {pub}}},
			BeforePublishHook: func() {
				close(entered)
				<-release
			},
		})
		startErrCh <- err
	}()

	<-entered
	if err := mgr.CloseAttempt("job-overlap", "att-1"); err != nil {
		t.Fatalf("CloseAttempt(att-1) during startup: %v", err)
	}
	close(release)
	if err := <-startErrCh; !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("StartJobProxy(att-1) after overlapping CloseAttempt = %v, want ErrEgressDenied", err)
	}

	// 2. Retry attempt att-2 starts cleanly; stale CloseAttempt(att-1) must NOT close att-2.
	h2, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-overlap", AttemptID: "att-2", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: runtimeDir,
		Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
		Scope:      fakeScope{},
		Resolver:   fakeResolver{answers: map[string][]netip.Addr{"allowed.test": {pub}}},
	})
	if err != nil {
		t.Fatalf("StartJobProxy(att-2) after att-1 abort: %v", err)
	}
	defer h2.Close()

	if err := mgr.CloseAttempt("job-overlap", "att-1"); err != nil {
		t.Fatalf("stale CloseAttempt(att-1): %v", err)
	}
	if _, err := os.Stat(h2.SocketPath()); err != nil {
		t.Fatalf("stale CloseAttempt(att-1) disturbed att-2 socket: %v", err)
	}

	// 3. Closing att-2 cleans up att-2's socket.
	if err := mgr.CloseAttempt("job-overlap", "att-2"); err != nil {
		t.Fatalf("CloseAttempt(att-2): %v", err)
	}
	if _, err := os.Stat(h2.SocketPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("att-2 socket still exists after CloseAttempt(att-2): %v", err)
	}
}
