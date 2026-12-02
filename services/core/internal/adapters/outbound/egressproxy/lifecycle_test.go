package egressproxy_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressproxy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func TestEgressProxyRejectsDuplicateStartAndKeepsActiveProxyRevocable(t *testing.T) {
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
	runtimeDir, err := os.MkdirTemp("", "egp-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	mgr := egressproxy.NewManager()
	spec := egressproxy.JobProxySpec{
		JobID: "job-dup", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: runtimeDir,
		Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
		Scope:      fakeScope{},
		Resolver:   fakeResolver{answers: map[string][]netip.Addr{"tunnel.test": {pub}}},
		DialAddr: func(ctx context.Context, network string, _ netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoLn.Addr().String())
		},
	}

	h1, err := mgr.StartJobProxy(context.Background(), spec)
	if err != nil {
		t.Fatalf("first StartJobProxy: %v", err)
	}
	defer h1.Close()

	// Open an active CONNECT tunnel on proxy #1.
	conn, err := net.DialTimeout("unix", h1.SocketPath(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial h1: %v", err)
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
		if err != nil || line == "\r\n" {
			break
		}
	}

	// Duplicate StartJobProxy for the same JobID (even with same AttemptID) must fail
	// without removing h1's socket or overwriting h1 in the manager.
	h2, err := mgr.StartJobProxy(context.Background(), spec)
	if err == nil {
		_ = h2.Close()
		t.Fatalf("expected duplicate StartJobProxy to fail, got nil error")
	}
	if !errors.Is(err, outbound.ErrEgressDenied) {
		t.Fatalf("duplicate StartJobProxy err = %v, want %v", err, outbound.ErrEgressDenied)
	}
	if _, statErr := os.Stat(h1.SocketPath()); statErr != nil {
		t.Fatalf("h1 socket disturbed by rejected duplicate start: %v", statErr)
	}

	// Revoke must still tear down h1 and its active CONNECT tunnel.
	if err := mgr.Revoke("job-dup", "owner_stop"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	one := make([]byte, 1)
	if _, err := br.Read(one); err == nil {
		t.Fatalf("expected h1 CONNECT tunnel to close on Revoke")
	}
}

func TestEgressProxyConcurrentStartAllowsAtMostOne(t *testing.T) {
	pub := netip.MustParseAddr("93.184.216.34")
	runtimeDir, err := os.MkdirTemp("", "egp-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	mgr := egressproxy.NewManager()

	const workers = 8
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	var wins atomic.Int32
	var handlesMu sync.Mutex
	var handles []outbound.JobEgressHandle

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			h, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
				JobID: "job-race", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
				RuntimeDir: runtimeDir,
				Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
				Scope:      fakeScope{},
				Resolver:   fakeResolver{answers: map[string][]netip.Addr{"allowed.test": {pub}}},
			})
			if err == nil {
				wins.Add(1)
				handlesMu.Lock()
				handles = append(handles, h)
				handlesMu.Unlock()
			}
		}(i)
	}

	close(startGate)
	wg.Wait()

	for _, h := range handles {
		_ = h.Close()
	}
	if got := wins.Load(); got != 1 {
		t.Fatalf("concurrent StartJobProxy winners = %d, want 1", got)
	}
}

func TestEgressProxyUsesDistinctSocketDirectories(t *testing.T) {
	mgr := egressproxy.NewManager()
	spec := egressproxy.JobProxySpec{
		JobID: "job-one", AttemptID: "attempt", RuntimeDir: t.TempDir(),
		Policy: fakePolicy{}, Scope: fakeScope{}, Resolver: fakeResolver{},
	}
	first, err := mgr.StartJobProxy(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	spec.JobID = "job"
	spec.AttemptID = "one-attempt"
	second, err := mgr.StartJobProxy(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if first.SocketPath() == second.SocketPath() {
		t.Fatal("distinct jobs share a socket path")
	}
	if err := mgr.Revoke(spec.JobID, "test teardown"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(first.SocketPath()); err != nil {
		t.Fatalf("separate job lost its socket: %v", err)
	}
}

func TestEgressProxyRevokeBeforeAndDuringStartFailsClosed(t *testing.T) {
	pub := netip.MustParseAddr("93.184.216.34")
	mgr := egressproxy.NewManager()

	// 1. Revoke called BEFORE StartJobProxy must prevent start.
	if err := mgr.Revoke("job-prerevoked", "early_revoke"); err != nil {
		t.Fatalf("pre-Revoke: %v", err)
	}
	if h, err := mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
		JobID: "job-prerevoked", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
		RuntimeDir: t.TempDir(),
		Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
		Scope:      fakeScope{},
		Resolver:   fakeResolver{answers: map[string][]netip.Addr{"allowed.test": {pub}}},
	}); err == nil {
		_ = h.Close()
		t.Fatalf("expected StartJobProxy on pre-revoked job to fail, got nil")
	}

	// 2. Deterministic overlap: StartJobProxy pauses after listening, Revoke fires,
	// StartJobProxy must abort and clean up socket without leaving a live proxy.
	listenEntered := make(chan struct{})
	releaseStart := make(chan struct{})
	runtimeDir := t.TempDir()

	var startErr error
	var startHandle outbound.JobEgressHandle
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		startHandle, startErr = mgr.StartJobProxy(context.Background(), egressproxy.JobProxySpec{
			JobID: "job-overlap", AttemptID: "att-1", ProgramID: "p1", AssessmentID: "a1",
			RuntimeDir: runtimeDir,
			Policy:     fakePolicy{allow: map[netip.Addr]bool{pub: true}},
			Scope:      fakeScope{},
			Resolver:   fakeResolver{answers: map[string][]netip.Addr{"allowed.test": {pub}}},
			BeforePublishHook: func() {
				close(listenEntered)
				<-releaseStart
			},
		})
	}()

	<-listenEntered
	if err := mgr.Revoke("job-overlap", "concurrent_revoke"); err != nil {
		t.Fatalf("concurrent Revoke: %v", err)
	}
	close(releaseStart)
	wg.Wait()

	if startErr == nil {
		_ = startHandle.Close()
		t.Fatalf("expected StartJobProxy overlapping Revoke to fail, got nil")
	}
	if !errors.Is(startErr, outbound.ErrEgressDenied) {
		t.Fatalf("overlapping StartJobProxy err = %v, want %v", startErr, outbound.ErrEgressDenied)
	}
}
