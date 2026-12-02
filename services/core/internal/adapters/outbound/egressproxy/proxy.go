package egressproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressclient"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

const (
	defaultMaxConns      = 32
	defaultHeaderTimeout = 5 * time.Second
	defaultDialTimeout   = 10 * time.Second
	defaultIdleTimeout   = 30 * time.Second
	maxBodyBytes         = 10 * 1024 * 1024
)

// InitialTarget binds the job's single authorized initial target into the
// trusted proxy context so lab exemptions (D-32, D-47) can never be claimed
// by follow-up requests or untrusted targets.
type InitialTarget struct {
	Host         string
	Port         uint16
	WasLiteralIP bool
}

// JobProxySpec defines the per-job policy proxy configuration (D-41).
type JobProxySpec struct {
	JobID          string
	AttemptID      string
	ProgramID      string
	AssessmentID   string
	RuntimeDir     string
	InitialTarget  *InitialTarget
	Policy         outbound.AddressPolicy
	Scope          outbound.ScopeChecker
	Resolver       outbound.DNSResolver
	Audit          outbound.EgressAuditSink
	MaxConns       int
	MaxHeaderBytes int
	HeaderTimeout  time.Duration
	DialTimeout    time.Duration
	IdleTimeout    time.Duration
	// DialAddr is an optional hook for offline tests to route a validated
	// netip.AddrPort to a local synthetic listener (zero external egress).
	DialAddr func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)
	// BeforePublishHook is an optional test hook invoked after the Unix socket
	// is created and before the proxy is published to the Manager.
	BeforePublishHook func()
}

type jobSlot struct {
	starting     bool
	attemptID    string
	proxy        *jobProxy
	closed       bool
	revoked      bool
	revokeReason string
}

// Manager tracks per-job proxies and provides immediate Revoke(jobID, reason)
// teardown for active connections and CONNECT tunnels (D-41, E9).
type Manager struct {
	mu   sync.Mutex
	jobs map[string]*jobSlot
}

// NewManager creates a new per-job egress proxy manager.
func NewManager() *Manager {
	return &Manager{jobs: make(map[string]*jobSlot)}
}

// StartJobProxy creates a private 0700 directory and 0600 Unix socket for one
// job attempt and begins enforcing egress policy on all requests. At most one
// active proxy may exist per JobID.
func (m *Manager) StartJobProxy(ctx context.Context, spec JobProxySpec) (outbound.JobEgressHandle, error) {
	if spec.JobID == "" || spec.AttemptID == "" || spec.RuntimeDir == "" {
		return nil, fmt.Errorf("%w: missing job identity or runtime dir", outbound.ErrEgressDenied)
	}
	if spec.Policy == nil || spec.Scope == nil || spec.Resolver == nil {
		return nil, fmt.Errorf("%w: proxy dependencies incomplete", outbound.ErrEgressDenied)
	}
	var boundInitial *InitialTarget
	if spec.InitialTarget != nil {
		rawAuth := spec.InitialTarget.Host
		if strings.Contains(rawAuth, ":") && !strings.HasPrefix(rawAuth, "[") {
			rawAuth = "[" + rawAuth + "]"
		}
		h, p, wasIP, _, err := egressclient.ParseAuthority(fmt.Sprintf("%s:%d", rawAuth, spec.InitialTarget.Port), 0)
		if err != nil || wasIP != spec.InitialTarget.WasLiteralIP {
			return nil, fmt.Errorf("%w: invalid initial target binding", outbound.ErrEgressDenied)
		}
		boundInitial = &InitialTarget{Host: h, Port: p, WasLiteralIP: wasIP}
	}
	if spec.MaxConns <= 0 {
		spec.MaxConns = defaultMaxConns
	}
	if spec.MaxHeaderBytes <= 0 {
		spec.MaxHeaderBytes = defaultMaxHeaderBytes
	}
	if spec.HeaderTimeout <= 0 {
		spec.HeaderTimeout = defaultHeaderTimeout
	}
	if spec.DialTimeout <= 0 {
		spec.DialTimeout = defaultDialTimeout
	}
	if spec.IdleTimeout <= 0 {
		spec.IdleTimeout = defaultIdleTimeout
	}

	// Reserve the single slot for JobID BEFORE touching the filesystem so
	// duplicate or concurrent starts cannot disturb an active socket.
	m.mu.Lock()
	if existing := m.jobs[spec.JobID]; existing != nil {
		revoked := existing.revoked
		m.mu.Unlock()
		if revoked {
			return nil, fmt.Errorf("%w: job already revoked", outbound.ErrEgressDenied)
		}
		return nil, fmt.Errorf("%w: proxy already active for job %s", outbound.ErrEgressDenied, spec.JobID)
	}
	slot := &jobSlot{starting: true, attemptID: spec.AttemptID}
	m.jobs[spec.JobID] = slot
	m.mu.Unlock()

	abortSlot := func() {
		m.mu.Lock()
		if m.jobs[spec.JobID] == slot {
			slot.starting = false
			if !slot.revoked {
				delete(m.jobs, spec.JobID)
			}
		}
		m.mu.Unlock()
	}

	if err := os.MkdirAll(spec.RuntimeDir, 0o700); err != nil {
		abortSlot()
		return nil, fmt.Errorf("create egress runtime dir: %w", err)
	}
	jobDir, err := os.MkdirTemp(spec.RuntimeDir, "eg-")
	if err != nil {
		abortSlot()
		return nil, fmt.Errorf("create job egress dir: %w", err)
	}
	if err := os.Chmod(jobDir, 0o700); err != nil {
		_ = os.Remove(jobDir)
		abortSlot()
		return nil, fmt.Errorf("chmod job egress dir: %w", err)
	}

	sockPath := filepath.Join(jobDir, "egress.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.Remove(jobDir)
		abortSlot()
		return nil, fmt.Errorf("listen unix socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		_ = os.Remove(jobDir)
		abortSlot()
		return nil, fmt.Errorf("chmod unix socket: %w", err)
	}

	if spec.BeforePublishHook != nil {
		spec.BeforePublishHook()
	}

	client := egressclient.New(egressclient.Config{
		Policy:       spec.Policy,
		Scope:        spec.Scope,
		Resolver:     spec.Resolver,
		Audit:        spec.Audit,
		MaxRedirects: 0,
		DialTimeout:  spec.DialTimeout,
		Timeout:      spec.IdleTimeout,
		DialAddr:     spec.DialAddr,
	})

	jobCtx, jobCancel := context.WithCancel(ctx)
	jp := &jobProxy{
		mgr:           m,
		spec:          spec,
		initialTarget: boundInitial,
		jobDir:        jobDir,
		sockPath:      sockPath,
		ln:            ln,
		client:        client,
		sem:           make(chan struct{}, spec.MaxConns),
		jobCancel:     jobCancel,
		conns:         make(map[net.Conn]struct{}),
	}

	m.mu.Lock()
	if slot.revoked {
		reason := slot.revokeReason
		slot.starting = false
		m.mu.Unlock()
		jobCancel()
		_ = ln.Close()
		_ = os.Remove(sockPath)
		_ = os.Remove(jobDir)
		if spec.Audit != nil {
			_ = spec.Audit.RecordEgress(context.Background(), outbound.EgressEvent{
				JobID:        spec.JobID,
				ProgramID:    spec.ProgramID,
				AssessmentID: spec.AssessmentID,
				Origin:       outbound.OriginInitialTarget,
				EventType:    "egress.job_revoked",
				Allowed:      false,
				Reason:       reason,
			})
		}
		return nil, fmt.Errorf("%w: job revoked during proxy startup", outbound.ErrEgressDenied)
	}
	if slot.closed {
		slot.starting = false
		if m.jobs[spec.JobID] == slot {
			delete(m.jobs, spec.JobID)
		}
		m.mu.Unlock()
		jobCancel()
		_ = ln.Close()
		_ = os.Remove(sockPath)
		_ = os.Remove(jobDir)
		return nil, fmt.Errorf("%w: attempt closed during proxy startup", outbound.ErrEgressDenied)
	}
	slot.starting = false
	jp.wg.Add(1)
	slot.proxy = jp
	m.mu.Unlock()

	go jp.acceptLoop(jobCtx)

	return jp, nil
}

// Revoke immediately stops the proxy for jobID, closes all active client and
// upstream connections (including live CONNECT tunnels), removes the socket,
// prevents overlapping or future starts, and emits an audit event.
func (m *Manager) Revoke(jobID, reason string) error {
	m.mu.Lock()
	slot := m.jobs[jobID]
	if slot == nil {
		m.jobs[jobID] = &jobSlot{revoked: true, revokeReason: reason}
		m.mu.Unlock()
		return nil
	}
	slot.revoked = true
	if slot.revokeReason == "" {
		slot.revokeReason = reason
	}
	jp := slot.proxy
	m.mu.Unlock()
	if jp == nil {
		return nil
	}
	return jp.Revoke(reason)
}

// CloseAttempt closes only the named attempt. A stale cleanup request cannot
// close a later attempt's proxy or revoke the job's ability to retry.
func (m *Manager) CloseAttempt(jobID, attemptID string) error {
	m.mu.Lock()
	slot := m.jobs[jobID]
	var proxy *jobProxy
	if slot != nil && slot.attemptID == attemptID {
		slot.closed = true
		proxy = slot.proxy
	}
	m.mu.Unlock()
	if proxy == nil {
		return nil
	}
	return proxy.Close()
}

type jobProxy struct {
	mgr            *Manager
	spec           JobProxySpec
	initialTarget  *InitialTarget
	initialClaimed atomic.Bool
	jobDir         string
	sockPath       string
	ln             net.Listener
	client         *egressclient.Client
	sem            chan struct{}
	jobCancel      context.CancelFunc

	mu        sync.Mutex
	closed    bool
	revoked   bool
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// originForRequest returns OriginInitialTarget ONLY when the request matches
// the job's trusted bound InitialTarget and is the single initial claim. Every
// other or follow-up request uses OriginRedirect (strict policy, no lab
// exemption, D-32, D-47).
func (jp *jobProxy) originForRequest(host string, port uint16, wasIP bool) outbound.TargetOrigin {
	if jp.initialTarget == nil {
		return outbound.OriginRedirect
	}
	if host == jp.initialTarget.Host && port == jp.initialTarget.Port && wasIP == jp.initialTarget.WasLiteralIP {
		if jp.initialClaimed.CompareAndSwap(false, true) {
			return outbound.OriginInitialTarget
		}
	}
	return outbound.OriginRedirect
}

func (jp *jobProxy) SocketPath() string { return jp.sockPath }

func (jp *jobProxy) Revoke(reason string) error {
	jp.mu.Lock()
	alreadyRevoked := jp.revoked
	jp.revoked = true
	jp.mu.Unlock()

	jp.mgr.mu.Lock()
	if slot := jp.mgr.jobs[jp.spec.JobID]; slot != nil {
		slot.revoked = true
		if slot.revokeReason == "" {
			slot.revokeReason = reason
		}
	}
	jp.mgr.mu.Unlock()

	err := jp.Close()
	if !alreadyRevoked && jp.spec.Audit != nil {
		_ = jp.spec.Audit.RecordEgress(context.Background(), outbound.EgressEvent{
			JobID:        jp.spec.JobID,
			ProgramID:    jp.spec.ProgramID,
			AssessmentID: jp.spec.AssessmentID,
			Origin:       outbound.OriginInitialTarget,
			EventType:    "egress.job_revoked",
			Allowed:      false,
			Reason:       reason,
		})
	}
	return err
}

func (jp *jobProxy) Close() error {
	jp.closeOnce.Do(func() { jp.closeErr = jp.close() })
	return jp.closeErr
}

func (jp *jobProxy) close() error {
	jp.mu.Lock()
	jp.closed = true
	conns := make([]net.Conn, 0, len(jp.conns))
	for c := range jp.conns {
		conns = append(conns, c)
	}
	jp.mu.Unlock()

	jp.jobCancel()

	err := jp.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	jp.wg.Wait()
	_ = os.Remove(jp.sockPath)
	_ = os.Remove(jp.jobDir)

	// Keep the slot until the old socket path can no longer be removed by this proxy.
	jp.mgr.mu.Lock()
	if slot := jp.mgr.jobs[jp.spec.JobID]; slot != nil && slot.proxy == jp {
		slot.proxy = nil
		if !slot.revoked {
			delete(jp.mgr.jobs, jp.spec.JobID)
		}
	}
	jp.mgr.mu.Unlock()
	return err
}

func (jp *jobProxy) track(c net.Conn) bool {
	jp.mu.Lock()
	defer jp.mu.Unlock()
	if jp.closed || jp.revoked {
		return false
	}
	jp.conns[c] = struct{}{}
	return true
}

func (jp *jobProxy) untrack(c net.Conn) {
	jp.mu.Lock()
	delete(jp.conns, c)
	jp.mu.Unlock()
}

func (jp *jobProxy) acceptLoop(ctx context.Context) {
	defer jp.wg.Done()
	for {
		conn, err := jp.ln.Accept()
		if err != nil {
			return
		}
		select {
		case jp.sem <- struct{}{}:
		default:
			writeSimpleResponse(conn, http.StatusTooManyRequests, "too many connections")
			_ = conn.Close()
			continue
		}
		if !jp.track(conn) {
			<-jp.sem
			_ = conn.Close()
			return
		}
		jp.wg.Add(1)
		go func(c net.Conn) {
			defer jp.wg.Done()
			defer func() {
				jp.untrack(c)
				_ = c.Close()
				<-jp.sem
			}()
			jp.handleConn(ctx, c)
		}(conn)
	}
}

func (jp *jobProxy) handleConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(jp.spec.HeaderTimeout))
	br := bufio.NewReader(conn)

	head, err := readRawRequestHead(br, jp.spec.MaxHeaderBytes, defaultMaxHeaderLines)
	if err != nil {
		switch {
		case errors.Is(err, io.EOF):
			return
		case errors.Is(err, errHeaderTooLarge):
			writeSimpleResponse(conn, http.StatusRequestHeaderFieldsTooLarge, "header too large")
		case errors.Is(err, errHostOverride):
			jp.auditEvent(ctx, "egress.host_override_denied", "", 0, "", false, err.Error())
			writeSimpleResponse(conn, http.StatusForbidden, "host header override denied")
		case errors.Is(err, errSmuggling):
			jp.auditEvent(ctx, "egress.request_smuggling_rejected", "", 0, "", false, err.Error())
			writeSimpleResponse(conn, http.StatusBadRequest, "ambiguous framing rejected")
		default:
			writeSimpleResponse(conn, http.StatusBadRequest, "malformed request")
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	if strings.EqualFold(head.Method, http.MethodConnect) {
		jp.handleConnect(ctx, conn, head)
		return
	}
	jp.handleHTTP(ctx, conn, br, head)
}

func (jp *jobProxy) handleHTTP(ctx context.Context, conn net.Conn, br *bufio.Reader, head rawRequestHead) {
	target, err := egressclient.ParseHTTPURL(head.Target)
	if err != nil {
		jp.auditEvent(ctx, "egress.url_denied", "", 0, "", false, err.Error())
		writeSimpleResponse(conn, http.StatusForbidden, "target denied")
		return
	}
	defaultPort := uint16(80)
	if target.Scheme == "https" {
		defaultPort = 443
	}
	if err := validateHostMatch(target.Host, target.Port, defaultPort, head.HostValues); err != nil {
		jp.auditEvent(ctx, "egress.host_override_denied", target.Host, target.Port, "", false, err.Error())
		writeSimpleResponse(conn, http.StatusForbidden, "host header override denied")
		return
	}

	var body io.Reader
	if head.HasCL && head.ContentLength > 0 {
		if head.ContentLength > maxBodyBytes {
			writeSimpleResponse(conn, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		body = io.LimitReader(br, head.ContentLength)
	}

	// Strip hop-by-hop proxy headers before forwarding.
	fwdHeaders := head.Headers.Clone()
	fwdHeaders.Del("Proxy-Connection")
	fwdHeaders.Del("Proxy-Authorization")

	origin := jp.originForRequest(target.Host, target.Port, target.WasLiteralIP)
	resp, err := jp.client.Do(ctx, egressclient.RequestSpec{
		ProgramID:        jp.spec.ProgramID,
		AssessmentID:     jp.spec.AssessmentID,
		JobID:            jp.spec.JobID,
		Method:           head.Method,
		RawURL:           head.Target,
		Headers:          fwdHeaders,
		Body:             body,
		InitialOrigin:    origin,
		DisableRedirects: true,
	})
	if err != nil {
		writeSimpleResponse(conn, http.StatusForbidden, "egress denied")
		return
	}
	defer resp.Body.Close()

	resp.Close = true
	_ = resp.Write(conn)
}

func (jp *jobProxy) handleConnect(ctx context.Context, clientConn net.Conn, head rawRequestHead) {
	host, port, wasIP, literalAddr, err := egressclient.ParseAuthority(head.Target, 0)
	if err != nil {
		jp.auditEvent(ctx, "egress.connect_denied", "", 0, "", false, err.Error())
		writeSimpleResponse(clientConn, http.StatusForbidden, "connect target denied")
		return
	}
	if err := validateHostMatch(host, port, port, head.HostValues); err != nil {
		jp.auditEvent(ctx, "egress.host_override_denied", host, port, "", false, err.Error())
		writeSimpleResponse(clientConn, http.StatusForbidden, "host header override denied")
		return
	}

	origin := jp.originForRequest(host, port, wasIP)

	// 1. Scope check.
	if err := jp.spec.Scope.Check(ctx, outbound.ScopeCheckRequest{
		ProgramID:    jp.spec.ProgramID,
		AssessmentID: jp.spec.AssessmentID,
		JobID:        jp.spec.JobID,
		Origin:       origin,
		Scheme:       "https",
		Host:         host,
		Port:         port,
	}); err != nil {
		jp.auditEvent(ctx, "egress.scope_denied", host, port, "", false, err.Error())
		writeSimpleResponse(clientConn, http.StatusForbidden, "scope denied")
		return
	}

	// 2. Single DNS lookup and all-answer validation.
	var addrs []netip.Addr
	if wasIP {
		addrs = []netip.Addr{literalAddr}
	} else {
		addrs, err = jp.spec.Resolver.LookupNetIP(ctx, host)
		if err != nil || len(addrs) == 0 {
			jp.auditEvent(ctx, "egress.dns_failed", host, port, "", false, "dns resolution failed")
			writeSimpleResponse(clientConn, http.StatusForbidden, "dns failed")
			return
		}
	}
	for _, a := range addrs {
		dec, evalErr := jp.spec.Policy.Evaluate(ctx, outbound.AddressCheckRequest{
			ProgramID:     jp.spec.ProgramID,
			AssessmentID:  jp.spec.AssessmentID,
			JobID:         jp.spec.JobID,
			Origin:        origin,
			CanonicalHost: host,
			Addr:          a,
			Port:          port,
			WasLiteralIP:  wasIP,
		})
		if evalErr != nil || !dec.Allowed {
			reason := string(dec.Reason)
			if evalErr != nil {
				reason = evalErr.Error()
			}
			jp.auditEvent(ctx, "egress.address_denied", host, port, a.String(), false, reason)
			writeSimpleResponse(clientConn, http.StatusForbidden, "address denied")
			return
		}
	}

	pinnedAP := netip.AddrPortFrom(addrs[0].Unmap(), port)
	dialCtx, cancel := context.WithTimeout(ctx, jp.spec.DialTimeout)
	defer cancel()

	baseCheck := outbound.AddressCheckRequest{
		ProgramID:     jp.spec.ProgramID,
		AssessmentID:  jp.spec.AssessmentID,
		JobID:         jp.spec.JobID,
		Origin:        origin,
		CanonicalHost: host,
		WasLiteralIP:  wasIP,
	}
	upConn, err := jp.client.DialPinned(dialCtx, "tcp", baseCheck, pinnedAP)
	if err != nil {
		if errors.Is(err, outbound.ErrEgressDenied) {
			jp.auditEvent(ctx, "egress.address_denied", host, port, pinnedAP.Addr().String(), false, err.Error())
			writeSimpleResponse(clientConn, http.StatusForbidden, "address denied")
			return
		}
		writeSimpleResponse(clientConn, http.StatusBadGateway, "upstream dial failed")
		return
	}
	if !jp.track(upConn) {
		_ = upConn.Close()
		writeSimpleResponse(clientConn, http.StatusForbidden, "job revoked")
		return
	}
	defer func() {
		jp.untrack(upConn)
		_ = upConn.Close()
	}()

	jp.auditEvent(ctx, "egress.connect_allowed", host, port, pinnedAP.Addr().String(), true, "allowed")
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upConn, clientConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upConn)
		done <- struct{}{}
	}()
	<-done
	_ = clientConn.Close()
	_ = upConn.Close()
	<-done
}

func (jp *jobProxy) auditEvent(ctx context.Context, eventType, host string, port uint16, addr string, allowed bool, reason string) {
	if jp.spec.Audit == nil {
		return
	}
	_ = jp.spec.Audit.RecordEgress(ctx, outbound.EgressEvent{
		JobID:        jp.spec.JobID,
		ProgramID:    jp.spec.ProgramID,
		AssessmentID: jp.spec.AssessmentID,
		Origin:       outbound.OriginInitialTarget,
		EventType:    eventType,
		Host:         host,
		Port:         port,
		Addr:         addr,
		Allowed:      allowed,
		Reason:       reason,
	})
}

func writeSimpleResponse(w io.Writer, status int, msg string) {
	text := http.StatusText(status)
	body := msg + "\n"
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, text, len(body), body)
}
