package egressrelay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	defaultMaxConns    = 32
	defaultDialTimeout = 5 * time.Second
)

// Config configures the pure-Go loopback TCP -> Unix domain socket relay
// (replaces socat inside network-isolated sandboxes, D-41).
type Config struct {
	ListenAddr  string
	UnixSocket  string
	MaxConns    int
	DialTimeout time.Duration
}

// Relay forwards loopback TCP connections to a per-job Unix socket with
// bounded concurrency and immediate teardown on Close or context cancellation.
type Relay struct {
	ln       net.Listener
	unixPath string
	dialTO   time.Duration
	sem      chan struct{}

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// Start opens the loopback TCP listener and begins relaying connections until
// ctx is cancelled or Close is called.
func Start(ctx context.Context, cfg Config) (*Relay, error) {
	if cfg.UnixSocket == "" {
		return nil, errors.New("egressrelay: unix socket path is required")
	}
	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	maxConns := cfg.MaxConns
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	dialTO := cfg.DialTimeout
	if dialTO <= 0 {
		dialTO = defaultDialTimeout
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("egressrelay: listen %s: %w", listenAddr, err)
	}

	r := &Relay{
		ln:       ln,
		unixPath: cfg.UnixSocket,
		dialTO:   dialTO,
		sem:      make(chan struct{}, maxConns),
		conns:    make(map[net.Conn]struct{}),
	}

	r.wg.Add(1)
	go r.acceptLoop(ctx)

	go func() {
		<-ctx.Done()
		_ = r.Close()
	}()

	return r, nil
}

// Addr returns the loopback TCP listen address (host:port).
func (r *Relay) Addr() string {
	return r.ln.Addr().String()
}

// Close stops accepting new connections and immediately closes every active
// relayed connection.
func (r *Relay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	conns := make([]net.Conn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()

	err := r.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

func (r *Relay) track(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

func (r *Relay) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

func (r *Relay) acceptLoop(ctx context.Context) {
	defer r.wg.Done()
	for {
		clientConn, err := r.ln.Accept()
		if err != nil {
			return
		}
		select {
		case r.sem <- struct{}{}:
		default:
			_ = clientConn.Close()
			continue
		}
		if !r.track(clientConn) {
			<-r.sem
			_ = clientConn.Close()
			return
		}
		r.wg.Add(1)
		go func(c net.Conn) {
			defer r.wg.Done()
			defer func() {
				r.untrack(c)
				_ = c.Close()
				<-r.sem
			}()
			r.handleConn(ctx, c)
		}(clientConn)
	}
}

func (r *Relay) handleConn(ctx context.Context, clientConn net.Conn) {
	d := net.Dialer{Timeout: r.dialTO}
	upConn, err := d.DialContext(ctx, "unix", r.unixPath)
	if err != nil {
		return
	}
	if !r.track(upConn) {
		_ = upConn.Close()
		return
	}
	defer func() {
		r.untrack(upConn)
		_ = upConn.Close()
	}()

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
