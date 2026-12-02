package egressrelay_test

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressrelay"
)

func TestEgressRelayForwardsAndCancelsCleanly(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "proxy.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer unixLn.Close()

	// Synthetic echo server on the Unix socket.
	go func() {
		for {
			c, err := unixLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	relay, err := egressrelay.Start(ctx, egressrelay.Config{
		ListenAddr: "127.0.0.1:0",
		UnixSocket: sockPath,
		MaxConns:   4,
	})
	if err != nil {
		t.Fatalf("Start relay: %v", err)
	}
	defer relay.Close()

	conn, err := net.DialTimeout("tcp", relay.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()

	msg := "hello-relay"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", string(buf), msg)
	}

	// Cancel relay context and verify active relayed connection closes promptly.
	cancel()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	if _, err := conn.Read(one); err == nil {
		t.Fatalf("expected error/EOF after relay cancel, got nil")
	}
}
