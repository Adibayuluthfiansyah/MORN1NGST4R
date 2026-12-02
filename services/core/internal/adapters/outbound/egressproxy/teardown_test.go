package egressproxy

import (
	"net"
	"testing"
)

type pausingListener struct {
	net.Listener
	closing chan struct{}
	release chan struct{}
}

func (l *pausingListener) Close() error {
	close(l.closing)
	<-l.release
	return nil
}

func TestCloseKeepsJobReservedThroughTeardown(t *testing.T) {
	manager := NewManager()
	listener := &pausingListener{closing: make(chan struct{}), release: make(chan struct{})}
	proxy := &jobProxy{mgr: manager, spec: JobProxySpec{JobID: "job"}, ln: listener, jobCancel: func() {}}
	manager.jobs["job"] = &jobSlot{proxy: proxy}
	done := make(chan error, 1)
	go func() { done <- proxy.Close() }()
	<-listener.closing
	manager.mu.Lock()
	reserved := manager.jobs["job"] != nil
	manager.mu.Unlock()
	close(listener.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !reserved {
		t.Fatal("job slot released while the old listener was still closing")
	}
	if manager.jobs["job"] != nil {
		t.Fatal("job slot still reserved after teardown")
	}
}
