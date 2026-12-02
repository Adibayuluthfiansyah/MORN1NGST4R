package podmanexecutor_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/podmanexecutor"
)

func TestPodmanExecutorEgressBindingRejectsMissingAndCrossJobBeforeCreateAndStart(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)
	own := sampleOwn("00000000-0000-4000-8000-000000000901")
	rt := newFakePodmanTransport()

	sockDir, err := os.MkdirTemp("", "egb-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	_ = os.Chmod(sockDir, 0o700)
	sockPath := filepath.Join(sockDir, "egress.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_ = os.Chmod(sockPath, 0o600)

	exec, err := podmanexecutor.New(podmanexecutor.Config{
		BackendID:         own.BackendID,
		BackendGeneration: own.BackendGeneration,
		ExpectedPin:       pin,
		ExactBytesVerifier: &fakeExactBytesVerifier{ev: podmanexecutor.ExactBytesEvidence{
			ManifestDigest:   pin.ManifestDigest,
			ImageDigest:      pin.ImageDigest,
			ExecutablePath:   pin.ExecutablePath,
			ExecutableDigest: pin.ExecutableDigest,
			Entrypoint:       pin.Entrypoint,
		}},
		Transport: rt,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Missing socket path -> refused before Create with 0 HTTP calls.
	if _, err := exec.Create(context.Background(), containerexecutor.CreateRequest{
		OperationID: "op-1", Ownership: own, Policy: pol,
		Egress: &containerexecutor.EgressBinding{Required: true, JobID: own.JobID, AttemptID: own.AttemptID},
	}); !errors.Is(err, containerexecutor.ErrIdentityMismatch) {
		t.Fatalf("Create missing socket err = %v, want ErrIdentityMismatch", err)
	}
	// 2. Cross-job binding -> refused before Create with 0 HTTP calls.
	if _, err := exec.Create(context.Background(), containerexecutor.CreateRequest{
		OperationID: "op-2", Ownership: own, Policy: pol,
		Egress: &containerexecutor.EgressBinding{Required: true, JobID: "other-job", AttemptID: own.AttemptID, SocketPath: sockPath},
	}); !errors.Is(err, containerexecutor.ErrIdentityMismatch) {
		t.Fatalf("Create cross-job err = %v, want ErrIdentityMismatch", err)
	}
	// 3. Cross-attempt binding -> refused before Create with 0 HTTP calls.
	if _, err := exec.Create(context.Background(), containerexecutor.CreateRequest{
		OperationID: "op-3", Ownership: own, Policy: pol,
		Egress: &containerexecutor.EgressBinding{Required: true, JobID: own.JobID, AttemptID: "other-attempt", SocketPath: sockPath},
	}); !errors.Is(err, containerexecutor.ErrIdentityMismatch) {
		t.Fatalf("Create cross-attempt err = %v, want ErrIdentityMismatch", err)
	}
	if rt.httpCalls != 0 {
		t.Fatalf("httpCalls after rejected Create bindings = %d, want 0", rt.httpCalls)
	}

	// 4. Valid binding succeeds Create, then Start rejects a mismatched socket binding before /start.
	created, err := exec.Create(context.Background(), containerexecutor.CreateRequest{
		OperationID: "op-4", Ownership: own, Policy: pol,
		Egress: &containerexecutor.EgressBinding{Required: true, JobID: own.JobID, AttemptID: own.AttemptID, SocketPath: sockPath},
	})
	if err != nil {
		t.Fatalf("Create with valid EgressBinding: %v", err)
	}
	sockPath2 := filepath.Join(sockDir, "other.sock")
	ln2, err := net.Listen("unix", sockPath2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln2.Close() })
	_ = os.Chmod(sockPath2, 0o600)

	callsBeforeStart := rt.httpCalls
	if _, err := exec.Start(context.Background(), containerexecutor.StartRequest{
		OperationID: "op-start-unbound", Ownership: own, InstanceID: created.InstanceID,
	}); !errors.Is(err, podmanexecutor.ErrStartNotDispatched) || !errors.Is(err, containerexecutor.ErrIdentityMismatch) {
		t.Fatalf("Start without the Create binding = %v, want non-dispatched identity mismatch", err)
	}
	if _, err := exec.Start(context.Background(), containerexecutor.StartRequest{
		OperationID: "op-start-bad", Ownership: own, InstanceID: created.InstanceID,
		Egress: &containerexecutor.EgressBinding{Required: true, JobID: own.JobID, AttemptID: own.AttemptID, SocketPath: sockPath2},
	}); !errors.Is(err, podmanexecutor.ErrStartNotDispatched) {
		t.Fatalf("Start with mismatched socket err = %v, want ErrStartNotDispatched", err)
	}
	if rt.httpCalls != callsBeforeStart {
		t.Fatalf("Start dispatched HTTP despite mismatched egress socket mount")
	}
}
