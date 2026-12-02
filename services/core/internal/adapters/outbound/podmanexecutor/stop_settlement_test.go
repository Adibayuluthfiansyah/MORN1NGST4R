package podmanexecutor_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/podmanexecutor"
)

type stop304Transport struct {
	base http.RoundTripper
}

func (s stop304Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/stop") {
		return jsonResp(http.StatusNotModified, nil), nil
	}
	return s.base.RoundTrip(req)
}

type staticStopProbe struct {
	res podmanexecutor.StopSettlement
	err error
}

func (p staticStopProbe) VerifyStopped(context.Context, string, string) (podmanexecutor.StopSettlement, error) {
	return p.res, p.err
}

func TestPodmanExecutorStopSettlementFailClosedAndProbeValidation(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)
	own := sampleOwn("00000000-0000-4000-8000-000000000801")
	rt := newFakePodmanTransport()

	mkCfg := func(probe podmanexecutor.StopSettlementProbe) podmanexecutor.Config {
		return podmanexecutor.Config{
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
			StopProbe: probe,
			Transport: rt,
		}
	}

	exec1, err := podmanexecutor.New(mkCfg(nil))
	if err != nil {
		t.Fatalf("New exec1: %v", err)
	}
	created, err := exec1.Create(context.Background(), containerexecutor.CreateRequest{
		OperationID: "op-create-1",
		Ownership:   own,
		Policy:      pol,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	id := created.InstanceID

	// Simulate running then exited without Stop ack on fresh executor.
	rt.mu.Lock()
	rt.containers[id].state = "exited"
	rt.mu.Unlock()

	// 1. Fresh executor with NO StopProbe and NO local Stop ack returns nil Settlement.
	freshExec, err := podmanexecutor.New(mkCfg(nil))
	if err != nil {
		t.Fatalf("New freshExec: %v", err)
	}
	res, err := freshExec.Inspect(context.Background(), containerexecutor.InspectRequest{
		OperationID: "op-stop-lost",
		Ownership:   own,
		InstanceID:  id,
	})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(res.Instances) != 1 || res.Instances[0].Settlement != nil {
		t.Fatalf("fresh executor without StopProbe yielded %+v, want nil Settlement", res.Instances)
	}

	// 2. Executor that itself received HTTP 204/304 for op-stop-ack settles IntentStop on EXITED.
	if _, err := exec1.Stop(context.Background(), containerexecutor.StopRequest{
		OperationID: "op-stop-ack",
		Ownership:   own,
		InstanceID:  id,
	}); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	res, err = exec1.Inspect(context.Background(), containerexecutor.InspectRequest{
		OperationID: "op-stop-ack",
		Ownership:   own,
		InstanceID:  id,
	})
	if err != nil {
		t.Fatalf("Inspect after ack: %v", err)
	}
	sp := res.Instances[0].Settlement
	if sp == nil || !sp.Confirmed || sp.Intent != containerexecutor.IntentStop || sp.OperationID != "op-stop-ack" || sp.NoEffect {
		t.Fatalf("Settlement after HTTP 204 Stop = %+v, want confirmed IntentStop NoEffect=false", sp)
	}

	// 3. Authoritative StopProbe settles IntentStop on EXITED (NoEffect=false) and
	// rejects mismatched OperationID / Ownership / BackendGeneration.
	probedExec, err := podmanexecutor.New(mkCfg(staticStopProbe{res: podmanexecutor.StopSettlement{
		Confirmed:   true,
		OperationID: "op-stop-probed",
		InstanceID:  id,
		Ownership:   own,
		NoEffect:    false,
	}}))
	if err != nil {
		t.Fatalf("New probedExec: %v", err)
	}
	res, err = probedExec.Inspect(context.Background(), containerexecutor.InspectRequest{
		OperationID: "op-stop-probed",
		Ownership:   own,
		InstanceID:  id,
	})
	if err != nil {
		t.Fatalf("Inspect probed EXITED: %v", err)
	}
	if sp := res.Instances[0].Settlement; sp == nil || !sp.Confirmed || sp.Intent != containerexecutor.IntentStop || sp.NoEffect {
		t.Fatalf("probed EXITED Settlement = %+v, want confirmed IntentStop NoEffect=false", sp)
	}

	// Mismatched OperationID must fail closed (nil Settlement).
	res, err = probedExec.Inspect(context.Background(), containerexecutor.InspectRequest{
		OperationID: "op-stop-other",
		Ownership:   own,
		InstanceID:  id,
	})
	if err != nil {
		t.Fatalf("Inspect mismatched op: %v", err)
	}
	if res.Instances[0].Settlement != nil {
		t.Fatalf("mismatched OperationID yielded Settlement = %+v, want nil", res.Instances[0].Settlement)
	}

	// 4. Authoritative StopProbe returning NoEffect=true on RUNNING settles no-effect Stop
	// (enabling safe second Stop via Coordinator.RecoverProtective).
	rt.mu.Lock()
	rt.containers[id].state = "running"
	rt.mu.Unlock()
	noEffExec, err := podmanexecutor.New(mkCfg(staticStopProbe{res: podmanexecutor.StopSettlement{
		Confirmed:   true,
		OperationID: "op-stop-noeffect",
		InstanceID:  id,
		Ownership:   own,
		NoEffect:    true,
	}}))
	if err != nil {
		t.Fatalf("New noEffExec: %v", err)
	}
	res, err = noEffExec.Inspect(context.Background(), containerexecutor.InspectRequest{
		OperationID: "op-stop-noeffect",
		Ownership:   own,
		InstanceID:  id,
	})
	if err != nil {
		t.Fatalf("Inspect NoEffect RUNNING: %v", err)
	}
	if sp := res.Instances[0].Settlement; sp == nil || !sp.Confirmed || sp.Intent != containerexecutor.IntentStop || !sp.NoEffect {
		t.Fatalf("probed RUNNING NoEffect Settlement = %+v, want confirmed IntentStop NoEffect=true", sp)
	}
}

// TestPodmanExecutorStopHTTP304DoesNotSynthesizeSettlementProof proves that an
// idempotent HTTP 304 ("container already stopped") never creates a
// NoEffect=false settlement proof and never creates a NoEffect=true proof that
// could unlock a second Stop dispatch or retry.
func TestPodmanExecutorStopHTTP304DoesNotSynthesizeSettlementProof(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)
	own := sampleOwn("00000000-0000-4000-8000-000000000802")
	baseRT := newFakePodmanTransport()

	exec304, err := podmanexecutor.New(podmanexecutor.Config{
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
		Transport: stop304Transport{base: baseRT},
	})
	if err != nil {
		t.Fatalf("New exec304: %v", err)
	}
	created, err := exec304.Create(context.Background(), containerexecutor.CreateRequest{
		OperationID: "op-create-304",
		Ownership:   own,
		Policy:      pol,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	id := created.InstanceID

	baseRT.mu.Lock()
	baseRT.containers[id].state = "exited"
	baseRT.mu.Unlock()

	// HTTP 304 succeeds idempotently on Stop, but MUST NOT record a SettlementProof.
	if _, err := exec304.Stop(context.Background(), containerexecutor.StopRequest{
		OperationID: "op-stop-304",
		Ownership:   own,
		InstanceID:  id,
	}); err != nil {
		t.Fatalf("Stop 304: %v", err)
	}

	// On EXITED: Settlement must be nil (never NoEffect=false).
	res, err := exec304.Inspect(context.Background(), containerexecutor.InspectRequest{
		OperationID: "op-stop-304",
		Ownership:   own,
		InstanceID:  id,
	})
	if err != nil {
		t.Fatalf("Inspect EXITED after 304: %v", err)
	}
	if len(res.Instances) != 1 || res.Instances[0].Settlement != nil {
		t.Fatalf("HTTP 304 Stop synthesized EXITED Settlement = %+v, want nil", res.Instances)
	}

	// On RUNNING: Settlement must also be nil (never NoEffect=true to unlock a 2nd Stop).
	baseRT.mu.Lock()
	baseRT.containers[id].state = "running"
	baseRT.mu.Unlock()
	res, err = exec304.Inspect(context.Background(), containerexecutor.InspectRequest{
		OperationID: "op-stop-304",
		Ownership:   own,
		InstanceID:  id,
	})
	if err != nil {
		t.Fatalf("Inspect RUNNING after 304: %v", err)
	}
	if len(res.Instances) != 1 || res.Instances[0].Settlement != nil {
		t.Fatalf("HTTP 304 Stop synthesized RUNNING Settlement = %+v, want nil", res.Instances)
	}
}
