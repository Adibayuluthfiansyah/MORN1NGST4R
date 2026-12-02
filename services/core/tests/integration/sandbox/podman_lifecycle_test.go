package sandbox_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/podmanexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/sandboxrunner"
	appjob "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type appPathFakeTransport struct {
	mu                 sync.Mutex
	seq                int
	imageDig           string
	containers         map[string]map[string]string
	states             map[string]string
	events             []string
	dropStartAfterRun  bool
	dropStartBeforeRun bool
	startStatus        int
	startStateAfter4xx string
	blockWaitUntilStop bool
	waitUnblockCh      chan struct{}
	outputPayload      []byte
}

func newAppPathFakeTransport(imageDigest string) *appPathFakeTransport {
	return &appPathFakeTransport{
		imageDig:      imageDigest,
		containers:    map[string]map[string]string{},
		states:        map[string]string{},
		waitUnblockCh: make(chan struct{}),
		outputPayload: []byte("ok secret=ms_tok_app_secret\n"),
	}
}

func appJSONResp(status int, body any) *http.Response {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func (f *appPathFakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	p := req.URL.Path

	if req.Method == http.MethodPost && strings.HasSuffix(p, "/wait") {
		f.mu.Lock()
		id := strings.TrimSuffix(p, "/wait")
		id = id[strings.LastIndex(id, "/")+1:]
		block := f.blockWaitUntilStop && f.states[id] == "running"
		ch := f.waitUnblockCh
		f.mu.Unlock()
		if block {
			select {
			case <-ch:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		f.mu.Lock()
		f.states[id] = "exited"
		f.mu.Unlock()
		return appJSONResp(200, 0), nil
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case req.Method == http.MethodPost && strings.HasSuffix(p, "/libpod/containers/create"):
		var spec map[string]any
		b, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(b, &spec)
		f.seq++
		id := "appctr-" + strconv.Itoa(f.seq)
		lbls := map[string]string{}
		if raw, ok := spec["labels"].(map[string]any); ok {
			for k, v := range raw {
				lbls[k], _ = v.(string)
			}
		}
		f.containers[id] = lbls
		f.states[id] = "created"
		f.events = append(f.events, "podman.create:"+id)
		return appJSONResp(201, map[string]string{"Id": id}), nil

	case req.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		id := strings.TrimSuffix(p, "/start")
		id = id[strings.LastIndex(id, "/")+1:]
		if f.startStatus != 0 {
			st := f.startStatus
			f.startStatus = 0
			if f.startStateAfter4xx != "" {
				f.states[id] = f.startStateAfter4xx
			}
			f.events = append(f.events, fmt.Sprintf("podman.start.status_%d:%s", st, id))
			return appJSONResp(st, map[string]string{"message": "injected start error"}), nil
		}
		if f.dropStartBeforeRun {
			f.dropStartBeforeRun = false
			f.events = append(f.events, "podman.start.dropped_before_run:"+id)
			return nil, context.DeadlineExceeded
		}
		f.states[id] = "running"
		f.events = append(f.events, "podman.start:"+id)
		if f.dropStartAfterRun {
			f.dropStartAfterRun = false
			return nil, context.DeadlineExceeded
		}
		return appJSONResp(204, nil), nil

	case req.Method == http.MethodGet && strings.HasSuffix(p, "/json") && strings.Contains(p, "/libpod/containers/") && !strings.HasSuffix(p, "/libpod/containers/json"):
		id := strings.TrimSuffix(p, "/json")
		id = id[strings.LastIndex(id, "/")+1:]
		lbls, ok := f.containers[id]
		if !ok {
			return appJSONResp(404, map[string]string{"message": "not found"}), nil
		}
		return appJSONResp(200, map[string]any{
			"Id":          id,
			"ImageDigest": f.imageDig,
			"Platform":    "linux/amd64",
			"State":       map[string]any{"Status": f.states[id], "ExitCode": 0},
			"Config": map[string]any{
				"User": "10001:10001", "Entrypoint": []string{"/usr/local/bin/fixture", "--inert"},
				"Env": []string{}, "Labels": lbls, "Timeout": 60,
			},
			"HostConfig": map[string]any{
				"ReadonlyRootfs": true, "NetworkMode": "none", "Privileged": false,
				"CapDrop": []string{"ALL"}, "CapAdd": []string{},
				"SecurityOpt":   []string{"no-new-privileges=true", "seccomp=morn1ngst4r-default-v1"},
				"RestartPolicy": map[string]any{"Name": "no"},
				"PidMode":       "private", "IpcMode": "private", "UTSMode": "private",
				"MountnsMode": "private", "CgroupnsMode": "private", "UsernsMode": "auto:size=4096",
				"NanoCpus": 500_000_000, "Memory": 256 << 20, "MemorySwap": 256 << 20, "PidsLimit": 64,
				"Ulimits": []map[string]any{
					{"Name": "RLIMIT_FSIZE", "Soft": 16 << 20, "Hard": 16 << 20},
					{"Name": "RLIMIT_CPU", "Soft": 30, "Hard": 30},
				},
				"PortBindings": map[string]any{},
				"Devices":      []map[string]any{},
				"Binds":        []string{},
				"LogConfig":    map[string]any{"Type": "k8s-file", "Size": int64(1 << 20), "Config": map[string]string{"max-size": "1048576"}},
			},
			"NetworkSettings": map[string]any{"Ports": map[string]any{}},
			"Mounts": []map[string]any{{
				"Type": "tmpfs", "Destination": "/tmp",
				"Options": []string{"rw", "noexec", "nosuid", "nodev", "size=67108864"},
			}},
		}), nil

	case req.Method == http.MethodGet && strings.HasSuffix(p, "/libpod/containers/json"):
		var list []map[string]any
		for id, lbls := range f.containers {
			list = append(list, map[string]any{"Id": id, "Labels": lbls})
		}
		return appJSONResp(200, list), nil

	case req.Method == http.MethodPost && strings.HasSuffix(p, "/stop"):
		id := strings.TrimSuffix(p, "/stop")
		id = id[strings.LastIndex(id, "/")+1:]
		f.states[id] = "exited"
		f.events = append(f.events, "podman.stop:"+id)
		select {
		case <-f.waitUnblockCh:
		default:
			close(f.waitUnblockCh)
		}
		return appJSONResp(204, nil), nil

	case req.Method == http.MethodGet && strings.HasSuffix(p, "/logs"):
		payload := append([]byte(nil), f.outputPayload...)
		var buf bytes.Buffer
		var hdr [8]byte
		hdr[0] = 1
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
		buf.Write(hdr[:])
		buf.Write(payload)
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewReader(buf.Bytes())),
		}, nil

	case req.Method == http.MethodDelete && strings.Contains(p, "/libpod/containers/"):
		id := p[strings.LastIndex(p, "/")+1:]
		delete(f.containers, id)
		delete(f.states, id)
		f.events = append(f.events, "podman.remove:"+id)
		return appJSONResp(204, nil), nil

	default:
		return appJSONResp(404, nil), nil
	}
}

func (f *appPathFakeTransport) countEvents(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, ev := range f.events {
		if strings.HasPrefix(ev, prefix) {
			n++
		}
	}
	return n
}

func (f *appPathFakeTransport) copyEvents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

type staticExactVerifier struct{ pin podmanexecutor.ExactBytesPin }

func (v staticExactVerifier) VerifyContainer(_ context.Context, _, _ string, _ []string) (podmanexecutor.ExactBytesEvidence, error) {
	return podmanexecutor.ExactBytesEvidence{
		ManifestDigest:   v.pin.ManifestDigest,
		ImageDigest:      v.pin.ImageDigest,
		ExecutablePath:   v.pin.ExecutablePath,
		ExecutableDigest: v.pin.ExecutableDigest,
		Entrypoint:       append([]string(nil), v.pin.Entrypoint...),
	}, nil
}

type funcCPUReader func(context.Context, string) (uint64, error)

func (fn funcCPUReader) ReadUsageUsec(ctx context.Context, p string) (uint64, error) {
	return fn(ctx, p)
}

type appFakeStartProbe struct {
	fn func(ctx context.Context, instanceID, operationID string) (podmanexecutor.StartSettlement, error)
}

func (p appFakeStartProbe) VerifyStarted(ctx context.Context, instanceID, operationID string) (podmanexecutor.StartSettlement, error) {
	return p.fn(ctx, instanceID, operationID)
}

// TestApplicationPathPodmanCPUSupervisionLostStartAndNormalExit drives the real
// application job.Worker -> sandboxrunner.Runner -> bootstrap.NewSandboxController
// -> podmanexecutor.Executor stack across:
//   - mandatory pre-Start CPU supervision (nil/unready ReadyCheck & MonitorContext refused)
//   - lost Start response (both state-only RUNNING/CREATED UNKNOWN retry block without StartProbe and active CPU CAS stop with bound StartProbe)
//   - positive normal exit end-to-end through job.Worker with durable evidence and valid receipt
func TestApplicationPathPodmanCPUSupervisionLostStartAndNormalExit(t *testing.T) {
	pol := defaultHardenedPolicy()
	pin := podmanexecutor.ExactBytesPin{
		ManifestDigest:   "sha256:" + strings.Repeat("1", 64),
		ImageDigest:      pol.ImageDigest,
		ExecutablePath:   "/usr/local/bin/fixture",
		ExecutableDigest: "sha256:" + strings.Repeat("2", 64),
		Entrypoint:       []string{"/usr/local/bin/fixture", "--inert"},
	}

	buildAppStack := func(
		t *testing.T,
		nowFn func() time.Time,
		tr *appPathFakeTransport,
		buildCPUCfg func() *podmanexecutor.CPUEnforcementConfig,
		startProbe podmanexecutor.StartSettlementProbe,
	) (*appjob.Worker, *memJobStore, *memAttemptStore, *memEvidenceSink, *containerexecutor.Coordinator, string) {
		t.Helper()
		attStore := newMemAttemptStore()
		evSink := newMemEvidenceSink()
		var coord *containerexecutor.Coordinator
		var cpuCfg *podmanexecutor.CPUEnforcementConfig
		if buildCPUCfg != nil {
			cpuCfg = buildCPUCfg()
			if cpuCfg != nil && cpuCfg.OnStop == nil {
				cpuCfg.OnStop = func(ctx context.Context, own containerexecutor.OwnershipBinding, id, _ string) error {
					_, err := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
						OperationID: "app-mon-stop-" + own.AttemptID, Ownership: own, InstanceID: id,
					})
					if errors.Is(err, containerexecutor.ErrUnknownState) {
						rOut, rerr := coord.Reconcile(ctx, containerexecutor.ReconcileRequest{Ownership: own})
						if rerr != nil {
							return rerr
						}
						if rOut.Kind == containerexecutor.OutcomeRemoved {
							return nil
						}
						_, err = coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
							OperationID: "app-mon-stop-after-rec-" + own.AttemptID, Ownership: own, InstanceID: id,
						})
					}
					return err
				}
			}
		}

		ex, err := podmanexecutor.New(podmanexecutor.Config{
			BackendID:          "podman-rootless-1",
			BackendGeneration:  7,
			ExpectedPin:        pin,
			ExactBytesVerifier: staticExactVerifier{pin: pin},
			StartProbe:         startProbe,
			CPUEnforcement:     cpuCfg,
			Transport:          tr,
		})
		if err != nil {
			t.Fatalf("podmanexecutor.New: %v", err)
		}
		coordCfg := containerexecutor.CoordinatorConfig{
			Executor: ex, Store: attStore, Evidence: evSink,
			Redactor: secretRedactor{}, Now: nowFn, OpTimeout: 2 * time.Second,
		}
		coord, err = containerexecutor.NewCoordinator(coordCfg)
		if err != nil {
			t.Fatalf("NewCoordinator: %v", err)
		}
		ctrl, err := bootstrap.NewSandboxController(coordCfg)
		if err != nil {
			t.Fatalf("NewSandboxController: %v", err)
		}
		runner, err := sandboxrunner.New(sandboxrunner.Config{
			Backend:        outbound.BackendIdentity{ID: "podman-rootless-1", Generation: 7},
			Policy:         pol,
			Probe:          &probeStub{caps: fullRuntimeCaps()},
			Controller:     ctrl,
			Now:            nowFn,
			CleanupTimeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("sandboxrunner.New: %v", err)
		}
		jStore := newMemJobStore()
		jobID := "00000000-0000-4000-8000-000000000901"
		seedRetryableJob(jStore, jobID, makeOp(t, time.Minute))
		var idSeq atomic.Int64
		worker, err := appjob.New(appjob.Deps{
			Store: jStore, Tx: jStore, Evaluator: allowEvaluator{now: nowFn, store: jStore}, Runner: runner,
			Alerts: stubAlerts{}, Audit: stubAudit{}, Recovery: stubRecovery{gen: 1},
			Timing: job.DefaultTiming(), WorkerID: "w-podman-r4", Now: nowFn,
			NewID: func() string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", idSeq.Add(1)) },
		})
		if err != nil {
			t.Fatalf("appjob.New: %v", err)
		}
		return worker, jStore, attStore, evSink, coord, jobID
	}

	readyCPUCfg := func(t *testing.T, reader podmanexecutor.CgroupCPUReader) *podmanexecutor.CPUEnforcementConfig {
		t.Helper()
		monCtx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return &podmanexecutor.CPUEnforcementConfig{
			Limit: 30 * time.Second, QuotaPeriod: 100 * time.Millisecond,
			SampleInterval: 10 * time.Millisecond, ReadTimeout: 20 * time.Millisecond,
			StopGrace: 200 * time.Millisecond, CPUQuotaCores: 0.5,
			Reader:         reader,
			CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
			ContainCgroup:  func(context.Context, string, string, string) error { return nil },
			ReadyCheck:     func(context.Context, string, string) error { return nil },
			MonitorContext: monCtx,
		}
	}

	t.Run("unready pre-Start CPU configs never dispatch /start through Worker", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cfg  func(*testing.T) *podmanexecutor.CPUEnforcementConfig
		}{
			{"nil CPUEnforcement", func(*testing.T) *podmanexecutor.CPUEnforcementConfig { return nil }},
			{"nil ContainCgroup", func(t *testing.T) *podmanexecutor.CPUEnforcementConfig {
				c := readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) { return 10_000, nil }))
				c.ContainCgroup = nil
				return c
			}},
			{"nil ReadyCheck", func(t *testing.T) *podmanexecutor.CPUEnforcementConfig {
				c := readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) { return 10_000, nil }))
				c.ReadyCheck = nil
				return c
			}},
			{"nil MonitorContext", func(t *testing.T) *podmanexecutor.CPUEnforcementConfig {
				c := readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) { return 10_000, nil }))
				c.MonitorContext = nil
				return c
			}},
			{"failing ReadyCheck", func(t *testing.T) *podmanexecutor.CPUEnforcementConfig {
				c := readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) { return 10_000, nil }))
				c.ReadyCheck = func(context.Context, string, string) error { return errors.New("cgroup v2 absent") }
				return c
			}},
			{"canceled MonitorContext", func(t *testing.T) *podmanexecutor.CPUEnforcementConfig {
				c := readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) { return 10_000, nil }))
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				c.MonitorContext = ctx
				return c
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tr := newAppPathFakeTransport(pin.ImageDigest)
				now := time.Now()
				worker, jStore, _, _, _, jobID := buildAppStack(t, func() time.Time { return now }, tr, func() *podmanexecutor.CPUEnforcementConfig {
					return tc.cfg(t)
				}, nil)
				claim, err := worker.ClaimNext(t.Context())
				if err != nil {
					t.Fatalf("ClaimNext: %v", err)
				}
				if active, lerr := worker.Launch(t.Context(), claim); lerr == nil && active != nil {
					_ = worker.Supervise(t.Context(), active)
				}
				jStore.mu.Lock()
				st := jStore.jobs[jobID].State
				jStore.mu.Unlock()
				if st == job.Succeeded {
					t.Fatalf("job state = %s, want refusal when %s", st, tc.name)
				}
				if tr.countEvents("podman.start:") != 0 {
					t.Fatalf("Worker dispatched /start despite %s: events=%v", tc.name, tr.copyEvents())
				}
			})
		}
	})

	t.Run("lost Start response via Worker keeps attempt UNKNOWN and blocks retry until valid proof; active CPU monitor stops via CAS", func(t *testing.T) {
		// Subcase A: lost Start where daemon did NOT start (stays created, unproved NoEffect) -> retry blocked on Reap.
		var nowMu sync.Mutex
		now := time.Now()
		nowFn := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}
		trA := newAppPathFakeTransport(pin.ImageDigest)
		trA.dropStartBeforeRun = true
		workerA, jStoreA, attStoreA, _, _, jobIDA := buildAppStack(t, nowFn, trA, func() *podmanexecutor.CPUEnforcementConfig {
			return readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) { return 0, nil }))
		}, nil)
		claimA, err := workerA.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if active, lerr := workerA.Launch(t.Context(), claimA); active != nil || lerr == nil {
			t.Fatalf("Launch on lost Start = (%v, %v), want nil/error", active, lerr)
		}
		jStoreA.mu.Lock()
		attsA := append([]outbound.Attempt(nil), jStoreA.attempts[jobIDA]...)
		proofCountA := len(jStoreA.proofs)
		jobStateA := jStoreA.jobs[jobIDA].State
		jStoreA.mu.Unlock()
		if len(attsA) != 1 || attsA[0].TerminationConfirmed || proofCountA != 0 || jobStateA != job.Running {
			t.Fatalf("after lost Start: atts=%+v proofs=%d jobState=%s, want unconfirmed/0/Running", attsA, proofCountA, jobStateA)
		}
		// Coordinator journal stays UNKNOWN; CanAdmitRetry rejects retry.
		ceRecA, okA, _ := attStoreA.Get(t.Context(), attsA[0].ID)
		if !okA || ceRecA.State != containerexecutor.StateUnknown || containerexecutor.CanAdmitRetry(ceRecA) == nil {
			t.Fatalf("Coordinator record = (%+v, ok=%v), want StateUnknown with retry refused", ceRecA, okA)
		}
		// Expire lease and run Reap without StartSettlementProbe: MUST remain UNKNOWN and NOT requeue retry.
		nowMu.Lock()
		now = now.Add(2 * job.DefaultTiming().LeaseTTL)
		nowMu.Unlock()
		_ = workerA.Reap(t.Context())
		if nextClaim, cerr := workerA.ClaimNext(t.Context()); cerr == nil || nextClaim != nil {
			t.Fatalf("ClaimNext admitted retry on unproved UNKNOWN Start: (%+v, %v)", nextClaim, cerr)
		}

		// Subcase B1: lost Start where daemon is RUNNING and StartProbe is absent -> Reap + Reconcile MUST keep UNKNOWN and block retry; CPU monitor stays ACTIVE without bypassing CAS.
		var nowB1Mu sync.Mutex
		nowB1 := time.Now()
		nowB1Fn := func() time.Time {
			nowB1Mu.Lock()
			defer nowB1Mu.Unlock()
			return nowB1
		}
		trB1 := newAppPathFakeTransport(pin.ImageDigest)
		trB1.blockWaitUntilStop = true
		trB1.dropStartAfterRun = true
		var exceedB1 atomic.Bool
		var onStopCallsB1 atomic.Int32
		var coordB1 *containerexecutor.Coordinator
		var workerB1 *appjob.Worker
		var jStoreB1 *memJobStore
		var attStoreB1 *memAttemptStore
		var jobIDB1 string
		workerB1, jStoreB1, attStoreB1, _, coordB1, jobIDB1 = buildAppStack(t, nowB1Fn, trB1, func() *podmanexecutor.CPUEnforcementConfig {
			c := readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) {
				if exceedB1.Load() {
					return 200_000, nil
				}
				return 10_000, nil
			}))
			c.Limit = 80 * time.Millisecond
			c.OnStop = func(ctx context.Context, own containerexecutor.OwnershipBinding, id, _ string) error {
				onStopCallsB1.Add(1)
				_, serr := coordB1.StopAndCleanup(ctx, containerexecutor.StopRequest{
					OperationID: "app-mon-b1-" + own.AttemptID, Ownership: own, InstanceID: id,
				})
				return serr
			}
			return c
		}, nil)
		claimB1, err := workerB1.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if active, lerr := workerB1.Launch(t.Context(), claimB1); active != nil || lerr == nil {
			t.Fatalf("Launch on lost Start (B1) = (%v, %v), want nil/error", active, lerr)
		}
		jStoreB1.mu.Lock()
		attIDB1 := jStoreB1.attempts[jobIDB1][0].ID
		jStoreB1.mu.Unlock()
		recB1Pre, _, _ := attStoreB1.Get(t.Context(), attIDB1)
		if recB1Pre.State != containerexecutor.StateUnknown {
			t.Fatalf("B1 state = %s, want UNKNOWN", recB1Pre.State)
		}
		nowB1Mu.Lock()
		nowB1 = nowB1.Add(2 * job.DefaultTiming().LeaseTTL)
		nowB1Mu.Unlock()
		_ = workerB1.Reap(t.Context())
		if rOutB1, _ := coordB1.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: recB1Pre.Ownership}); rOutB1.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("B1 state-only Reconcile = %+v, want OutcomeUnknown", rOutB1)
		}
		if nextB1, cerrB1 := workerB1.ClaimNext(t.Context()); cerrB1 == nil || nextB1 != nil {
			t.Fatalf("ClaimNext admitted retry on state-only RUNNING without StartProbe: (%+v, %v)", nextB1, cerrB1)
		}
		exceedB1.Store(true)
		dlB1 := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(dlB1) && onStopCallsB1.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if onStopCallsB1.Load() == 0 {
			t.Fatal("B1 lost Start disarmed CPU monitor while UNKNOWN")
		}
		if trB1.countEvents("podman.stop:") != 0 {
			t.Fatalf("B1 bypassed UNKNOWN CAS fence and stopped container: events=%v", trB1.copyEvents())
		}

		// Subcase B2: lost Start where backend DID start container AND bound StartProbe confirms settlement -> pre-armed CPU monitor remains ACTIVE and stops via Coordinator CAS.
		trB := newAppPathFakeTransport(pin.ImageDigest)
		trB.blockWaitUntilStop = true
		trB.dropStartAfterRun = true
		var exceed atomic.Bool
		var attStoreRef *memAttemptStore
		var jobIDBRef *string
		var jStoreBRef *memJobStore
		probeB := appFakeStartProbe{fn: func(ctx context.Context, id, opID string) (podmanexecutor.StartSettlement, error) {
			jStoreBRef.mu.Lock()
			attID := jStoreBRef.attempts[*jobIDBRef][0].ID
			jStoreBRef.mu.Unlock()
			rec, ok, _ := attStoreRef.Get(ctx, attID)
			if !ok || id != rec.InstanceID || opID != rec.LastOperationID {
				return podmanexecutor.StartSettlement{}, errors.New("mismatch")
			}
			trB.mu.Lock()
			started := trB.states[id] == "running" || trB.states[id] == "exited"
			trB.mu.Unlock()
			if !started {
				return podmanexecutor.StartSettlement{}, errors.New("not started")
			}
			return podmanexecutor.StartSettlement{
				Confirmed: true, OperationID: opID, InstanceID: id, Ownership: rec.Ownership, NoEffect: false,
			}, nil
		}}
		workerB, jStoreB, attStoreB, evSinkB, _, jobIDB := buildAppStack(t, func() time.Time { return now }, trB, func() *podmanexecutor.CPUEnforcementConfig {
			c := readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) {
				if exceed.Load() {
					return 200_000, nil
				}
				return 10_000, nil
			}))
			c.Limit = 100 * time.Millisecond
			return c
		}, probeB)
		attStoreRef = attStoreB
		jStoreBRef = jStoreB
		jobIDBRef = &jobIDB
		claimB, err := workerB.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if active, lerr := workerB.Launch(t.Context(), claimB); active != nil || lerr == nil {
			t.Fatalf("Launch on lost Start = (%v, %v), want nil/error", active, lerr)
		}
		jStoreB.mu.Lock()
		attIDB := jStoreB.attempts[jobIDB][0].ID
		jStoreB.mu.Unlock()
		exceed.Store(true)
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			rec, ok, _ := attStoreB.Get(t.Context(), attIDB)
			if ok && rec.State == containerexecutor.StateRemoved && rec.TerminalProof && rec.EvidenceRetained {
				if trB.countEvents("podman.stop:") != 1 || trB.countEvents("podman.remove:") != 1 || len(evSinkB.items) != 1 {
					t.Fatalf("events=%v retained=%d", trB.copyEvents(), len(evSinkB.items))
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		recB, _, _ := attStoreB.Get(t.Context(), attIDB)
		t.Fatalf("active CPU monitor did not stop lost-Start container via Coordinator CAS (state=%s events=%v)", recB.State, trB.copyEvents())
	})

	t.Run("positive normal exit end-to-end through Worker retains redacted evidence, removes, and persists valid receipt", func(t *testing.T) {
		tr := newAppPathFakeTransport(pin.ImageDigest)
		tr.outputPayload = []byte("ok token=ms_tok_12345\n")
		now := time.Now()
		worker, jStore, attStore, evSink, _, jobID := buildAppStack(t, func() time.Time { return now }, tr, func() *podmanexecutor.CPUEnforcementConfig {
			return readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) { return 10_000, nil }))
		}, nil)
		claim, err := worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		active, err := worker.Launch(t.Context(), claim)
		if err != nil || active == nil {
			t.Fatalf("Launch = (%+v, %v)", active, err)
		}
		if err := worker.Supervise(t.Context(), active); err != nil {
			t.Fatalf("Supervise: %v", err)
		}
		jStore.mu.Lock()
		st := jStore.jobs[jobID].State
		att := jStore.attempts[jobID][0]
		rcpt, hasRcpt := jStore.proofs[att.ID]
		jStore.mu.Unlock()
		if st != job.Succeeded || att.State != job.AttemptSucceeded || !att.TerminationConfirmed || !hasRcpt || !rcpt.CleanupVerified {
			t.Fatalf("worker end state = (job=%s att=%+v hasRcpt=%v)", st, att, hasRcpt)
		}
		ceRec, ok, _ := attStore.Get(t.Context(), att.ID)
		if !ok || ceRec.State != containerexecutor.StateRemoved || !ceRec.TerminalProof || !ceRec.EvidenceRetained {
			t.Fatalf("Coordinator record = (%+v, ok=%v), want StateRemoved/TerminalProof/EvidenceRetained", ceRec, ok)
		}
		if len(evSink.items) != 1 || tr.countEvents("podman.remove:") != 1 {
			t.Fatalf("evidence=%d remove=%d", len(evSink.items), tr.countEvents("podman.remove:"))
		}
	})

	t.Run("lost Start without settlement freezes cgroup on CPU limit while UNKNOWN and recovers cleanly once settlement arrives", func(t *testing.T) {
		cgDir := t.TempDir()
		freezePath := filepath.Join(cgDir, "cgroup.freeze")
		if err := os.WriteFile(freezePath, []byte("0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cgDir, "cgroup.events"), []byte("populated 1\nfrozen 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tr := newAppPathFakeTransport(pin.ImageDigest)
		tr.blockWaitUntilStop = true
		tr.dropStartAfterRun = true
		var nowMu sync.Mutex
		now := time.Now()
		nowFn := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}
		var exceed atomic.Bool
		var probeSettled atomic.Bool
		var containCalls atomic.Int32
		var attStoreRef *memAttemptStore
		var jStoreRef *memJobStore
		var jobIDRef *string

		probe := appFakeStartProbe{fn: func(ctx context.Context, id, opID string) (podmanexecutor.StartSettlement, error) {
			if !probeSettled.Load() {
				return podmanexecutor.StartSettlement{}, errors.New("settlement unavailable")
			}
			jStoreRef.mu.Lock()
			attID := jStoreRef.attempts[*jobIDRef][0].ID
			jStoreRef.mu.Unlock()
			rec, ok, _ := attStoreRef.Get(ctx, attID)
			if !ok || id != rec.InstanceID || opID != rec.LastOperationID {
				return podmanexecutor.StartSettlement{}, errors.New("mismatch")
			}
			return podmanexecutor.StartSettlement{
				Confirmed: true, OperationID: opID, InstanceID: id, Ownership: rec.Ownership, NoEffect: false,
			}, nil
		}}

		worker, jStore, attStore, evSink, coord, jobID := buildAppStack(t, nowFn, tr, func() *podmanexecutor.CPUEnforcementConfig {
			c := readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) {
				if exceed.Load() {
					return 200_000, nil
				}
				return 10_000, nil
			}))
			c.Limit = 60 * time.Millisecond
			c.CgroupPath = func(string) (string, error) { return cgDir, nil }
			c.ContainCgroup = func(ctx context.Context, _ string, cgPath, _ string) error {
				err := podmanexecutor.FreezeCgroup(ctx, cgPath)
				if err == nil {
					containCalls.Add(1)
				}
				return err
			}
			return c
		}, probe)
		attStoreRef = attStore
		jStoreRef = jStore
		jobIDRef = &jobID

		claim, err := worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if active, lerr := worker.Launch(t.Context(), claim); active != nil || lerr == nil {
			t.Fatalf("Launch = (%v, %v), want nil/error", active, lerr)
		}
		jStore.mu.Lock()
		attID := jStore.attempts[jobID][0].ID
		jStore.mu.Unlock()

		// Exceed CPU limit while settlement is unavailable -> secondary FreezeCgroup containment engages and retry remains blocked across Reap.
		exceed.Store(true)
		dl := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(dl) && containCalls.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if containCalls.Load() == 0 {
			t.Fatal("ContainCgroup did not engage when CAS Stop was blocked on UNKNOWN Start")
		}
		rawFreeze, _ := os.ReadFile(freezePath)
		if strings.TrimSpace(string(rawFreeze)) != "1" {
			t.Fatalf("cgroup.freeze = %q, want \"1\"", string(rawFreeze))
		}
		if tr.countEvents("podman.stop:") != 0 {
			t.Fatalf("bypassed CAS fence on UNKNOWN Start: events=%v", tr.copyEvents())
		}
		nowMu.Lock()
		now = now.Add(2 * job.DefaultTiming().LeaseTTL)
		nowMu.Unlock()
		_ = worker.Reap(t.Context())
		if next, cerr := worker.ClaimNext(t.Context()); cerr == nil || next != nil {
			t.Fatalf("ClaimNext admitted retry while UNKNOWN + frozen: (%+v, %v)", next, cerr)
		}

		// Once settlement later becomes available, the persistent monitor completes CAS cleanup.
		probeSettled.Store(true)
		dl2 := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(dl2) {
			rec, ok, _ := attStore.Get(t.Context(), attID)
			if ok && rec.State == containerexecutor.StateRemoved && rec.TerminalProof && rec.EvidenceRetained {
				if tr.countEvents("podman.stop:") != 1 || tr.countEvents("podman.remove:") != 1 || len(evSink.items) != 1 {
					t.Fatalf("events=%v retained=%d", tr.copyEvents(), len(evSink.items))
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		rec, _, _ := attStore.Get(t.Context(), attID)
		_ = coord
		t.Fatalf("persistent monitor did not settle+remove once settlement arrived (state=%s events=%v)", rec.State, tr.copyEvents())
	})

	t.Run("post-dispatch 4xx followed by EXITED without settlement via Worker blocks retry across Reap", func(t *testing.T) {
		tr := newAppPathFakeTransport(pin.ImageDigest)
		tr.startStatus = 409
		tr.startStateAfter4xx = "exited"
		var nowMu sync.Mutex
		now := time.Now()
		nowFn := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}
		worker, jStore, attStore, _, coord, jobID := buildAppStack(t, nowFn, tr, func() *podmanexecutor.CPUEnforcementConfig {
			return readyCPUCfg(t, funcCPUReader(func(context.Context, string) (uint64, error) { return 10_000, nil }))
		}, nil)
		claim, err := worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if active, lerr := worker.Launch(t.Context(), claim); active != nil || lerr == nil {
			t.Fatalf("Launch on 409 = (%v, %v), want nil/error", active, lerr)
		}
		jStore.mu.Lock()
		attID := jStore.attempts[jobID][0].ID
		jStore.mu.Unlock()
		rec, _, _ := attStore.Get(t.Context(), attID)
		if rec.State != containerexecutor.StateUnknown {
			t.Fatalf("state after 409->EXITED without probe = %s, want UNKNOWN", rec.State)
		}
		if rOut, _ := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: rec.Ownership}); rOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Reconcile EXITED after 409 without settlement = %+v, want OutcomeUnknown", rOut)
		}
		nowMu.Lock()
		now = now.Add(2 * job.DefaultTiming().LeaseTTL)
		nowMu.Unlock()
		_ = worker.Reap(t.Context())
		if next, cerr := worker.ClaimNext(t.Context()); cerr == nil || next != nil {
			t.Fatalf("ClaimNext admitted retry on unconfirmed 4xx->EXITED: (%+v, %v)", next, cerr)
		}
	})
}
