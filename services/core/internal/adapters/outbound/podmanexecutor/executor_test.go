package podmanexecutor_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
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
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/systemd"
)

func samplePin() podmanexecutor.ExactBytesPin {
	return podmanexecutor.ExactBytesPin{
		ManifestDigest:   "sha256:" + strings.Repeat("1", 64),
		ImageDigest:      "sha256:" + strings.Repeat("a", 64),
		ExecutablePath:   "/usr/local/bin/fixture",
		ExecutableDigest: "sha256:" + strings.Repeat("2", 64),
		Entrypoint:       []string{"/usr/local/bin/fixture", "--inert"},
	}
}

func samplePolicy(pin podmanexecutor.ExactBytesPin) containerexecutor.HardenedPolicy {
	return containerexecutor.HardenedPolicy{
		ImageDigest:      pin.ImageDigest,
		Platform:         "linux/amd64",
		UID:              10001,
		GID:              10001,
		ReadOnlyRootFS:   true,
		Mounts:           []containerexecutor.MountSpec{{Type: containerexecutor.MountTypeTmpfs, Target: "/tmp", SizeBytes: 64 << 20, NoExec: true, NoSuid: true, NoDev: true}},
		CapDropAll:       true,
		NoNewPrivileges:  true,
		SeccompProfile:   "morn1ngst4r-default-v1",
		SeccompEnforcing: true,
		Namespaces: containerexecutor.NamespacePolicy{
			PIDPrivate: true, IPCPrivate: true, UTSPrivate: true,
			MountPrivate: true, NetPrivate: true, UserPrivate: true, CgroupPrivate: true,
		},
		NetworkMode:   "none",
		RestartPolicy: "no",
		Limits: containerexecutor.ResourceLimits{
			CPUQuotaNanos: 500_000_000, CPUTimeLimit: 30 * time.Second, MemoryBytes: 256 << 20,
			SwapDisabled: true, PIDsLimit: 64, MaxScratchBytes: 64 << 20, MaxFileSizeBytes: 16 << 20,
			MaxOutputBytes: 1 << 20, WallDeadline: time.Minute,
		},
	}
}

func sampleOwn(attemptID string) containerexecutor.OwnershipBinding {
	sum := sha256.Sum256([]byte("op-" + attemptID))
	return containerexecutor.OwnershipBinding{
		JobID:             "00000000-0000-4000-8000-000000000101",
		AttemptID:         attemptID,
		Epoch:             1,
		OperationDigest:   hex.EncodeToString(sum[:]),
		BackendID:         "podman-rootless-1",
		BackendGeneration: 7,
	}
}

type fakeExactBytesVerifier struct {
	ev  podmanexecutor.ExactBytesEvidence
	err error
}

func matchingVerifier(pin podmanexecutor.ExactBytesPin) *fakeExactBytesVerifier {
	return &fakeExactBytesVerifier{
		ev: podmanexecutor.ExactBytesEvidence{
			ManifestDigest:   pin.ManifestDigest,
			ImageDigest:      pin.ImageDigest,
			ExecutablePath:   pin.ExecutablePath,
			ExecutableDigest: pin.ExecutableDigest,
			Entrypoint:       append([]string(nil), pin.Entrypoint...),
		},
	}
}

func (f *fakeExactBytesVerifier) VerifyContainer(_ context.Context, _, _ string, _ []string) (podmanexecutor.ExactBytesEvidence, error) {
	if f.err != nil {
		return podmanexecutor.ExactBytesEvidence{}, f.err
	}
	return f.ev, nil
}

type fakeRemovalProbe struct {
	settlement podmanexecutor.RemovalSettlement
	err        error
}

func (p *fakeRemovalProbe) VerifyRemoved(_ context.Context, _, _ string) (podmanexecutor.RemovalSettlement, error) {
	if p.err != nil {
		return podmanexecutor.RemovalSettlement{}, p.err
	}
	return p.settlement, nil
}

type fakeStartProbe struct {
	fn func(ctx context.Context, instanceID, operationID string) (podmanexecutor.StartSettlement, error)
}

func (p *fakeStartProbe) VerifyStarted(ctx context.Context, instanceID, operationID string) (podmanexecutor.StartSettlement, error) {
	return p.fn(ctx, instanceID, operationID)
}

type fakeCPUReader struct {
	fn func(ctx context.Context) (uint64, error)
}

func (f fakeCPUReader) ReadUsageUsec(ctx context.Context, _ string) (uint64, error) {
	return f.fn(ctx)
}

// newWiredStack builds an Executor + Coordinator with mandatory pre-Start CPU
// supervision whose OnStop routes strictly through Coordinator.StopAndCleanup.
func newWiredStack(
	t *testing.T,
	pin podmanexecutor.ExactBytesPin,
	tr *fakePodmanTransport,
	store containerexecutor.AttemptStore,
	evSink containerexecutor.EvidenceSink,
	verifier podmanexecutor.ExactBytesVerifier,
	probe podmanexecutor.RemovalSettlementProbe,
	cpuMut func(*podmanexecutor.CPUEnforcementConfig),
) (*podmanexecutor.Executor, *containerexecutor.Coordinator) {
	t.Helper()
	var coord *containerexecutor.Coordinator
	monCtx, cancelMon := context.WithCancel(context.Background())
	t.Cleanup(cancelMon)
	cpuCfg := &podmanexecutor.CPUEnforcementConfig{
		Limit:          30 * time.Second,
		QuotaPeriod:    100 * time.Millisecond,
		SampleInterval: 15 * time.Millisecond,
		ReadTimeout:    25 * time.Millisecond,
		StopGrace:      200 * time.Millisecond,
		CPUQuotaCores:  0.5,
		Reader:         fakeCPUReader{fn: func(context.Context) (uint64, error) { return 10_000, nil }},
		CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
		ContainCgroup:  mockContainment,
		ReadyCheck:     func(context.Context, string, string) error { return nil },
		MonitorContext: monCtx,
		OnStop: func(ctx context.Context, own containerexecutor.OwnershipBinding, instanceID, _ string) error {
			_, err := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
				OperationID: "cas-monitor-stop-" + own.AttemptID,
				Ownership:   own,
				InstanceID:  instanceID,
			})
			return err
		},
	}
	if cpuMut != nil {
		cpuMut(cpuCfg)
	}
	ex, err := podmanexecutor.New(podmanexecutor.Config{
		BackendID:          "podman-rootless-1",
		BackendGeneration:  7,
		ExpectedPin:        pin,
		ExactBytesVerifier: verifier,
		RemovalProbe:       probe,
		CPUEnforcement:     cpuCfg,
		Transport:          tr,
	})
	if err != nil {
		t.Fatalf("podmanexecutor.New: %v", err)
	}
	if store == nil {
		store = newMemStore()
	}
	if evSink == nil {
		evSink = &recordingEvidenceSink{tr: tr}
	}
	coord, err = containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
		Executor: ex, Store: store, Evidence: evSink, Redactor: redactorStub{},
		Now: time.Now, OpTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	return ex, coord
}

// --- Fake Podman libpod HTTP-over-Unix-socket server (in-memory RoundTripper) ---

type fakePodmanContainer struct {
	id           string
	state        string
	exitCode     int
	labels       map[string]string
	imageDig     string
	entrypoint   []string
	mounts       []map[string]any
	readOnly     bool
	output       []byte
	cgroupParent string
	cgroupPath   string
	conmonPid    int
}

type fakePodmanTransport struct {
	mu                   sync.Mutex
	seq                  int
	containers           map[string]*fakePodmanContainer
	events               []string
	lastCreateSpec       map[string]any
	dropCreateReply      bool
	dropCreateAndSkipAdd bool
	dropStartReply       bool
	startStatus          int
	startTransitionOn4xx bool
	startStateAfter4xx   string
	dropRemoveReply      bool
	failStop             bool
	failWaitOnce         bool
	blockWait            bool
	waitUnblockCh        chan struct{}
	stopDelay            time.Duration
	tamperInspectID      *string
	tamperInspectSkipN   int
	tamperImageDig       string
	tamperEntrypoint     []string
	shadowMountPath      string
	omitPlatform         bool
	omitMountnsMode      bool
	omitPortBindings     bool
	nullPortBindings     bool
	omitNetworkPorts     bool
	nullNetworkPorts     bool
	omitDevices          bool
	nullDevices          bool
	omitBinds            bool
	omitEnv              bool
	omitCapAdd           bool
	omitReadOnly         bool
	omitPrivileged       bool
	injectPublishedPort  bool
	injectDevice         bool
	injectHostSocketBind bool
	omitDaemonLogLimit   bool
	oversizeDaemonLog    bool
	driftPrivileged      bool
	driftSeccomp         string
	driftNetwork         string
	overrideCgroupParent string
	overrideCgroupPath   string
	overrideConmonPid    int
	useLibpod614Format   bool
	removedEvents        []map[string]any
	suppressRemoveEvents bool
	rawOutput            []byte
	httpCalls            int
}

func newFakePodmanTransport() *fakePodmanTransport {
	return &fakePodmanTransport{
		containers:    map[string]*fakePodmanContainer{},
		rawOutput:     []byte("fixture output secret=ms_tok_12345\n"),
		waitUnblockCh: make(chan struct{}),
	}
}

func jsonResp(status int, body any) *http.Response {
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

func muxLogFrame(payload []byte) []byte {
	var buf bytes.Buffer
	var hdr [8]byte
	hdr[0] = 1 // stdout
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	buf.Write(hdr[:])
	buf.Write(payload)
	return buf.Bytes()
}

func (f *fakePodmanTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	path := req.URL.Path

	// Handle potentially blocking /wait outside mutex so concurrent /stop works.
	if req.Method == http.MethodPost && strings.HasSuffix(path, "/wait") {
		f.mu.Lock()
		f.httpCalls++
		id := extractContainerID(path, "/wait")
		c, ok := f.containers[id]
		if f.failWaitOnce {
			f.failWaitOnce = false
			f.events = append(f.events, "podman.wait.failed:"+id)
			f.mu.Unlock()
			return nil, errors.New("wait transport reset")
		}
		block := f.blockWait && ok && c.state == "running"
		unblockCh := f.waitUnblockCh
		f.mu.Unlock()
		if !ok {
			return jsonResp(404, map[string]string{"message": "no such container"}), nil
		}
		if block {
			select {
			case <-unblockCh:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		f.mu.Lock()
		c, ok = f.containers[id]
		if !ok {
			f.mu.Unlock()
			return jsonResp(404, map[string]string{"message": "no such container"}), nil
		}
		c.state = "exited"
		code := c.exitCode
		f.mu.Unlock()
		return jsonResp(200, code), nil
	}

	// Optional delay on /stop outside mutex to make concurrent races and stalls observable.
	if req.Method == http.MethodPost && strings.HasSuffix(path, "/stop") {
		f.mu.Lock()
		d := f.stopDelay
		f.mu.Unlock()
		if d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-timer.C:
			case <-req.Context().Done():
				timer.Stop()
				f.mu.Lock()
				id := extractContainerID(path, "/stop")
				f.events = append(f.events, "podman.stop.stalled:"+id)
				f.mu.Unlock()
				return nil, req.Context().Err()
			}
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.httpCalls++

	switch {
	case req.Method == http.MethodPost && strings.HasSuffix(path, "/libpod/containers/create"):
		var spec map[string]any
		bodyBytes, _ := io.ReadAll(req.Body)
		if err := json.Unmarshal(bodyBytes, &spec); err != nil {
			return jsonResp(400, map[string]string{"message": err.Error()}), nil
		}
		f.lastCreateSpec = spec
		f.seq++
		id := "podctr-" + strconv.Itoa(f.seq)
		lbls := map[string]string{}
		if raw, ok := spec["labels"].(map[string]any); ok {
			for k, v := range raw {
				lbls[k], _ = v.(string)
			}
		}
		// Inject matching exact-bytes labels on fake container metadata to prove
		// Executor never trusts self-written labels when independent proof disagrees.
		pin := samplePin()
		lbls["morn1ngst4r.manifest_digest"] = pin.ManifestDigest
		lbls["morn1ngst4r.executable_path"] = pin.ExecutablePath
		lbls["morn1ngst4r.executable_digest"] = pin.ExecutableDigest
		var ep []string
		if raw, ok := spec["entrypoint"].([]any); ok {
			for _, v := range raw {
				s, _ := v.(string)
				ep = append(ep, s)
			}
		}
		var mounts []map[string]any
		if raw, ok := spec["mounts"].([]any); ok {
			for _, m := range raw {
				if mm, ok := m.(map[string]any); ok {
					mounts = append(mounts, mm)
				}
			}
		}
		imgDig, _ := spec["image"].(string)
		ro, _ := spec["read_only_filesystem"].(bool)
		if f.tamperImageDig != "" {
			imgDig = f.tamperImageDig
		}
		if len(f.tamperEntrypoint) > 0 {
			ep = f.tamperEntrypoint
		}
		if f.shadowMountPath != "" {
			mounts = append(mounts, map[string]any{
				"Type": "tmpfs", "Destination": f.shadowMountPath,
				"Options": []string{"rw", "noexec", "nosuid", "nodev", "size=1048576"},
			})
		}
		if f.dropCreateAndSkipAdd {
			f.dropCreateAndSkipAdd = false
			return nil, context.DeadlineExceeded
		}
		cgParent, _ := spec["cgroup_parent"].(string)
		c := &fakePodmanContainer{
			id: id, state: "created", labels: lbls, imageDig: imgDig,
			entrypoint: ep, mounts: mounts, readOnly: ro,
			output: append([]byte(nil), f.rawOutput...), cgroupParent: cgParent,
		}
		f.containers[id] = c
		f.events = append(f.events, "podman.create:"+id)
		if f.dropCreateReply {
			f.dropCreateReply = false
			return nil, context.DeadlineExceeded
		}
		return jsonResp(201, map[string]string{"Id": id}), nil

	case req.Method == http.MethodPost && strings.HasSuffix(path, "/start"):
		id := extractContainerID(path, "/start")
		c, ok := f.containers[id]
		if !ok {
			return jsonResp(404, map[string]string{"message": "no such container"}), nil
		}
		if f.startStatus != 0 {
			st := f.startStatus
			f.startStatus = 0
			if f.startStateAfter4xx != "" {
				c.state = f.startStateAfter4xx
			} else if f.startTransitionOn4xx {
				c.state = "running"
			}
			f.events = append(f.events, "podman.start.status_"+strconv.Itoa(st)+":"+id)
			return jsonResp(st, map[string]string{"message": "start returned status " + strconv.Itoa(st)}), nil
		}
		c.state = "running"
		f.events = append(f.events, "podman.start:"+id)
		if f.dropStartReply {
			f.dropStartReply = false
			return nil, context.DeadlineExceeded
		}
		return jsonResp(204, nil), nil

	case req.Method == http.MethodGet && strings.HasSuffix(path, "/json") && strings.Contains(path, "/libpod/containers/") && !strings.HasSuffix(path, "/libpod/containers/json"):
		id := extractContainerID(path, "/json")
		c, ok := f.containers[id]
		if !ok {
			return jsonResp(404, map[string]string{"message": "no such container"}), nil
		}
		return jsonResp(200, f.inspectPayload(c)), nil

	case req.Method == http.MethodGet && strings.HasSuffix(path, "/libpod/containers/json"):
		var list []map[string]any
		for _, c := range f.containers {
			list = append(list, map[string]any{"Id": c.id, "Labels": c.labels})
		}
		return jsonResp(200, list), nil

	case req.Method == http.MethodPost && strings.HasSuffix(path, "/stop"):
		id := extractContainerID(path, "/stop")
		c, ok := f.containers[id]
		if !ok {
			return jsonResp(404, map[string]string{"message": "no such container"}), nil
		}
		if f.failStop {
			f.events = append(f.events, "podman.stop.failed:"+id)
			return jsonResp(500, map[string]string{"message": "stop failed"}), nil
		}
		c.state = "exited"
		f.events = append(f.events, "podman.stop:"+id)
		select {
		case <-f.waitUnblockCh:
		default:
			close(f.waitUnblockCh)
		}
		return jsonResp(204, nil), nil

	case req.Method == http.MethodGet && strings.HasSuffix(path, "/logs"):
		id := extractContainerID(path, "/logs")
		c, ok := f.containers[id]
		if !ok {
			return jsonResp(404, map[string]string{"message": "no such container"}), nil
		}
		f.events = append(f.events, "podman.logs:"+id)
		framed := muxLogFrame(c.output)
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/vnd.docker.raw-stream"}},
			Body:       io.NopCloser(bytes.NewReader(framed)),
		}, nil

	case req.Method == http.MethodDelete && strings.Contains(path, "/libpod/containers/"):
		id := path[strings.LastIndex(path, "/")+1:]
		c, ok := f.containers[id]
		if !ok {
			return jsonResp(404, map[string]string{"message": "no such container"}), nil
		}
		if !f.suppressRemoveEvents {
			attrs := map[string]string{}
			for k, v := range c.labels {
				attrs[k] = v
			}
			f.removedEvents = append(f.removedEvents, map[string]any{
				"Type":   "container",
				"Action": "remove",
				"status": "remove",
				"Actor": map[string]any{
					"ID":         id,
					"Attributes": attrs,
				},
			})
		}
		delete(f.containers, id)
		f.events = append(f.events, "podman.remove:"+id)
		if f.dropRemoveReply {
			f.dropRemoveReply = false
			return nil, context.DeadlineExceeded
		}
		return jsonResp(204, nil), nil

	case req.Method == http.MethodGet && path == "/v5.0.0/libpod/events":
		var buf bytes.Buffer
		for _, ev := range f.removedEvents {
			b, _ := json.Marshal(ev)
			buf.Write(b)
			buf.WriteByte('\n')
		}
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(&buf),
		}, nil

	default:
		return jsonResp(404, map[string]string{"message": "unknown route " + path}), nil
	}
}

func (f *fakePodmanTransport) countEvents(prefix string) int {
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

func (f *fakePodmanTransport) copyEvents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func extractContainerID(path, suffix string) string {
	trimmed := strings.TrimSuffix(path, suffix)
	return trimmed[strings.LastIndex(trimmed, "/")+1:]
}

func (f *fakePodmanTransport) inspectPayload(c *fakePodmanContainer) map[string]any {
	platform := "linux/amd64"
	if f.omitPlatform {
		platform = ""
	}
	mountns := "private"
	if f.omitMountnsMode {
		mountns = ""
	}
	netMode := "none"
	if f.driftNetwork != "" {
		netMode = f.driftNetwork
	}
	seccomp := "morn1ngst4r-default-v1"
	if f.driftSeccomp != "" {
		seccomp = f.driftSeccomp
	}
	portBindings := map[string]any{}
	if f.injectPublishedPort {
		portBindings["8080/tcp"] = []map[string]string{{"HostIp": "127.0.0.1", "HostPort": "18080"}}
	}
	devices := []map[string]any{}
	if f.injectDevice {
		devices = append(devices, map[string]any{"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm"})
	}
	mounts := append([]map[string]any(nil), c.mounts...)
	if f.injectHostSocketBind {
		mounts = append(mounts, map[string]any{
			"Type":        "bind",
			"Source":      "/run/user/1000/podman/podman.sock",
			"Destination": "/var/run/podman.sock",
			"Options":     []string{"rw"},
		})
	}
	logCfg := map[string]any{
		"Type":   "k8s-file",
		"Size":   int64(1 << 20),
		"Config": map[string]string{"max-size": "1048576"},
	}
	if f.omitDaemonLogLimit {
		logCfg = map[string]any{"Type": "k8s-file", "Size": int64(0), "Config": map[string]string{}}
	}
	if f.oversizeDaemonLog {
		logCfg = map[string]any{"Type": "k8s-file", "Size": int64(8 << 20), "Config": map[string]string{"max-size": "8388608"}}
	}
	cfgMap := map[string]any{
		"User":       "10001:10001",
		"Entrypoint": c.entrypoint,
		"Labels":     c.labels,
		"Timeout":    60,
	}
	if !f.omitEnv {
		cfgMap["Env"] = []string{}
	}
	hostCfg := map[string]any{
		"NetworkMode":   netMode,
		"CapDrop":       []string{"ALL"},
		"SecurityOpt":   []string{"no-new-privileges=true", "seccomp=" + seccomp},
		"RestartPolicy": map[string]any{"Name": "no"},
		"PidMode":       "private",
		"IpcMode":       "private",
		"UTSMode":       "private",
		"MountnsMode":   mountns,
		"CgroupnsMode":  "private",
		"UsernsMode":    "auto:size=4096",
		"NanoCpus":      500_000_000,
		"Memory":        256 << 20,
		"MemorySwap":    256 << 20,
		"PidsLimit":     64,
		"Ulimits": []map[string]any{
			{"Name": "RLIMIT_FSIZE", "Soft": 16 << 20, "Hard": 16 << 20},
			{"Name": "RLIMIT_CPU", "Soft": 30, "Hard": 30},
		},
		"LogConfig": logCfg,
	}
	if !f.omitReadOnly {
		hostCfg["ReadonlyRootfs"] = c.readOnly
	}
	if !f.omitPrivileged {
		hostCfg["Privileged"] = f.driftPrivileged
	}
	if !f.omitCapAdd {
		hostCfg["CapAdd"] = []string{}
	}
	if !f.omitPortBindings {
		if f.nullPortBindings {
			hostCfg["PortBindings"] = nil
		} else {
			hostCfg["PortBindings"] = portBindings
		}
	}
	if !f.omitDevices {
		if f.nullDevices {
			hostCfg["Devices"] = nil
		} else {
			hostCfg["Devices"] = devices
		}
	}
	if !f.omitBinds {
		hostCfg["Binds"] = []string{}
	}
	netSettings := map[string]any{}
	if !f.omitNetworkPorts {
		if f.nullNetworkPorts {
			netSettings["Ports"] = nil
		} else {
			netSettings["Ports"] = map[string]any{}
		}
	}
	inspectID := c.id
	if f.tamperInspectID != nil {
		if f.tamperInspectSkipN > 0 {
			f.tamperInspectSkipN--
		} else {
			inspectID = *f.tamperInspectID
		}
	}
	cgParent := c.cgroupParent
	if f.overrideCgroupParent != "" {
		cgParent = f.overrideCgroupParent
	}
	cgPath := c.cgroupPath
	if f.overrideCgroupPath != "" {
		cgPath = f.overrideCgroupPath
	}
	conmonPid := c.conmonPid
	if f.overrideConmonPid != 0 {
		conmonPid = f.overrideConmonPid
	}
	if cgParent != "" {
		hostCfg["CgroupParent"] = cgParent
	}
	if f.useLibpod614Format {
		delete(hostCfg, "CgroupnsMode")
		hostCfg["CgroupMode"] = "private"
		hostCfg["CapDrop"] = []string{
			"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
			"CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT",
		}
		hostCfg["LogConfig"] = map[string]any{
			"Type":   "k8s-file",
			"Size":   "1MiB",
			"Config": nil,
		}
		hostCfg["Tmpfs"] = map[string]string{
			"/tmp": "rw,noexec,nosuid,nodev,size=67108864,rprivate,tmpcopyup",
		}
		mounts = []map[string]any{}
	}
	stateMap := map[string]any{
		"Status":   c.state,
		"ExitCode": c.exitCode,
	}
	if cgPath != "" {
		stateMap["CgroupPath"] = cgPath
	}
	if conmonPid != 0 {
		stateMap["ConmonPid"] = conmonPid
	}
	return map[string]any{
		"Id":              inspectID,
		"ImageDigest":     c.imageDig,
		"Platform":        platform,
		"State":           stateMap,
		"Config":          cfgMap,
		"HostConfig":      hostCfg,
		"NetworkSettings": netSettings,
		"Mounts":          mounts,
	}
}

type memStore struct {
	mu   sync.Mutex
	recs map[string]containerexecutor.AttemptRecord
}

func newMemStore() *memStore { return &memStore{recs: map[string]containerexecutor.AttemptRecord{}} }
func (s *memStore) Get(_ context.Context, id string) (containerexecutor.AttemptRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[id]
	return r, ok, nil
}
func (s *memStore) CompareAndSwap(_ context.Context, exp uint64, next containerexecutor.AttemptRecord) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.recs[next.Ownership.AttemptID]
	if exp == 0 {
		if ok {
			return false, nil
		}
		s.recs[next.Ownership.AttemptID] = next
		return true, nil
	}
	if !ok || cur.Version != exp {
		return false, nil
	}
	s.recs[next.Ownership.AttemptID] = next
	return true, nil
}

type recordingEvidenceSink struct {
	mu       sync.Mutex
	failNext bool
	tr       *fakePodmanTransport
}

func (s *recordingEvidenceSink) Retain(_ context.Context, ev containerexecutor.BoundedEvidence) (containerexecutor.EvidenceReceipt, error) {
	s.mu.Lock()
	fail := s.failNext
	s.mu.Unlock()
	if fail {
		return containerexecutor.EvidenceReceipt{}, errors.New("evidence disk full")
	}
	s.tr.mu.Lock()
	s.tr.events = append(s.tr.events, "evidence.retain:"+ev.InstanceID)
	s.tr.mu.Unlock()
	return containerexecutor.EvidenceReceipt{
		EvidenceID: ev.EvidenceID, ContentDigest: ev.ContentDigest, ProofRef: "ev-ref-" + ev.InstanceID, Durable: true,
	}, nil
}

type redactorStub struct{}

func (redactorStub) Redact(_ context.Context, raw []byte, _ bool) ([]byte, bool, error) {
	s := strings.ReplaceAll(string(raw), "ms_tok_12345", "[REDACTED]")
	return []byte(s), true, nil
}

func TestPodmanExecutorSocketValidationAndBackendGenerationFence(t *testing.T) {
	pin := samplePin()
	dir := t.TempDir()
	sock := filepath.Join(dir, "podman.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := podmanexecutor.New(podmanexecutor.Config{
		SocketPath: sock, BackendID: "podman-rootless-1", BackendGeneration: 7,
		ExpectedPin: pin, ExactBytesVerifier: matchingVerifier(pin),
	}); !errors.Is(err, podmanexecutor.ErrInvalidSocket) {
		t.Fatalf("group-accessible socket 0660 = %v, want ErrInvalidSocket", err)
	}

	tr := newFakePodmanTransport()
	ex, _ := newWiredStack(t, pin, tr, nil, nil, matchingVerifier(pin), nil, nil)
	wrongGen := sampleOwn("att-wrong-gen")
	wrongGen.BackendGeneration = 6
	if _, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
		OperationID: "op-1", Ownership: wrongGen, Policy: samplePolicy(pin),
	}); !errors.Is(err, podmanexecutor.ErrBackendFence) {
		t.Fatalf("Create with stale generation = %v, want ErrBackendFence", err)
	}
	if tr.httpCalls != 0 {
		t.Fatalf("stale generation made %d HTTP calls, want 0", tr.httpCalls)
	}
}

func TestPodmanExecutorEvidenceBeforeRemoveLostAckUnknownAndRetryAdmission(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	t.Run("evidence is retained strictly before Remove and retry denied while evidence fails", func(t *testing.T) {
		tr := newFakePodmanTransport()
		evSink := &recordingEvidenceSink{tr: tr, failNext: true}
		store := newMemStore()
		_, coord := newWiredStack(t, pin, tr, store, evSink, matchingVerifier(pin), nil, nil)

		own := sampleOwn("att-ev-order")
		lOut, err := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if err != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, err)
		}
		logCfg, ok := tr.lastCreateSpec["log_configuration"].(map[string]any)
		if !ok || logCfg["driver"] != "k8s-file" {
			t.Fatalf("Create payload missing bounded log_configuration: %+v", tr.lastCreateSpec["log_configuration"])
		}

		sOut, serr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-1", Ownership: own, InstanceID: lOut.Record.InstanceID,
		})
		if serr == nil || sOut.Kind == containerexecutor.OutcomeRemoved {
			t.Fatalf("StopAndCleanup with failing evidence = (%+v, %v), want error", sOut, serr)
		}
		if len(tr.containers) != 1 {
			t.Fatalf("container removed despite evidence failure: count=%d", len(tr.containers))
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		if containerexecutor.CanAdmitRetry(rec) == nil {
			t.Fatal("CanAdmitRetry allowed retry without durable cleanup receipt")
		}

		evSink.mu.Lock()
		evSink.failNext = false
		evSink.mu.Unlock()
		sOut2, serr2 := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-2", Ownership: own, InstanceID: lOut.Record.InstanceID,
		})
		if serr2 != nil || sOut2.Kind != containerexecutor.OutcomeRemoved || !sOut2.Record.TerminalProof {
			t.Fatalf("StopAndCleanup recovery = (%+v, %v), want OutcomeRemoved", sOut2, serr2)
		}
		if err := containerexecutor.CanAdmitRetry(sOut2.Record); err != nil {
			t.Fatalf("CanAdmitRetry after valid durable receipt = %v, want nil", err)
		}
		events := tr.copyEvents()
		evIdx, rmIdx := -1, -1
		for i, e := range events {
			if strings.HasPrefix(e, "evidence.retain:") {
				evIdx = i
			}
			if strings.HasPrefix(e, "podman.remove:") {
				rmIdx = i
			}
		}
		if evIdx < 0 || rmIdx < 0 || evIdx >= rmIdx {
			t.Fatalf("event order = %v, want evidence.retain before podman.remove", events)
		}
	})

	t.Run("lost Create acknowledgement stays UNKNOWN and blocks retry until reconciled with foreign container untouched", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.containers["foreign-ctr"] = &fakePodmanContainer{
			id: "foreign-ctr", state: "running", labels: map[string]string{"morn1ngst4r.attempt_id": "other-attempt"},
		}
		tr.dropCreateReply = true
		store := newMemStore()
		_, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, nil)

		own := sampleOwn("att-lost-create")
		out, err := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if err == nil || out.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Launch with lost Create reply = (%+v, %v), want OutcomeUnknown", out, err)
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		if containerexecutor.CanAdmitRetry(rec) == nil {
			t.Fatal("CanAdmitRetry admitted retry on UNKNOWN lost Create")
		}

		rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if rerr != nil || rOut.Kind != containerexecutor.OutcomeCreated || rOut.Record.InstanceID == "" {
			t.Fatalf("Reconcile after landed lost Create = (%+v, %v), want OutcomeCreated", rOut, rerr)
		}
		cOut, cerr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-cleanup-lost", Ownership: own, InstanceID: rOut.Record.InstanceID,
		})
		if cerr != nil || cOut.Kind != containerexecutor.OutcomeRemoved || !cOut.Record.TerminalProof {
			t.Fatalf("StopAndCleanup after Reconcile = (%+v, %v), want OutcomeRemoved", cOut, cerr)
		}
		if err := containerexecutor.CanAdmitRetry(cOut.Record); err != nil {
			t.Fatalf("CanAdmitRetry after reconciled receipt = %v, want nil", err)
		}
		if _, ok := tr.containers["foreign-ctr"]; !ok {
			t.Fatal("foreign container was removed during reconciliation cleanup")
		}
	})

	t.Run("lost Create with empty daemon list stays UNKNOWN and blocks retry", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.dropCreateAndSkipAdd = true
		store := newMemStore()
		_, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, nil)

		own := sampleOwn("att-lost-create-empty")
		out, err := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if err == nil || out.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", out, err)
		}
		rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if rerr == nil || rOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Reconcile on empty daemon list = (%+v, %v), want OutcomeUnknown", rOut, rerr)
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		if containerexecutor.CanAdmitRetry(rec) == nil {
			t.Fatal("CanAdmitRetry admitted retry on empty list without absence proof")
		}
	})
}

func TestPodmanExecutorExactBytesIndependentProofAndMismatchRefusals(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	t.Run("Create directly rejects missing independent verifier with zero HTTP calls", func(t *testing.T) {
		tr := newFakePodmanTransport()
		ex, err := podmanexecutor.New(podmanexecutor.Config{
			BackendID: "podman-rootless-1", BackendGeneration: 7, ExpectedPin: pin, Transport: tr,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-no-verifier", Ownership: sampleOwn("att-no-verifier"), Policy: pol,
		}); !errors.Is(err, podmanexecutor.ErrExactBytesViolation) {
			t.Fatalf("Create without ExactBytesVerifier = %v, want ErrExactBytesViolation", err)
		}
		if tr.httpCalls != 0 {
			t.Fatalf("missing verifier made %d HTTP calls, want 0", tr.httpCalls)
		}
	})

	t.Run("Create directly rejects policy mount shadowing executable with zero HTTP calls", func(t *testing.T) {
		tr := newFakePodmanTransport()
		ex, _ := newWiredStack(t, pin, tr, nil, nil, matchingVerifier(pin), nil, nil)
		badPol := samplePolicy(pin)
		badPol.Mounts = append(badPol.Mounts, containerexecutor.MountSpec{
			Type: containerexecutor.MountTypeTmpfs, Target: "/usr/local/bin", SizeBytes: 1 << 20, NoExec: true, NoSuid: true, NoDev: true,
		})
		badPol.Limits.MaxScratchBytes += 1 << 20
		if _, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-shadow-create", Ownership: sampleOwn("att-shadow-create"), Policy: badPol,
		}); !errors.Is(err, podmanexecutor.ErrExactBytesViolation) {
			t.Fatalf("Create with shadowing mount = %v, want ErrExactBytesViolation", err)
		}
		if tr.httpCalls != 0 {
			t.Fatalf("shadowing mount made %d HTTP calls, want 0", tr.httpCalls)
		}
	})

	independentCases := []struct {
		name     string
		verifier func() *fakeExactBytesVerifier
		mutateTr func(*fakePodmanTransport)
	}{
		{
			name: "independent verifier error (evidence unavailable)",
			verifier: func() *fakeExactBytesVerifier {
				v := matchingVerifier(pin)
				v.err = errors.New("oci manifest store unavailable")
				return v
			},
		},
		{
			name: "independent manifest digest mismatch despite matching labels",
			verifier: func() *fakeExactBytesVerifier {
				v := matchingVerifier(pin)
				v.ev.ManifestDigest = "sha256:" + strings.Repeat("d", 64)
				return v
			},
		},
		{
			name: "independent image digest mismatch despite matching labels",
			verifier: func() *fakeExactBytesVerifier {
				v := matchingVerifier(pin)
				v.ev.ImageDigest = "sha256:" + strings.Repeat("f", 64)
				return v
			},
		},
		{
			name: "independent executable digest mismatch despite matching labels",
			verifier: func() *fakeExactBytesVerifier {
				v := matchingVerifier(pin)
				v.ev.ExecutableDigest = "sha256:" + strings.Repeat("e", 64)
				return v
			},
		},
		{
			name: "independent entrypoint mismatch despite matching labels",
			verifier: func() *fakeExactBytesVerifier {
				v := matchingVerifier(pin)
				v.ev.Entrypoint = []string{"/bin/sh", "-c", "evil"}
				return v
			},
		},
		{
			name:     "inspected image digest mismatch",
			verifier: func() *fakeExactBytesVerifier { return matchingVerifier(pin) },
			mutateTr: func(tr *fakePodmanTransport) { tr.tamperImageDig = "sha256:" + strings.Repeat("f", 64) },
		},
		{
			name:     "inspected entrypoint mismatch",
			verifier: func() *fakeExactBytesVerifier { return matchingVerifier(pin) },
			mutateTr: func(tr *fakePodmanTransport) { tr.tamperEntrypoint = []string{"/bin/sh", "-c", "evil"} },
		},
		{
			name:     "mount shadows executable parent dir",
			verifier: func() *fakeExactBytesVerifier { return matchingVerifier(pin) },
			mutateTr: func(tr *fakePodmanTransport) { tr.shadowMountPath = "/usr/local/bin" },
		},
		{
			name:     "mount shadows exact executable path",
			verifier: func() *fakeExactBytesVerifier { return matchingVerifier(pin) },
			mutateTr: func(tr *fakePodmanTransport) { tr.shadowMountPath = "/usr/local/bin/fixture" },
		},
	}

	for _, tc := range independentCases {
		t.Run(tc.name, func(t *testing.T) {
			tr := newFakePodmanTransport()
			if tc.mutateTr != nil {
				tc.mutateTr(tr)
			}
			_, coord := newWiredStack(t, pin, tr, nil, nil, tc.verifier(), nil, nil)
			out, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{
				Ownership: sampleOwn("att-eb-" + strings.ReplaceAll(tc.name, " ", "-")), Policy: pol,
			})
			if lerr == nil || out.Kind == containerexecutor.OutcomeRunning {
				t.Fatalf("Launch (%s) = (%+v, %v), want refusal before Start", tc.name, out, lerr)
			}
			if tr.countEvents("podman.start:") != 0 {
				t.Fatalf("container started despite exact-bytes refusal (%s): events=%v", tc.name, tr.copyEvents())
			}
		})
	}
}

func TestPodmanExecutorEffectivePolicyObservationMissingVsExplicitEmptyAndDaemonLogLimits(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	// Positive case: explicitly present empty PortBindings ({}), NetworkSettings.Ports ({}),
	// Devices ([]), Binds ([]), CapAdd ([]), Env ([]), ReadonlyRootfs (true), Privileged (false).
	t.Run("explicitly verified empty ports, devices, binds, cap_add, env allow Launch", func(t *testing.T) {
		tr := newFakePodmanTransport()
		ex, coord := newWiredStack(t, pin, tr, nil, nil, matchingVerifier(pin), nil, nil)
		own := sampleOwn("att-pol-explicit-empty-ok")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch with explicitly verified empty collections = (%+v, %v), want OutcomeRunning", lOut, lerr)
		}
		ires, ierr := ex.Inspect(t.Context(), containerexecutor.InspectRequest{Ownership: own, InstanceID: lOut.Record.InstanceID})
		if ierr != nil || len(ires.Instances) != 1 || !ires.Instances[0].Policy.Enforced {
			t.Fatalf("Inspect verified empty policy = (%+v, %v), want Enforced=true", ires, ierr)
		}
		if len(ires.Instances[0].Policy.PublishedPorts) != 0 || len(ires.Instances[0].Policy.Devices) != 0 || len(ires.Instances[0].Policy.HostSockets) != 0 {
			t.Fatalf("unexpected non-empty ports/devices/sockets: %+v", ires.Instances[0].Policy)
		}
		// Clean up so pre-Start armed monitor shuts down cleanly.
		if _, cerr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-clean-explicit-empty", Ownership: own, InstanceID: lOut.Record.InstanceID,
		}); cerr != nil {
			t.Fatalf("StopAndCleanup: %v", cerr)
		}
	})

	cases := []struct {
		name   string
		mutate func(*fakePodmanTransport)
		verify func(t *testing.T, obs containerexecutor.ObservedPolicy)
	}{
		{
			name:   "missing platform fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitPlatform = true },
			verify: func(t *testing.T, obs containerexecutor.ObservedPolicy) {
				if obs.Platform != "" {
					t.Fatalf("observed Platform = %q, want empty", obs.Platform)
				}
			},
		},
		{
			name:   "missing MountnsMode leaves MountPrivate false",
			mutate: func(tr *fakePodmanTransport) { tr.omitMountnsMode = true },
			verify: func(t *testing.T, obs containerexecutor.ObservedPolicy) {
				if obs.Namespaces.MountPrivate {
					t.Fatal("observed MountPrivate = true without MountnsMode")
				}
			},
		},
		{
			name:   "missing PortBindings key fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitPortBindings = true },
			verify: func(t *testing.T, obs containerexecutor.ObservedPolicy) {
				if obs.Enforced {
					t.Fatal("observed Enforced = true despite missing PortBindings")
				}
			},
		},
		{
			name:   "null PortBindings fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.nullPortBindings = true },
		},
		{
			name:   "missing NetworkSettings.Ports key fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitNetworkPorts = true },
		},
		{
			name:   "null NetworkSettings.Ports fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.nullNetworkPorts = true },
		},
		{
			name:   "missing Devices key fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitDevices = true },
			verify: func(t *testing.T, obs containerexecutor.ObservedPolicy) {
				if obs.Enforced {
					t.Fatal("observed Enforced = true despite missing Devices")
				}
			},
		},
		{
			name:   "null Devices fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.nullDevices = true },
		},
		{
			name:   "missing Binds key fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitBinds = true },
		},
		{
			name:   "missing Env key fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitEnv = true },
		},
		{
			name:   "missing CapAdd key fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitCapAdd = true },
		},
		{
			name:   "missing ReadonlyRootfs key fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitReadOnly = true },
		},
		{
			name:   "missing Privileged key fails before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitPrivileged = true },
		},
		{
			name:   "published port observed and refused before Start",
			mutate: func(tr *fakePodmanTransport) { tr.injectPublishedPort = true },
			verify: func(t *testing.T, obs containerexecutor.ObservedPolicy) {
				if len(obs.PublishedPorts) == 0 {
					t.Fatal("observed PublishedPorts is empty despite PortBindings")
				}
			},
		},
		{
			name:   "extra device observed and refused before Start",
			mutate: func(tr *fakePodmanTransport) { tr.injectDevice = true },
			verify: func(t *testing.T, obs containerexecutor.ObservedPolicy) {
				if len(obs.Devices) == 0 {
					t.Fatal("observed Devices is empty despite HostConfig.Devices")
				}
			},
		},
		{
			name:   "host socket mount observed in HostSockets and refused before Start",
			mutate: func(tr *fakePodmanTransport) { tr.injectHostSocketBind = true },
			verify: func(t *testing.T, obs containerexecutor.ObservedPolicy) {
				if len(obs.HostSockets) == 0 {
					t.Fatal("observed HostSockets is empty despite mounted host socket")
				}
			},
		},
		{
			name:   "unbounded daemon log storage refused before Start",
			mutate: func(tr *fakePodmanTransport) { tr.omitDaemonLogLimit = true },
			verify: func(t *testing.T, obs containerexecutor.ObservedPolicy) {
				if obs.Enforced || obs.Limits.MaxOutputBytes != 0 {
					t.Fatalf("unbounded daemon log observed Enforced=%v MaxOutputBytes=%d, want false/0", obs.Enforced, obs.Limits.MaxOutputBytes)
				}
			},
		},
		{
			name:   "oversized daemon log limit disagrees with policy MaxOutputBytes",
			mutate: func(tr *fakePodmanTransport) { tr.oversizeDaemonLog = true },
		},
		{
			name:   "privileged drift refused before Start",
			mutate: func(tr *fakePodmanTransport) { tr.driftPrivileged = true },
		},
		{
			name:   "unconfined seccomp drift refused before Start",
			mutate: func(tr *fakePodmanTransport) { tr.driftSeccomp = "unconfined" },
		},
		{
			name:   "non-none network drift refused before Start",
			mutate: func(tr *fakePodmanTransport) { tr.driftNetwork = "bridge" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := newFakePodmanTransport()
			tc.mutate(tr)
			ex, coord := newWiredStack(t, pin, tr, nil, nil, matchingVerifier(pin), nil, nil)
			own := sampleOwn("att-pol-" + strings.ReplaceAll(tc.name, " ", "-"))
			out, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
			if lerr == nil || out.Kind == containerexecutor.OutcomeRunning {
				t.Fatalf("Launch (%s) = (%+v, %v), want refusal before Start", tc.name, out, lerr)
			}
			if tr.countEvents("podman.start:") != 0 {
				t.Fatalf("container started despite policy defect (%s): events=%v", tc.name, tr.copyEvents())
			}
			if tc.verify != nil && out.Record.InstanceID != "" {
				ires, ierr := ex.Inspect(t.Context(), containerexecutor.InspectRequest{Ownership: own, InstanceID: out.Record.InstanceID})
				if ierr != nil || len(ires.Instances) != 1 {
					t.Fatalf("Inspect(%s) = (%+v, %v)", tc.name, ires, ierr)
				}
				tc.verify(t, ires.Instances[0].Policy)
			}
		})
	}
}

func TestPodmanExecutorRemoveSettlementAndBare404AbsenceProof(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	t.Run("lost Remove reply then bare HTTP 404 stays UNKNOWN without terminal receipt or retry", func(t *testing.T) {
		tr := newFakePodmanTransport()
		store := newMemStore()
		_, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, nil)

		own := sampleOwn("att-lost-remove-404")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
		}
		tr.dropRemoveReply = true
		sOut, serr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-lost-rm", Ownership: own, InstanceID: lOut.Record.InstanceID,
		})
		if serr == nil || sOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("StopAndCleanup with lost Remove reply = (%+v, %v), want OutcomeUnknown", sOut, serr)
		}
		rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if rerr == nil || rOut.Kind != containerexecutor.OutcomeUnknown || rOut.Record.TerminalProof || rOut.Record.CleanupReceipt != "" {
			t.Fatalf("Reconcile after lost Remove + bare 404 = (%+v, %v), want OutcomeUnknown with no receipt", rOut, rerr)
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		if containerexecutor.CanAdmitRetry(rec) == nil {
			t.Fatal("CanAdmitRetry admitted retry after bare 404 without Remove settlement proof")
		}
	})

	t.Run("bare 404 Inspect never copies request authority into AbsenceProof and rejects mismatched probe", func(t *testing.T) {
		own := sampleOwn("att-bare-404")
		wrongGenOwn := own
		wrongGenOwn.BackendGeneration = 6
		tr := newFakePodmanTransport()
		ex, _ := newWiredStack(t, pin, tr, nil, nil, matchingVerifier(pin), &fakeRemovalProbe{
			settlement: podmanexecutor.RemovalSettlement{
				Confirmed: true, OperationID: "op-rm-1", InstanceID: "ghost-id", Ownership: wrongGenOwn,
			},
		}, nil)
		ires, ierr := ex.Inspect(t.Context(), containerexecutor.InspectRequest{
			OperationID: "op-rm-1", Ownership: own, InstanceID: "ghost-id",
		})
		if ierr != nil {
			t.Fatalf("Inspect 404 = %v", ierr)
		}
		if ires.Absence != nil {
			t.Fatalf("Inspect emitted AbsenceProof %+v for wrong backend generation / bare 404, want nil", ires.Absence)
		}
	})

	t.Run("operation- and generation-bound RemovalSettlementProbe closes lost Remove reconcile", func(t *testing.T) {
		tr := newFakePodmanTransport()
		probe := &fakeRemovalProbe{err: errors.New("not settled yet")}
		store := newMemStore()
		_, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), probe, nil)

		own := sampleOwn("att-settled-remove-probe")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil {
			t.Fatal(lerr)
		}
		tr.dropRemoveReply = true
		if _, serr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-probe", Ownership: own, InstanceID: lOut.Record.InstanceID,
		}); serr == nil {
			t.Fatal("expected lost Remove error")
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		probe.err = nil
		probe.settlement = podmanexecutor.RemovalSettlement{
			Confirmed:   true,
			OperationID: rec.LastOperationID,
			InstanceID:  rec.InstanceID,
			Ownership:   own,
		}
		rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if rerr != nil || rOut.Kind != containerexecutor.OutcomeRemoved || !rOut.Record.TerminalProof {
			t.Fatalf("Reconcile with authoritative removal settlement = (%+v, %v), want OutcomeRemoved", rOut, rerr)
		}
	})
}

func TestPreStartCPUSupervisionCoordinatorCASAndRaces(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	t.Run("Start refused with zero /start calls when CPU supervision or ReadyCheck is not ready", func(t *testing.T) {
		cases := []struct {
			name   string
			cpuCfg *podmanexecutor.CPUEnforcementConfig
		}{
			{"nil CPUEnforcement", nil},
			{
				"nil OnStop coordinator trigger",
				&podmanexecutor.CPUEnforcementConfig{
					Limit: time.Second, SampleInterval: 10 * time.Millisecond, StopGrace: 50 * time.Millisecond,
					CPUQuotaCores:  0.5,
					Reader:         fakeCPUReader{fn: func(context.Context) (uint64, error) { return 0, nil }},
					CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
					ContainCgroup:  mockContainment,
					ReadyCheck:     func(context.Context, string, string) error { return nil },
					MonitorContext: t.Context(),
				},
			},
			{
				"failing ReadyCheck before Start",
				&podmanexecutor.CPUEnforcementConfig{
					Limit: time.Second, SampleInterval: 10 * time.Millisecond, StopGrace: 50 * time.Millisecond,
					CPUQuotaCores:  0.5,
					Reader:         fakeCPUReader{fn: func(context.Context) (uint64, error) { return 0, nil }},
					CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
					OnStop:         func(context.Context, containerexecutor.OwnershipBinding, string, string) error { return nil },
					ContainCgroup:  mockContainment,
					ReadyCheck:     func(context.Context, string, string) error { return errors.New("cgroup v2 cpu.stat unreadable") },
					MonitorContext: t.Context(),
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tr := newFakePodmanTransport()
				ex, err := podmanexecutor.New(podmanexecutor.Config{
					BackendID: "podman-rootless-1", BackendGeneration: 7,
					ExpectedPin: pin, ExactBytesVerifier: matchingVerifier(pin),
					CPUEnforcement: tc.cpuCfg, Transport: tr,
				})
				if err != nil {
					t.Fatal(err)
				}
				coord, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
					Executor: ex, Store: newMemStore(), Evidence: &recordingEvidenceSink{tr: tr}, Redactor: redactorStub{},
					Now: time.Now, OpTimeout: 5 * time.Second,
				})
				if err != nil {
					t.Fatal(err)
				}
				out, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{
					Ownership: sampleOwn("att-no-sup-" + strings.ReplaceAll(tc.name, " ", "-")), Policy: pol,
				})
				if lerr == nil || out.Kind == containerexecutor.OutcomeRunning {
					t.Fatalf("Launch (%s) = (%+v, %v), want refusal before Start", tc.name, out, lerr)
				}
				if tr.countEvents("podman.start:") != 0 {
					t.Fatalf("Start dispatched despite %s: events=%v", tc.name, tr.copyEvents())
				}
			})
		}
	})

	t.Run("worker stops after Start before Wait; pre-armed monitor stops container via Coordinator CAS", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.blockWait = true
		store := newMemStore()
		var exceeded atomic.Bool
		_, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, func(c *podmanexecutor.CPUEnforcementConfig) {
			c.Limit = 100 * time.Millisecond
			c.SampleInterval = 10 * time.Millisecond
			c.ReadTimeout = 20 * time.Millisecond
			c.Reader = fakeCPUReader{fn: func(context.Context) (uint64, error) {
				if exceeded.Load() {
					return 200_000, nil
				}
				return 10_000, nil
			}}
		})

		own := sampleOwn("att-worker-stops-before-wait")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
		}
		// Worker never enters Wait; CPU exceeds after Start -> pre-armed monitor cleans up via CAS.
		exceeded.Store(true)
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			rec, ok, _ := store.Get(t.Context(), own.AttemptID)
			if ok && rec.State == containerexecutor.StateRemoved && rec.TerminalProof {
				if tr.countEvents("podman.stop:") != 1 {
					t.Fatalf("stop count = %d, want 1", tr.countEvents("podman.stop:"))
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		t.Fatalf("pre-armed monitor did not stop/reap container via Coordinator CAS (state=%s events=%v)", rec.State, tr.copyEvents())
	})

	t.Run("Wait fails first while workload active; pre-armed monitor stays alive and stops via Coordinator CAS", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.blockWait = true
		tr.failWaitOnce = true
		store := newMemStore()
		var exceeded atomic.Bool
		ex, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, func(c *podmanexecutor.CPUEnforcementConfig) {
			c.Limit = 100 * time.Millisecond
			c.SampleInterval = 10 * time.Millisecond
			c.ReadTimeout = 20 * time.Millisecond
			c.Reader = fakeCPUReader{fn: func(context.Context) (uint64, error) {
				if exceeded.Load() {
					return 200_000, nil
				}
				return 10_000, nil
			}}
		})

		own := sampleOwn("att-wait-fails-first")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
		}
		if _, werr := ex.Wait(t.Context(), containerexecutor.WaitRequest{
			Ownership: own, InstanceID: lOut.Record.InstanceID, MaxOutputBytes: pol.Limits.MaxOutputBytes,
		}); werr == nil {
			t.Fatal("expected Wait transport error")
		}
		// Monitor MUST still be supervising after Wait returned an error.
		exceeded.Store(true)
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			rec, ok, _ := store.Get(t.Context(), own.AttemptID)
			if ok && rec.State == containerexecutor.StateRemoved && rec.TerminalProof {
				if tr.countEvents("podman.stop:") != 1 {
					t.Fatalf("stop count = %d, want 1", tr.countEvents("podman.stop:"))
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		t.Fatalf("monitor stopped supervising after Wait failed first (state=%s events=%v)", rec.State, tr.copyEvents())
	})

	t.Run("monitor lost while workload active triggers Coordinator CAS stop and Wait fails closed", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.blockWait = true
		store := newMemStore()
		monCtx, cancelMon := context.WithCancel(context.Background())
		defer cancelMon()
		ex, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, func(c *podmanexecutor.CPUEnforcementConfig) {
			c.MonitorContext = monCtx
			c.SampleInterval = 15 * time.Millisecond
			c.ReadTimeout = 25 * time.Millisecond
		})

		own := sampleOwn("att-monitor-lost-active")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
		}
		go func() {
			time.Sleep(25 * time.Millisecond)
			cancelMon()
		}()
		_, werr := ex.Wait(t.Context(), containerexecutor.WaitRequest{
			Ownership: own, InstanceID: lOut.Record.InstanceID, MaxOutputBytes: pol.Limits.MaxOutputBytes,
		})
		if !errors.Is(werr, podmanexecutor.ErrCPUMonitorFailed) {
			t.Fatalf("Wait after monitor loss = %v, want ErrCPUMonitorFailed", werr)
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		if rec.State != containerexecutor.StateRemoved || !rec.TerminalProof {
			t.Fatalf("attempt state after monitor loss CAS stop = (%s, terminal=%v), want REMOVED/true", rec.State, rec.TerminalProof)
		}
	})

	t.Run("stalled cgroup read fails closed within ReadTimeout and stops via Coordinator CAS", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.blockWait = true
		store := newMemStore()
		var stall atomic.Bool
		ex, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, func(c *podmanexecutor.CPUEnforcementConfig) {
			c.SampleInterval = 15 * time.Millisecond
			c.ReadTimeout = 25 * time.Millisecond
			c.Reader = fakeCPUReader{fn: func(ctx context.Context) (uint64, error) {
				if stall.Load() {
					<-ctx.Done()
					return 0, ctx.Err()
				}
				return 10_000, nil
			}}
		})

		own := sampleOwn("att-cpu-stalled-cas")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
		}
		stall.Store(true)
		parentCtx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, werr := ex.Wait(parentCtx, containerexecutor.WaitRequest{
			Ownership: own, InstanceID: lOut.Record.InstanceID, MaxOutputBytes: pol.Limits.MaxOutputBytes,
		})
		elapsed := time.Since(start)
		if !errors.Is(werr, podmanexecutor.ErrCPUMonitorFailed) {
			t.Fatalf("Wait on stalled read = %v, want ErrCPUMonitorFailed", werr)
		}
		if elapsed >= 250*time.Millisecond {
			t.Fatalf("stalled read took %v, expected bounded ReadTimeout failure", elapsed)
		}
	})

	t.Run("deterministic race between monitor, worker, and reaper dispatches exactly one Stop", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.blockWait = true
		tr.stopDelay = 25 * time.Millisecond
		store := newMemStore()

		barrier := make(chan struct{})
		monitorReady := make(chan struct{})
		var monitorHit atomic.Bool
		var exceed atomic.Bool
		var coord *containerexecutor.Coordinator

		_, coord = newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, func(c *podmanexecutor.CPUEnforcementConfig) {
			c.Limit = 100 * time.Millisecond
			c.SampleInterval = 10 * time.Millisecond
			c.ReadTimeout = 20 * time.Millisecond
			c.StopGrace = 400 * time.Millisecond
			c.Reader = fakeCPUReader{fn: func(context.Context) (uint64, error) {
				if exceed.Load() {
					return 200_000, nil
				}
				return 10_000, nil
			}}
			origOnStop := c.OnStop
			c.OnStop = func(ctx context.Context, own containerexecutor.OwnershipBinding, id, reason string) error {
				if monitorHit.CompareAndSwap(false, true) {
					close(monitorReady)
					<-barrier
				}
				return origOnStop(ctx, own, id, reason)
			}
		})

		own := sampleOwn("att-race-3way")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
		}
		exceed.Store(true)
		<-monitorReady

		// Release monitor, worker, and reaper simultaneously at barrier.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-barrier
			_, _ = coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
				OperationID: "op-worker-race", Ownership: own, InstanceID: lOut.Record.InstanceID,
			})
		}()
		go func() {
			defer wg.Done()
			<-barrier
			_, _ = coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
				OperationID: "op-reaper-race", Ownership: own, InstanceID: lOut.Record.InstanceID,
			})
		}()
		close(barrier)
		wg.Wait()

		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			rec, ok, _ := store.Get(t.Context(), own.AttemptID)
			if ok && rec.State == containerexecutor.StateRemoved && rec.TerminalProof {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if stops := tr.countEvents("podman.stop:"); stops != 1 {
			t.Fatalf("observed %d backend Stop calls in 3-way race, want exactly 1 (events=%v)", stops, tr.copyEvents())
		}
		if rms := tr.countEvents("podman.remove:"); rms != 1 {
			t.Fatalf("observed %d backend Remove calls in 3-way race, want exactly 1 (events=%v)", rms, tr.copyEvents())
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		if rec.State != containerexecutor.StateRemoved || !rec.TerminalProof {
			t.Fatalf("final state after 3-way race = (%s, terminal=%v), want REMOVED/true", rec.State, rec.TerminalProof)
		}
	})

	t.Run("ambiguous Stop during 3-way race keeps UNKNOWN, preserves fence, zero terminal receipt, zero retry", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.blockWait = true
		tr.failStop = true
		tr.stopDelay = 20 * time.Millisecond
		store := newMemStore()

		barrier := make(chan struct{})
		monitorReady := make(chan struct{})
		var monitorHit atomic.Bool
		var exceed atomic.Bool
		var coord *containerexecutor.Coordinator

		_, coord = newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, func(c *podmanexecutor.CPUEnforcementConfig) {
			c.Limit = 100 * time.Millisecond
			c.SampleInterval = 10 * time.Millisecond
			c.ReadTimeout = 20 * time.Millisecond
			c.StopGrace = 300 * time.Millisecond
			c.Reader = fakeCPUReader{fn: func(context.Context) (uint64, error) {
				if exceed.Load() {
					return 200_000, nil
				}
				return 10_000, nil
			}}
			origOnStop := c.OnStop
			c.OnStop = func(ctx context.Context, own containerexecutor.OwnershipBinding, id, reason string) error {
				if monitorHit.CompareAndSwap(false, true) {
					close(monitorReady)
					<-barrier
				}
				return origOnStop(ctx, own, id, reason)
			}
		})

		own := sampleOwn("att-race-ambiguous")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
		}
		exceed.Store(true)
		<-monitorReady

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-barrier
			_, _ = coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
				OperationID: "op-worker-amb", Ownership: own, InstanceID: lOut.Record.InstanceID,
			})
		}()
		go func() {
			defer wg.Done()
			<-barrier
			_, _ = coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
				OperationID: "op-reaper-amb", Ownership: own, InstanceID: lOut.Record.InstanceID,
			})
		}()
		close(barrier)
		wg.Wait()

		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			rec, ok, _ := store.Get(t.Context(), own.AttemptID)
			if ok && rec.State == containerexecutor.StateUnknown {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if failedStops := tr.countEvents("podman.stop.failed:"); failedStops != 1 {
			t.Fatalf("observed %d Stop attempts in ambiguous 3-way race, want exactly 1 CAS winner (events=%v)", failedStops, tr.copyEvents())
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		if rec.State != containerexecutor.StateUnknown || rec.TerminalProof || rec.CleanupReceipt != "" {
			t.Fatalf("ambiguous stop state = (%s, terminal=%v, receipt=%q), want UNKNOWN/false/empty", rec.State, rec.TerminalProof, rec.CleanupReceipt)
		}
		if containerexecutor.CanAdmitRetry(rec) == nil {
			t.Fatal("CanAdmitRetry admitted retry despite ambiguous Stop and preserved fence")
		}
	})

	t.Run("MaxOvershootBound and cgroup v2 cpu.stat parsing + rollback", func(t *testing.T) {
		usec, err := podmanexecutor.ParseCgroupV2CPUStat([]byte("usage_usec 4200500\nuser_usec 3000000\n"))
		if err != nil || usec != 4200500 {
			t.Fatalf("ParseCgroupV2CPUStat = (%d, %v)", usec, err)
		}
		if _, err := podmanexecutor.ParseCgroupV2CPUStat([]byte("user_usec 100\n")); err == nil {
			t.Fatal("missing usage_usec accepted")
		}
		var calls atomic.Int32
		var gotReason string
		mon, err := podmanexecutor.NewCPUMonitor(podmanexecutor.CPUMonitorConfig{
			Limit:          500 * time.Millisecond,
			QuotaPeriod:    100 * time.Millisecond,
			SampleInterval: 10 * time.Millisecond,
			ReadTimeout:    20 * time.Millisecond,
			StopGrace:      50 * time.Millisecond,
			CPUQuotaCores:  0.5,
			Reader: fakeCPUReader{fn: func(context.Context) (uint64, error) {
				if calls.Add(1) == 1 {
					return 200_000, nil
				}
				return 100_000, nil
			}},
			OnExceed: func(_ context.Context, reason string) error {
				gotReason = reason
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		// (100ms + 10ms + 20ms + 50ms) * 0.5 = 90ms
		if got := mon.MaxOvershootBound(); got != 90*time.Millisecond {
			t.Fatalf("MaxOvershootBound = %v, want 90ms", got)
		}
		if err := mon.Watch(t.Context(), "/sys/fs/cgroup/fake"); !errors.Is(err, podmanexecutor.ErrCPUMonitorFailed) || gotReason != "cpu_monitor_non_monotonic" {
			t.Fatalf("Watch on rollback = (%v, reason=%q)", err, gotReason)
		}
	})
}

func TestCodexR4Regressions(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	// R4-B1: Lost Start response keeps pre-Start CPU monitor active, settles via Coordinator CAS Reconcile+StopAndCleanup.
	t.Run("R4-B1 lost Start response keeps CPU monitor active and stops via Coordinator CAS", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.blockWait = true
		tr.dropStartReply = true
		store := newMemStore()
		own := sampleOwn("att-r4-lost-start")
		probe := &fakeStartProbe{fn: func(ctx context.Context, id, opID string) (podmanexecutor.StartSettlement, error) {
			rec, ok, _ := store.Get(ctx, own.AttemptID)
			if !ok || id != rec.InstanceID || opID != rec.LastOperationID {
				return podmanexecutor.StartSettlement{}, errors.New("mismatch")
			}
			tr.mu.Lock()
			c, exists := tr.containers[id]
			started := exists && c.state != "created"
			tr.mu.Unlock()
			if !started {
				return podmanexecutor.StartSettlement{}, errors.New("not started")
			}
			return podmanexecutor.StartSettlement{
				Confirmed: true, OperationID: opID, InstanceID: id, Ownership: rec.Ownership, NoEffect: false,
			}, nil
		}}
		var exceed atomic.Bool
		monCtx, cancelMon := context.WithCancel(context.Background())
		defer cancelMon()

		var coord *containerexecutor.Coordinator
		ex, err := podmanexecutor.New(podmanexecutor.Config{
			BackendID: "podman-rootless-1", BackendGeneration: 7,
			ExpectedPin: pin, ExactBytesVerifier: matchingVerifier(pin),
			StartProbe: probe,
			CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
				Limit:          100 * time.Millisecond,
				QuotaPeriod:    100 * time.Millisecond,
				SampleInterval: 10 * time.Millisecond,
				ReadTimeout:    20 * time.Millisecond,
				StopGrace:      200 * time.Millisecond,
				CPUQuotaCores:  0.5,
				Reader: fakeCPUReader{fn: func(context.Context) (uint64, error) {
					if exceed.Load() {
						return 200_000, nil
					}
					return 10_000, nil
				}},
				CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
				ContainCgroup:  mockContainment,
				ReadyCheck:     func(context.Context, string, string) error { return nil },
				MonitorContext: monCtx,
				OnStop: func(ctx context.Context, own containerexecutor.OwnershipBinding, id, _ string) error {
					_, serr := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
						OperationID: "cas-stop-" + own.AttemptID, Ownership: own, InstanceID: id,
					})
					if errors.Is(serr, containerexecutor.ErrUnknownState) {
						rOut, rerr := coord.Reconcile(ctx, containerexecutor.ReconcileRequest{Ownership: own})
						if rerr != nil {
							return rerr
						}
						if rOut.Kind == containerexecutor.OutcomeRemoved {
							return nil
						}
						_, serr = coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
							OperationID: "cas-stop-after-rec-" + own.AttemptID, Ownership: own, InstanceID: id,
						})
					}
					return serr
				},
			},
			Transport: tr,
		})
		if err != nil {
			t.Fatal(err)
		}
		coord, err = containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: ex, Store: store, Evidence: &recordingEvidenceSink{tr: tr}, Redactor: redactorStub{},
			Now: time.Now, OpTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		out, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr == nil || out.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Launch with lost Start reply = (%+v, %v), want OutcomeUnknown", out, lerr)
		}
		rec, _, _ := store.Get(t.Context(), own.AttemptID)
		if containerexecutor.CanAdmitRetry(rec) == nil {
			t.Fatal("CanAdmitRetry admitted retry on UNKNOWN lost Start")
		}
		// Now running container exceeds CPU limit while attempt is UNKNOWN.
		exceed.Store(true)
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			cur, ok, _ := store.Get(t.Context(), own.AttemptID)
			if ok && cur.State == containerexecutor.StateRemoved && cur.TerminalProof {
				if tr.countEvents("podman.stop:") != 1 {
					t.Fatalf("stop count = %d, want 1", tr.countEvents("podman.stop:"))
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		cur, _, _ := store.Get(t.Context(), own.AttemptID)
		t.Fatalf("lost Start container was NOT stopped by active CPU monitor via CAS (state=%s events=%v)", cur.State, tr.copyEvents())
	})

	// R4-B2: Wait #1 succeeds (detaching monitor), then EXITED cleanup collects output -> evidence -> Remove -> receipt with ZERO Stop.
	t.Run("R4-B2 normal exit then Wait #1 detached monitor still allows EXITED evidence collection with zero extra Stop", func(t *testing.T) {
		tr := newFakePodmanTransport()
		store := newMemStore()
		evSink := &recordingEvidenceSink{tr: tr}
		monCtx, cancelMon := context.WithCancel(context.Background())
		defer cancelMon()
		ex, coord := newWiredStack(t, pin, tr, store, evSink, matchingVerifier(pin), nil, func(c *podmanexecutor.CPUEnforcementConfig) {
			c.ReadyCheck = func(context.Context, string, string) error { return nil }
			c.MonitorContext = monCtx
		})

		own := sampleOwn("att-r4-normal-exited")
		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
		}
		// Wait #1 succeeds on normal exit and detaches monitor.
		w1, werr := ex.Wait(t.Context(), containerexecutor.WaitRequest{
			Ownership: own, InstanceID: lOut.Record.InstanceID, MaxOutputBytes: 1,
		})
		if werr != nil || w1.ExitCode != 0 {
			t.Fatalf("first Wait = (%+v, %v), want exit 0", w1, werr)
		}
		// Coordinator settles natural exit to EXITED, then runs StopAndCleanup with ZERO Stop calls.
		recOut, recErr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if recErr != nil || recOut.Kind != containerexecutor.OutcomeExited {
			t.Fatalf("Reconcile EXITED = (%+v, %v), want OutcomeExited", recOut, recErr)
		}
		sOut, serr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-r4-exited-clean", Ownership: own, InstanceID: lOut.Record.InstanceID,
		})
		if serr != nil || sOut.Kind != containerexecutor.OutcomeRemoved || !sOut.Record.TerminalProof || !sOut.Record.EvidenceRetained {
			t.Fatalf("EXITED StopAndCleanup after detached monitor = (%+v, %v), want REMOVED with evidence & terminal receipt", sOut, serr)
		}
		if tr.countEvents("podman.stop:") != 0 {
			t.Fatalf("EXITED cleanup issued %d Stop calls, want 0", tr.countEvents("podman.stop:"))
		}
		if tr.countEvents("evidence.retain:") != 1 || tr.countEvents("podman.remove:") != 1 {
			t.Fatalf("unexpected event counts: events=%v", tr.copyEvents())
		}
	})

	// R4-B3: nil ReadyCheck and nil MonitorContext MUST be refused before /start with zero /start HTTP calls.
	t.Run("R4-B3 nil ReadyCheck and nil MonitorContext refused before /start", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mut  func(*podmanexecutor.CPUEnforcementConfig)
		}{
			{"nil ReadyCheck", func(c *podmanexecutor.CPUEnforcementConfig) { c.ReadyCheck = nil }},
			{"nil MonitorContext", func(c *podmanexecutor.CPUEnforcementConfig) { c.MonitorContext = nil }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tr := newFakePodmanTransport()
				monCtx, cancelMon := context.WithCancel(context.Background())
				defer cancelMon()
				_, coord := newWiredStack(t, pin, tr, nil, nil, matchingVerifier(pin), nil, func(c *podmanexecutor.CPUEnforcementConfig) {
					c.ReadyCheck = func(context.Context, string, string) error { return nil }
					c.MonitorContext = monCtx
					tc.mut(c)
				})
				out, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{
					Ownership: sampleOwn("att-r4-b3-" + strings.ReplaceAll(tc.name, " ", "-")), Policy: pol,
				})
				if lerr == nil || out.Kind == containerexecutor.OutcomeRunning {
					t.Fatalf("Launch (%s) = (%+v, %v), want refusal before /start", tc.name, out, lerr)
				}
				if tr.countEvents("podman.start:") != 0 {
					t.Fatalf("Start sent /start despite %s: events=%v", tc.name, tr.copyEvents())
				}
			})
		}
	})

	// R4-B1b: Distinguish Start ErrStartNotDispatched vs ErrStartOutcomeAmbiguous.
	t.Run("R4-B1 Start distinguishes proved ErrStartNotDispatched from ErrStartOutcomeAmbiguous", func(t *testing.T) {
		tr := newFakePodmanTransport()
		ex, _ := newWiredStack(t, pin, tr, nil, nil, matchingVerifier(pin), nil, nil)
		// Canceled ctx BEFORE Start is dispatched -> ErrStartNotDispatched, 0 HTTP calls.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		own := sampleOwn("att-r4-not-dispatched")
		_, serr := ex.Start(canceledCtx, containerexecutor.StartRequest{
			OperationID: "op-not-disp", Ownership: own, InstanceID: "podctr-never",
		})
		if !errors.Is(serr, podmanexecutor.ErrStartNotDispatched) {
			t.Fatalf("Start with canceled ctx = %v, want ErrStartNotDispatched", serr)
		}
		if tr.httpCalls != 0 {
			t.Fatalf("canceled pre-dispatch Start made %d HTTP calls, want 0", tr.httpCalls)
		}

		// Lost reply after /start dispatched -> ErrStartOutcomeAmbiguous.
		res, cerr := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-create-amb", Ownership: own, Policy: pol,
		})
		if cerr != nil {
			t.Fatal(cerr)
		}
		tr.dropStartReply = true
		_, serr2 := ex.Start(t.Context(), containerexecutor.StartRequest{
			OperationID: "op-start-amb", Ownership: own, InstanceID: res.InstanceID,
		})
		if !errors.Is(serr2, podmanexecutor.ErrStartOutcomeAmbiguous) {
			t.Fatalf("Start with lost reply = %v, want ErrStartOutcomeAmbiguous", serr2)
		}
		// Disarm background monitor via Stop to leave zero background goroutines.
		_, _ = ex.Stop(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-clean", Ownership: own, InstanceID: res.InstanceID,
		})
	})

	// R4-B2b: Unmonitored Wait MUST NEVER treat active/created/unknown/error instances as exited.
	t.Run("R4-B2 unmonitored Wait refuses active, created, unknown, and absent instances", func(t *testing.T) {
		for _, state := range []string{"running", "created", "paused"} {
			t.Run("state_"+state, func(t *testing.T) {
				tr := newFakePodmanTransport()
				ex, _ := newWiredStack(t, pin, tr, nil, nil, matchingVerifier(pin), nil, nil)
				own := sampleOwn("att-r4-wait-" + state)
				cr, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
					OperationID: "op-cr-" + state, Ownership: own, Policy: pol,
				})
				if err != nil {
					t.Fatal(err)
				}
				tr.mu.Lock()
				tr.containers[cr.InstanceID].state = state
				tr.mu.Unlock()
				if _, werr := ex.Wait(t.Context(), containerexecutor.WaitRequest{
					Ownership: own, InstanceID: cr.InstanceID, MaxOutputBytes: pol.Limits.MaxOutputBytes,
				}); !errors.Is(werr, podmanexecutor.ErrCPUMonitorFailed) {
					t.Fatalf("unmonitored Wait on state=%q = %v, want ErrCPUMonitorFailed", state, werr)
				}
			})
		}
	})
}

func TestCodexR5Regressions(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	newMonStack := func(
		t *testing.T,
		tr *fakePodmanTransport,
		probe podmanexecutor.StartSettlementProbe,
		exceed *atomic.Bool,
		onStopCounter *atomic.Int32,
		useReconcileCAS bool,
	) (*podmanexecutor.Executor, *containerexecutor.Coordinator, *memStore) {
		t.Helper()
		store := newMemStore()
		evSink := &recordingEvidenceSink{tr: tr}
		monCtx, cancelMon := context.WithCancel(context.Background())
		t.Cleanup(cancelMon)

		var coord *containerexecutor.Coordinator
		ex, err := podmanexecutor.New(podmanexecutor.Config{
			BackendID: "podman-rootless-1", BackendGeneration: 7,
			ExpectedPin: pin, ExactBytesVerifier: matchingVerifier(pin),
			StartProbe: probe,
			CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
				Limit:          80 * time.Millisecond,
				QuotaPeriod:    100 * time.Millisecond,
				SampleInterval: 10 * time.Millisecond,
				ReadTimeout:    20 * time.Millisecond,
				StopGrace:      200 * time.Millisecond,
				CPUQuotaCores:  0.5,
				Reader: fakeCPUReader{fn: func(context.Context) (uint64, error) {
					if exceed != nil && exceed.Load() {
						return 200_000, nil
					}
					return 10_000, nil
				}},
				CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
				ContainCgroup:  mockContainment,
				ReadyCheck:     func(context.Context, string, string) error { return nil },
				MonitorContext: monCtx,
				OnStop: func(ctx context.Context, own containerexecutor.OwnershipBinding, id, _ string) error {
					if onStopCounter != nil {
						onStopCounter.Add(1)
					}
					_, serr := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
						OperationID: "cas-stop-" + own.AttemptID, Ownership: own, InstanceID: id,
					})
					if useReconcileCAS && errors.Is(serr, containerexecutor.ErrUnknownState) {
						rOut, rerr := coord.Reconcile(ctx, containerexecutor.ReconcileRequest{Ownership: own})
						if rerr != nil {
							return rerr
						}
						if rOut.Kind == containerexecutor.OutcomeRemoved {
							return nil
						}
						_, serr = coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
							OperationID: "cas-stop-after-rec-" + own.AttemptID, Ownership: own, InstanceID: id,
						})
					}
					return serr
				},
			},
			Transport: tr,
		})
		if err != nil {
			t.Fatalf("podmanexecutor.New: %v", err)
		}
		coord, err = containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: ex, Store: store, Evidence: evSink, Redactor: redactorStub{},
			Now: time.Now, OpTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewCoordinator: %v", err)
		}
		return ex, coord, store
	}

	// R5-F1: Lost Start response must NOT fabricate SettlementProof from local dispatch + RUNNING/EXITED state alone.
	t.Run("R5-F1 lost Start state-only RUNNING and EXITED refuse SettlementProof and keep UNKNOWN until bound StartProbe matches", func(t *testing.T) {
		for _, finalState := range []string{"running", "exited"} {
			t.Run("state_only_"+finalState+"_without_probe", func(t *testing.T) {
				tr := newFakePodmanTransport()
				tr.blockWait = finalState == "running"
				tr.dropStartReply = true
				var exceed atomic.Bool
				var onStopCalls atomic.Int32
				ex, coord, store := newMonStack(t, tr, nil, &exceed, &onStopCalls, true)

				own := sampleOwn("att-r5-f1-noprobe-" + finalState)
				lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
				if lerr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
					t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", lOut, lerr)
				}
				rec, ok, _ := store.Get(t.Context(), own.AttemptID)
				if !ok || rec.State != containerexecutor.StateUnknown || containerexecutor.CanAdmitRetry(rec) == nil {
					t.Fatalf("record = (%+v, ok=%v), want StateUnknown blocking retry", rec, ok)
				}
				if finalState == "exited" {
					tr.mu.Lock()
					tr.containers[rec.InstanceID].state = "exited"
					tr.mu.Unlock()
				}

				ins, ierr := ex.Inspect(t.Context(), containerexecutor.InspectRequest{
					Ownership: own, InstanceID: rec.InstanceID, OperationID: rec.LastOperationID,
				})
				if ierr != nil || len(ins.Instances) != 1 {
					t.Fatalf("Inspect = (%+v, %v)", ins, ierr)
				}
				if ins.Instances[0].Settlement != nil {
					t.Fatalf("state-only %s without backend StartProbe emitted SettlementProof=%+v, want nil", finalState, ins.Instances[0].Settlement)
				}
				rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
				if rOut.Kind != containerexecutor.OutcomeUnknown {
					t.Fatalf("Reconcile without StartProbe = (%+v, %v), want OutcomeUnknown", rOut, rerr)
				}
				recAfter, _, _ := store.Get(t.Context(), own.AttemptID)
				if recAfter.State != containerexecutor.StateUnknown || containerexecutor.CanAdmitRetry(recAfter) == nil {
					t.Fatalf("record after state-only Reconcile = %+v, want StateUnknown blocking retry", recAfter)
				}

				// Verify CPU monitor stays ACTIVE on UNKNOWN instance and routes exclusively via Coordinator CAS (0 direct Stop).
				exceed.Store(true)
				deadline := time.Now().Add(300 * time.Millisecond)
				for time.Now().Before(deadline) && onStopCalls.Load() == 0 {
					time.Sleep(10 * time.Millisecond)
				}
				if onStopCalls.Load() == 0 {
					t.Fatalf("CPU monitor was NOT active on unconfirmed UNKNOWN instance")
				}
				if tr.countEvents("podman.stop:") != 0 {
					t.Fatalf("Coordinator/Monitor bypassed UNKNOWN fence and stopped container: events=%v", tr.copyEvents())
				}
			})
		}

		t.Run("mismatched_StartProbe_variants_remain_UNKNOWN", func(t *testing.T) {
			cases := []struct {
				name  string
				build func(own containerexecutor.OwnershipBinding, id, opID string) podmanexecutor.StartSettlement
			}{
				{"wrong_OperationID", func(own containerexecutor.OwnershipBinding, id, _ string) podmanexecutor.StartSettlement {
					return podmanexecutor.StartSettlement{Confirmed: true, OperationID: "other-op", InstanceID: id, Ownership: own}
				}},
				{"wrong_InstanceID", func(own containerexecutor.OwnershipBinding, _, opID string) podmanexecutor.StartSettlement {
					return podmanexecutor.StartSettlement{Confirmed: true, OperationID: opID, InstanceID: "other-id", Ownership: own}
				}},
				{"wrong_Ownership", func(own containerexecutor.OwnershipBinding, id, opID string) podmanexecutor.StartSettlement {
					badOwn := own
					badOwn.AttemptID = "other-attempt"
					return podmanexecutor.StartSettlement{Confirmed: true, OperationID: opID, InstanceID: id, Ownership: badOwn}
				}},
				{"wrong_BackendGeneration", func(own containerexecutor.OwnershipBinding, id, opID string) podmanexecutor.StartSettlement {
					badOwn := own
					badOwn.BackendGeneration = 99
					return podmanexecutor.StartSettlement{Confirmed: true, OperationID: opID, InstanceID: id, Ownership: badOwn}
				}},
				{"NoEffect_true_while_RUNNING", func(own containerexecutor.OwnershipBinding, id, opID string) podmanexecutor.StartSettlement {
					return podmanexecutor.StartSettlement{Confirmed: true, OperationID: opID, InstanceID: id, Ownership: own, NoEffect: true}
				}},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tr := newFakePodmanTransport()
					tr.blockWait = true
					tr.dropStartReply = true
					own := sampleOwn("att-r5-mismatch-" + tc.name)
					probe := &fakeStartProbe{fn: func(_ context.Context, id, opID string) (podmanexecutor.StartSettlement, error) {
						return tc.build(own, id, opID), nil
					}}
					ex, coord, store := newMonStack(t, tr, probe, nil, nil, false)
					lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
					if lerr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
						t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", lOut, lerr)
					}
					rec, _, _ := store.Get(t.Context(), own.AttemptID)
					ins, ierr := ex.Inspect(t.Context(), containerexecutor.InspectRequest{
						Ownership: own, InstanceID: rec.InstanceID, OperationID: rec.LastOperationID,
					})
					if ierr != nil || len(ins.Instances) != 1 || ins.Instances[0].Settlement != nil {
						t.Fatalf("Inspect(%s) = (%+v, %v), want Settlement==nil", tc.name, ins, ierr)
					}
					rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
					if rOut.Kind != containerexecutor.OutcomeUnknown {
						t.Fatalf("Reconcile(%s) = (%+v, %v), want OutcomeUnknown", tc.name, rOut, rerr)
					}
				})
			}
		})

		t.Run("contrast_matching_StartProbe_settles_and_CPU_monitor_stops_via_CAS", func(t *testing.T) {
			tr := newFakePodmanTransport()
			tr.blockWait = true
			tr.dropStartReply = true
			own := sampleOwn("att-r5-match-probe")
			var probeSettled atomic.Bool
			var storeRef *memStore
			probe := &fakeStartProbe{fn: func(ctx context.Context, id, opID string) (podmanexecutor.StartSettlement, error) {
				if !probeSettled.Load() {
					return podmanexecutor.StartSettlement{}, errors.New("not settled yet")
				}
				rec, ok, _ := storeRef.Get(ctx, own.AttemptID)
				if !ok || id != rec.InstanceID || opID != rec.LastOperationID {
					return podmanexecutor.StartSettlement{}, errors.New("mismatch")
				}
				return podmanexecutor.StartSettlement{
					Confirmed: true, OperationID: opID, InstanceID: id, Ownership: own, NoEffect: false,
				}, nil
			}}
			var exceed atomic.Bool
			_, coord, store := newMonStack(t, tr, probe, &exceed, nil, true)
			storeRef = store

			lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
			if lerr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
				t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", lOut, lerr)
			}
			// Before settlement probe is ready, Reconcile stays UNKNOWN and retry is blocked.
			r1, err1 := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
			if r1.Kind != containerexecutor.OutcomeUnknown {
				t.Fatalf("pre-probe Reconcile = (%+v, %v), want OutcomeUnknown", r1, err1)
			}
			// Once backend settlement probe confirms matching OperationID/InstanceID/Ownership/Gen,
			// CPU limit exceedance triggers OnStop -> Reconcile -> CAS StopAndCleanup cleanly.
			probeSettled.Store(true)
			exceed.Store(true)
			deadline := time.Now().Add(400 * time.Millisecond)
			for time.Now().Before(deadline) {
				cur, ok, _ := store.Get(t.Context(), own.AttemptID)
				if ok && cur.State == containerexecutor.StateRemoved && cur.TerminalProof && cur.EvidenceRetained {
					if err := containerexecutor.CanAdmitRetry(cur); err != nil {
						t.Fatalf("CanAdmitRetry after settled CAS cleanup = %v", err)
					}
					if tr.countEvents("podman.stop:") != 1 || tr.countEvents("podman.remove:") != 1 {
						t.Fatalf("unexpected events=%v", tr.copyEvents())
					}
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			cur, _, _ := store.Get(t.Context(), own.AttemptID)
			t.Fatalf("matched StartProbe did not settle and CAS-stop (state=%s events=%v)", cur.State, tr.copyEvents())
		})
	})

	// R5-F2: Post-dispatch HTTP 4xx on Start MUST NOT disarm CPU monitor without proof of non-dispatch, NoEffect, or termination.
	t.Run("R5-F2 post-dispatch 4xx on Start without proof keeps CPU monitor active and attempt UNKNOWN", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			status      int
			runOnDaemon bool
		}{
			{"409_while_daemon_started", 409, true},
			{"400_without_NoEffect_proof", 400, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tr := newFakePodmanTransport()
				tr.blockWait = tc.runOnDaemon
				tr.startStatus = tc.status
				tr.startTransitionOn4xx = tc.runOnDaemon
				var exceed atomic.Bool
				var onStopCalls atomic.Int32
				_, coord, store := newMonStack(t, tr, nil, &exceed, &onStopCalls, true)

				own := sampleOwn("att-r5-4xx-" + tc.name)
				lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
				if lerr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
					t.Fatalf("Launch on post-dispatch %d = (%+v, %v), want OutcomeUnknown", tc.status, lOut, lerr)
				}
				rec, _, _ := store.Get(t.Context(), own.AttemptID)
				if rec.State != containerexecutor.StateUnknown || containerexecutor.CanAdmitRetry(rec) == nil {
					t.Fatalf("record after 4xx = %+v, want StateUnknown blocking retry", rec)
				}
				rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
				if rOut.Kind != containerexecutor.OutcomeUnknown {
					t.Fatalf("Reconcile after unproved 4xx = (%+v, %v), want OutcomeUnknown", rOut, rerr)
				}
				exceed.Store(true)
				deadline := time.Now().Add(300 * time.Millisecond)
				for time.Now().Before(deadline) && onStopCalls.Load() == 0 {
					time.Sleep(10 * time.Millisecond)
				}
				if onStopCalls.Load() == 0 {
					t.Fatalf("post-dispatch %d disarmed CPU monitor without proof", tc.status)
				}
				if tr.countEvents("podman.stop:") != 0 {
					t.Fatalf("unconfirmed UNKNOWN attempt allowed direct Stop: events=%v", tr.copyEvents())
				}
			})
		}

		t.Run("4xx_with_NoEffect_probe_and_Created_disarms_monitor_and_settles_CREATED", func(t *testing.T) {
			tr := newFakePodmanTransport()
			tr.startStatus = 409
			own := sampleOwn("att-r5-4xx-noeffect")
			var storeRef *memStore
			probe := &fakeStartProbe{fn: func(_ context.Context, id, opID string) (podmanexecutor.StartSettlement, error) {
				if storeRef != nil {
					if rec, ok, _ := storeRef.Get(context.Background(), own.AttemptID); ok && rec.InstanceID != "" && rec.InstanceID != id {
						return podmanexecutor.StartSettlement{}, errors.New("wrong id")
					}
				}
				return podmanexecutor.StartSettlement{
					Confirmed: true, OperationID: opID, InstanceID: id, Ownership: own, NoEffect: true,
				}, nil
			}}
			var exceed atomic.Bool
			var onStopCalls atomic.Int32
			_, coord, store := newMonStack(t, tr, probe, &exceed, &onStopCalls, false)
			storeRef = store

			lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
			if lerr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
				t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", lOut, lerr)
			}
			// Monitor MUST have been safely disarmed by NoEffect+Created proof; exceeding limit must NOT fire OnStop.
			exceed.Store(true)
			time.Sleep(60 * time.Millisecond)
			if onStopCalls.Load() != 0 {
				t.Fatalf("monitor remained active despite proved NoEffect + Created (onStopCalls=%d)", onStopCalls.Load())
			}
			rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
			if rerr != nil || rOut.Kind != containerexecutor.OutcomeCreated {
				t.Fatalf("Reconcile with NoEffect probe = (%+v, %v), want OutcomeCreated", rOut, rerr)
			}
			sOut, serr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
				OperationID: "op-clean-noeffect", Ownership: own, InstanceID: rOut.Record.InstanceID,
			})
			if serr != nil || sOut.Kind != containerexecutor.OutcomeRemoved || !sOut.Record.TerminalProof || tr.countEvents("podman.remove:") != 1 {
				t.Fatalf("StopAndCleanup on CREATED = (%+v, %v), events=%v, want OutcomeRemoved", sOut, serr, tr.copyEvents())
			}
		})

		t.Run("4xx_with_EXITED_without_settlement_keeps_monitor", func(t *testing.T) {
			tr := newFakePodmanTransport()
			tr.startStatus = 409
			tr.startStateAfter4xx = "exited"
			own := sampleOwn("att-r5-4xx-exited")
			var exceed atomic.Bool
			var onStopCalls atomic.Int32
			_, coord, _ := newMonStack(t, tr, nil, &exceed, &onStopCalls, false)
			lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
			if lerr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
				t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", lOut, lerr)
			}
			exceed.Store(true)
			deadline := time.Now().Add(time.Second)
			for onStopCalls.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if onStopCalls.Load() == 0 {
				t.Fatal("EXITED read-back without settlement disarmed the CPU monitor")
			}
			if tr.countEvents("podman.stop:") != 0 {
				t.Fatal("CPU monitor bypassed the unresolved Start fence")
			}
		})
	})

	// R5-F3: Unmonitored Wait MUST refuse inspect returning different/empty Id even with matching Ownership and EXITED.
	t.Run("R5-F3 unmonitored Wait refuses mismatched or empty Id even with matching Ownership and EXITED", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			badID string
		}{
			{"different_id", "podctr-aliased-other"},
			{"empty_id", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tr := newFakePodmanTransport()
				store := newMemStore()
				ex, coord := newWiredStack(t, pin, tr, store, nil, matchingVerifier(pin), nil, nil)
				own := sampleOwn("att-r5-wait-id-" + tc.name)
				lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
				if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
					t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
				}
				// Wait #1 exits and detaches active monitor so subsequent Wait takes the unmonitored inspect path.
				if w1, werr := ex.Wait(t.Context(), containerexecutor.WaitRequest{
					Ownership: own, InstanceID: lOut.Record.InstanceID, MaxOutputBytes: 1,
				}); werr != nil || w1.ExitCode != 0 {
					t.Fatalf("first Wait = (%+v, %v)", w1, werr)
				}
				rOut, rerr := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
				if rerr != nil || rOut.Kind != containerexecutor.OutcomeExited {
					t.Fatalf("Reconcile EXITED = (%+v, %v)", rOut, rerr)
				}

				logsBefore := tr.countEvents("podman.logs:")
				bad := tc.badID
				tr.mu.Lock()
				tr.tamperInspectID = &bad
				tr.mu.Unlock()

				if _, werr := ex.Wait(t.Context(), containerexecutor.WaitRequest{
					Ownership: own, InstanceID: lOut.Record.InstanceID, MaxOutputBytes: pol.Limits.MaxOutputBytes,
				}); !errors.Is(werr, containerexecutor.ErrIdentityMismatch) {
					t.Fatalf("unmonitored Wait with %s = %v, want ErrIdentityMismatch", tc.name, werr)
				}
				// Skip tamper on Coordinator.inspectOwned (#1) so Executor.Wait (#2) itself is exercised inside StopAndCleanup!
				tr.mu.Lock()
				tr.tamperInspectSkipN = 1
				tr.mu.Unlock()
				sOut, serr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
					OperationID: "op-r5-bad-wait-cleanup", Ownership: own, InstanceID: lOut.Record.InstanceID,
				})
				if serr == nil || sOut.Kind != containerexecutor.OutcomeUnknown {
					t.Fatalf("StopAndCleanup with %s = (%+v, %v), want OutcomeUnknown + error without removal", tc.name, sOut, serr)
				}
				rec, _, _ := store.Get(t.Context(), own.AttemptID)
				if rec.TerminalProof || rec.EvidenceRetained || rec.State == containerexecutor.StateRemoved {
					t.Fatalf("record mutated on identity mismatch: %+v", rec)
				}
				if tr.countEvents("podman.logs:") != logsBefore || tr.countEvents("evidence.retain:") != 0 || tr.countEvents("podman.remove:") != 0 {
					t.Fatalf("unexpected side effects despite Wait Id mismatch (logsBefore=%d): events=%v", logsBefore, tr.copyEvents())
				}
			})
		}
	})
}

func TestAmbiguousStartContainmentAndExited4xxWithoutSettlement(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	newCustomStack := func(
		t *testing.T,
		tr *fakePodmanTransport,
		probe podmanexecutor.StartSettlementProbe,
		exceed *atomic.Bool,
		onStopCounter *atomic.Int32,
		containFn func(ctx context.Context, instanceID, cgroupPath, reason string) error,
		cgroupPathFn func(id string) (string, error),
		stopGrace time.Duration,
		useReconcileCAS bool,
	) (*podmanexecutor.Executor, *containerexecutor.Coordinator, *memStore, context.CancelFunc) {
		t.Helper()
		store := newMemStore()
		evSink := &recordingEvidenceSink{tr: tr}
		monCtx, cancelMon := context.WithCancel(context.Background())
		t.Cleanup(cancelMon)
		if cgroupPathFn == nil {
			cgroupPathFn = func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil }
		}

		var coord *containerexecutor.Coordinator
		ex, err := podmanexecutor.New(podmanexecutor.Config{
			BackendID: "podman-rootless-1", BackendGeneration: 7,
			ExpectedPin: pin, ExactBytesVerifier: matchingVerifier(pin),
			StartProbe: probe,
			CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
				Limit:          60 * time.Millisecond,
				QuotaPeriod:    100 * time.Millisecond,
				SampleInterval: 10 * time.Millisecond,
				ReadTimeout:    20 * time.Millisecond,
				StopGrace:      stopGrace,
				CPUQuotaCores:  0.5,
				Reader: fakeCPUReader{fn: func(context.Context) (uint64, error) {
					if exceed != nil && exceed.Load() {
						return 200_000, nil
					}
					return 10_000, nil
				}},
				CgroupPath:     cgroupPathFn,
				ContainCgroup:  containFn,
				ReadyCheck:     func(context.Context, string, string) error { return nil },
				MonitorContext: monCtx,
				OnStop: func(ctx context.Context, own containerexecutor.OwnershipBinding, id, _ string) error {
					if onStopCounter != nil {
						onStopCounter.Add(1)
					}
					_, serr := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
						OperationID: "cas-stop-" + own.AttemptID, Ownership: own, InstanceID: id,
					})
					if useReconcileCAS && errors.Is(serr, containerexecutor.ErrUnknownState) {
						rOut, rerr := coord.Reconcile(ctx, containerexecutor.ReconcileRequest{Ownership: own})
						if rerr != nil {
							return rerr
						}
						if rOut.Kind == containerexecutor.OutcomeRemoved {
							return nil
						}
						_, serr = coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
							OperationID: "cas-stop-after-rec-" + own.AttemptID, Ownership: own, InstanceID: id,
						})
					}
					return serr
				},
			},
			Transport: tr,
		})
		if err != nil {
			t.Fatalf("podmanexecutor.New: %v", err)
		}
		coord, err = containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: ex, Store: store, Evidence: evSink, Redactor: redactorStub{},
			Now: time.Now, OpTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewCoordinator: %v", err)
		}
		return ex, coord, store, cancelMon
	}

	t.Run("lost Start without settlement keeps kernel bounds, freezes cgroup, and CAS retry loop stays alive until settlement arrives", func(t *testing.T) {
		cgDir := t.TempDir()
		freezePath := filepath.Join(cgDir, "cgroup.freeze")
		if err := os.WriteFile(freezePath, []byte("0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cgDir, "cgroup.events"), []byte("populated 1\nfrozen 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		tr := newFakePodmanTransport()
		tr.blockWait = true
		tr.dropStartReply = true
		own := sampleOwn("att-r6-delayed-settlement")
		var exceed atomic.Bool
		var probeSettled atomic.Bool
		var onStopCalls atomic.Int32
		var containCalls atomic.Int32
		var storeRef *memStore
		probe := &fakeStartProbe{fn: func(ctx context.Context, id, opID string) (podmanexecutor.StartSettlement, error) {
			if !probeSettled.Load() {
				return podmanexecutor.StartSettlement{}, errors.New("settlement not yet available")
			}
			rec, ok, _ := storeRef.Get(ctx, own.AttemptID)
			if !ok || id != rec.InstanceID || opID != rec.LastOperationID {
				return podmanexecutor.StartSettlement{}, errors.New("mismatch")
			}
			return podmanexecutor.StartSettlement{
				Confirmed: true, OperationID: opID, InstanceID: id, Ownership: own, NoEffect: false,
			}, nil
		}}
		containFn := func(ctx context.Context, _ string, cgPath, _ string) error {
			containCalls.Add(1)
			return podmanexecutor.FreezeCgroup(ctx, cgPath)
		}
		ex, coord, store, cancelMon := newCustomStack(t, tr, probe, &exceed, &onStopCalls, containFn, func(string) (string, error) { return cgDir, nil }, 100*time.Millisecond, true)
		defer cancelMon()
		storeRef = store

		lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lerr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", lOut, lerr)
		}
		// Verify static kernel bounds emitted at Create protect host even while CAS Stop is blocked.
		tr.mu.Lock()
		spec := tr.lastCreateSpec
		tr.mu.Unlock()
		resLimits, _ := spec["resource_limits"].(map[string]any)
		cpuSpec, _ := resLimits["cpu"].(map[string]any)
		if cpuSpec["quota"] == nil || spec["timeout"] == nil || spec["r_limits"] == nil || spec["restart_policy"] != "no" {
			t.Fatalf("missing kernel static resource bounds in Create spec: %v", spec)
		}

		// Reach CPU limit while settlement is unavailable -> CAS Stop hits ErrUnknownState -> secondary cgroup freeze engages.
		exceed.Store(true)
		dl := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(dl) && containCalls.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if onStopCalls.Load() == 0 || containCalls.Load() == 0 {
			t.Fatalf("expected OnStop and ContainCgroup on blocked UNKNOWN Stop (onStop=%d contain=%d)", onStopCalls.Load(), containCalls.Load())
		}
		frozenBytes, err := os.ReadFile(freezePath)
		if err != nil || strings.TrimSpace(string(frozenBytes)) != "1" {
			t.Fatalf("cgroup.freeze = (%q, %v), want \"1\"", string(frozenBytes), err)
		}
		// Wait() must not deadlock while monitor retries CAS Stop in the background.
		recPre, _, _ := store.Get(t.Context(), own.AttemptID)
		_, werr := ex.Wait(t.Context(), containerexecutor.WaitRequest{
			Ownership: own, InstanceID: recPre.InstanceID, MaxOutputBytes: pol.Limits.MaxOutputBytes,
		})
		if !errors.Is(werr, podmanexecutor.ErrCPUTimeLimitExceeded) {
			t.Fatalf("Wait during blocked UNKNOWN Stop = %v, want ErrCPUTimeLimitExceeded", werr)
		}
		if containerexecutor.CanAdmitRetry(recPre) == nil || tr.countEvents("podman.stop:") != 0 {
			t.Fatalf("UNKNOWN stop barrier breached: rec=%+v events=%v", recPre, tr.copyEvents())
		}

		// Now settlement becomes available; because monitor remained active retrying CAS, cleanup must complete automatically.
		probeSettled.Store(true)
		dl2 := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(dl2) {
			cur, ok, _ := store.Get(t.Context(), own.AttemptID)
			if ok && cur.State == containerexecutor.StateRemoved && cur.TerminalProof {
				if tr.countEvents("podman.stop:") != 1 || tr.countEvents("podman.remove:") != 1 {
					t.Fatalf("unexpected events=%v", tr.copyEvents())
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		cur, _, _ := store.Get(t.Context(), own.AttemptID)
		t.Fatalf("persistent CPU monitor did not complete CAS cleanup once settlement arrived (state=%s onStop=%d events=%v)", cur.State, onStopCalls.Load(), tr.copyEvents())
	})

	t.Run("CPU limit exceeded when Stop fails or stalls engages ContainCgroup, keeps UNKNOWN IntentStop, nonblocking Wait, and retries CAS", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			failStop  bool
			stopDelay time.Duration
			wantEvent string
		}{
			{"stop_http_500", true, 0, "podman.stop.failed:"},
			{"stop_stalled_past_StopGrace", false, 200 * time.Millisecond, "podman.stop.stalled:"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tr := newFakePodmanTransport()
				tr.blockWait = true
				tr.failStop = tc.failStop
				tr.stopDelay = tc.stopDelay
				var exceed atomic.Bool
				var onStopCalls atomic.Int32
				var containCalls atomic.Int32
				containFn := func(context.Context, string, string, string) error {
					containCalls.Add(1)
					return nil
				}
				ex, coord, store, cancelMon := newCustomStack(t, tr, nil, &exceed, &onStopCalls, containFn, nil, 40*time.Millisecond, false)
				defer cancelMon()

				own := sampleOwn("att-r6-" + tc.name)
				lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
				if lerr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
					t.Fatalf("Launch = (%+v, %v)", lOut, lerr)
				}
				exceed.Store(true)
				// Wait must return ErrCPUTimeLimitExceeded promptly without blocking on retrying monitor.
				wDone := make(chan error, 1)
				go func() {
					_, werr := ex.Wait(t.Context(), containerexecutor.WaitRequest{
						Ownership: own, InstanceID: lOut.Record.InstanceID, MaxOutputBytes: pol.Limits.MaxOutputBytes,
					})
					wDone <- werr
				}()
				select {
				case werr := <-wDone:
					if !errors.Is(werr, podmanexecutor.ErrCPUTimeLimitExceeded) {
						t.Fatalf("Wait = %v, want ErrCPUTimeLimitExceeded", werr)
					}
				case <-time.After(500 * time.Millisecond):
					t.Fatal("Wait deadlocked while Stop failed/stalled")
				}

				rec, _, _ := store.Get(t.Context(), own.AttemptID)
				if rec.State != containerexecutor.StateUnknown || rec.LastIntent != containerexecutor.IntentStop || containerexecutor.CanAdmitRetry(rec) == nil {
					t.Fatalf("record = %+v, want StateUnknown IntentStop blocking retry", rec)
				}
				if tr.countEvents("evidence.retain:") != 0 || tr.countEvents("podman.remove:") != 0 {
					t.Fatalf("false retention/remove on failed Stop: %v", tr.copyEvents())
				}
				// Verify ContainCgroup engaged and persistent supervision retried Coordinator CAS while monitor ctx active.
				dl := time.Now().Add(400 * time.Millisecond)
				for time.Now().Before(dl) && (onStopCalls.Load() < 2 || containCalls.Load() < 1) {
					time.Sleep(10 * time.Millisecond)
				}
				if containCalls.Load() < 1 || onStopCalls.Load() < 2 || tr.countEvents(tc.wantEvent) < 1 {
					t.Fatalf("expected containment + persistent CAS retry after %s: contain=%d onStop=%d events=%v", tc.name, containCalls.Load(), onStopCalls.Load(), tr.copyEvents())
				}
			})
		}
	})

	t.Run("post-dispatch 4xx followed by EXITED observation without operation settlement stays UNKNOWN and blocks retry", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			exitedAtInspect bool
		}{
			{"409_then_delayed_EXITED_without_probe", false},
			{"409_with_immediate_EXITED_without_probe", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tr := newFakePodmanTransport()
				tr.startStatus = 409
				if tc.exitedAtInspect {
					tr.startStateAfter4xx = "exited"
				}
				var exceed atomic.Bool
				_, coord, store, cancelMon := newCustomStack(t, tr, nil, &exceed, nil, mockContainment, nil, 80*time.Millisecond, false)
				defer cancelMon()

				own := sampleOwn("att-r6-" + tc.name)
				lOut, lerr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
				if lerr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
					t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", lOut, lerr)
				}
				rec, _, _ := store.Get(t.Context(), own.AttemptID)
				if !tc.exitedAtInspect {
					tr.mu.Lock()
					tr.containers[rec.InstanceID].state = "exited"
					tr.mu.Unlock()
				}

				rOut, _ := coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
				if rOut.Kind != containerexecutor.OutcomeUnknown {
					t.Fatalf("Reconcile EXITED after 4xx without StartSettlement = %+v, want OutcomeUnknown", rOut)
				}
				cur, _, _ := store.Get(t.Context(), own.AttemptID)
				if cur.State != containerexecutor.StateUnknown || containerexecutor.CanAdmitRetry(cur) == nil {
					t.Fatalf("record = %+v, want StateUnknown blocking retry", cur)
				}
				if sOut, serr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
					OperationID: "op-r6-4xx-exited", Ownership: own, InstanceID: rec.InstanceID,
				}); !errors.Is(serr, containerexecutor.ErrUnknownState) || sOut.Kind != containerexecutor.OutcomeUnknown {
					t.Fatalf("StopAndCleanup without contract settlement = (%+v, %v), want ErrUnknownState", sOut, serr)
				}
				if tr.countEvents("podman.logs:") != 0 || tr.countEvents("evidence.retain:") != 0 || tr.countEvents("podman.remove:") != 0 {
					t.Fatalf("unexpected side effects without settlement: %v", tr.copyEvents())
				}
			})
		}
	})

	t.Run("FileCgroupCPUReader and FreezeCgroup validate files and refuse symlinks fail closed", func(t *testing.T) {
		dir := t.TempDir()
		statPath := filepath.Join(dir, "cpu.stat")
		freezePath := filepath.Join(dir, "cgroup.freeze")
		if err := os.WriteFile(statPath, []byte("usage_usec 42123\nnr_periods 3\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(freezePath, []byte("0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := (podmanexecutor.FileCgroupCPUReader{}).ReadUsageUsec(t.Context(), dir)
		if err != nil || got != 42123 {
			t.Fatalf("ReadUsageUsec = (%d, %v), want 42123", got, err)
		}
		eventsPath := filepath.Join(dir, "cgroup.events")
		if err := os.WriteFile(eventsPath, []byte("populated 1\nfrozen 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		waitCtx, cancelWait := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancelWait()
		if err := podmanexecutor.FreezeCgroup(waitCtx, dir); !errors.Is(err, podmanexecutor.ErrCPUMonitorFailed) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("FreezeCgroup without kernel confirmation = %v, want deadline and monitor failure", err)
		}
		if err := os.WriteFile(eventsPath, []byte("populated 1\nfrozen 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		freezeCtx, cancelFreeze := context.WithTimeout(t.Context(), time.Second)
		defer cancelFreeze()
		if err := podmanexecutor.FreezeCgroup(freezeCtx, dir); err != nil {
			t.Fatalf("FreezeCgroup: %v", err)
		}
		rawFreeze, _ := os.ReadFile(freezePath)
		if strings.TrimSpace(string(rawFreeze)) != "1" {
			t.Fatalf("FreezeCgroup wrote %q, want \"1\"", string(rawFreeze))
		}
		for _, events := range []string{"populated 1\n", "frozen invalid\n", "frozen 1\nfrozen 0\n"} {
			if err := os.WriteFile(eventsPath, []byte(events), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := podmanexecutor.FreezeCgroup(freezeCtx, dir); !errors.Is(err, podmanexecutor.ErrCPUMonitorFailed) {
				t.Errorf("FreezeCgroup with events %q = %v, want ErrCPUMonitorFailed", events, err)
			}
		}
		// Symlink cgroup directory and symlink cgroup.freeze must both fail closed.
		symDir := filepath.Join(t.TempDir(), "cglink")
		if err := os.Symlink(dir, symDir); err != nil {
			t.Fatal(err)
		}
		if _, err := (podmanexecutor.FileCgroupCPUReader{}).ReadUsageUsec(t.Context(), symDir); !errors.Is(err, podmanexecutor.ErrCPUMonitorFailed) {
			t.Fatalf("symlink cgroup dir ReadUsageUsec = %v, want ErrCPUMonitorFailed", err)
		}
		if err := podmanexecutor.FreezeCgroup(freezeCtx, symDir); !errors.Is(err, podmanexecutor.ErrCPUMonitorFailed) {
			t.Fatalf("symlink cgroup dir FreezeCgroup = %v, want ErrCPUMonitorFailed", err)
		}
		badDir := t.TempDir()
		if err := os.Symlink(freezePath, filepath.Join(badDir, "cgroup.freeze")); err != nil {
			t.Fatal(err)
		}
		if err := podmanexecutor.FreezeCgroup(freezeCtx, badDir); !errors.Is(err, podmanexecutor.ErrCPUMonitorFailed) {
			t.Fatalf("symlink cgroup.freeze = %v, want ErrCPUMonitorFailed", err)
		}
	})
}

func mockContainment(context.Context, string, string, string) error { return nil }

type fakeAnchorController struct {
	mu           sync.Mutex
	slices       map[[32]byte]systemd.Slice
	frozen       map[[32]byte]bool
	freezeCalls  int
	releaseCalls int
	prepareErr   error
	lookupErr    error
	freezeErr    error
	verifyErr    error
	releaseErr   error
}

func newFakeAnchorController() *fakeAnchorController {
	return &fakeAnchorController{
		slices: map[[32]byte]systemd.Slice{},
		frozen: map[[32]byte]bool{},
	}
}

func (f *fakeAnchorController) Prepare(_ context.Context, key [32]byte) (systemd.Slice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.prepareErr != nil {
		return systemd.Slice{}, f.prepareErr
	}
	if s, ok := f.slices[key]; ok {
		return s, nil
	}
	name := "morningstarm8" + hex.EncodeToString(key[:]) + ".slice"
	s := systemd.Slice{
		Name:         name,
		Cgroup:       "/user.slice/user-1000.slice/user@1000.service/" + name,
		InvocationID: strings.Repeat("a", 32),
	}
	f.slices[key] = s
	return s, nil
}

func (f *fakeAnchorController) Lookup(_ context.Context, key [32]byte) (systemd.Slice, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lookupErr != nil {
		return systemd.Slice{}, false, f.lookupErr
	}
	s, ok := f.slices[key]
	return s, ok, nil
}

func (f *fakeAnchorController) Freeze(_ context.Context, key [32]byte, ref systemd.Slice) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freezeCalls++
	if f.freezeErr != nil {
		return f.freezeErr
	}
	cur, ok := f.slices[key]
	if !ok || cur != ref {
		return systemd.ErrSliceBinding
	}
	f.frozen[key] = true
	return nil
}

func (f *fakeAnchorController) VerifyFrozen(_ context.Context, key [32]byte, ref systemd.Slice) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.verifyErr != nil {
		return f.verifyErr
	}
	cur, ok := f.slices[key]
	if !ok || cur != ref || !f.frozen[key] {
		return systemd.ErrSliceBinding
	}
	return nil
}

func (f *fakeAnchorController) Release(_ context.Context, key [32]byte, ref systemd.Slice) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releaseCalls++
	if f.releaseErr != nil {
		return f.releaseErr
	}
	cur, ok := f.slices[key]
	if !ok || cur != ref {
		return systemd.ErrSliceBinding
	}
	delete(f.slices, key)
	delete(f.frozen, key)
	return nil
}

func selfProcCgroup(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatalf("read /proc/self/cgroup: %v", err)
	}
	cg := strings.TrimPrefix(strings.TrimSpace(string(raw)), "0::")
	if !strings.HasPrefix(cg, "/") {
		t.Fatalf("unexpected /proc/self/cgroup: %q", string(raw))
	}
	return cg
}

func TestPodmanAnchorPayloadAndVerificationRegressions(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	newAnchoredExecutor := func(t *testing.T, tr *fakePodmanTransport, anchors *fakeAnchorController) *podmanexecutor.Executor {
		t.Helper()
		monCtx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		ex, err := podmanexecutor.New(podmanexecutor.Config{
			BackendID:          "podman-rootless-1",
			BackendGeneration:  7,
			ExpectedPin:        pin,
			ExactBytesVerifier: matchingVerifier(pin),
			Anchors:            anchors,
			CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
				Limit:          30 * time.Second,
				QuotaPeriod:    100 * time.Millisecond,
				SampleInterval: 15 * time.Millisecond,
				ReadTimeout:    25 * time.Millisecond,
				StopGrace:      200 * time.Millisecond,
				CPUQuotaCores:  0.5,
				Reader:         fakeCPUReader{fn: func(context.Context) (uint64, error) { return 10_000, nil }},
				CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
				ContainCgroup:  mockContainment,
				ReadyCheck:     func(context.Context, string, string) error { return nil },
				MonitorContext: monCtx,
				OnStop:         func(context.Context, containerexecutor.OwnershipBinding, string, string) error { return nil },
			},
			Transport: tr,
		})
		if err != nil {
			t.Fatalf("podmanexecutor.New: %v", err)
		}
		return ex
	}

	t.Run("Create payload binds cgroup_parent, cgroups_mode=no-conmon, libpod614 r_limits and mounts", func(t *testing.T) {
		tr := newFakePodmanTransport()
		anchors := newFakeAnchorController()
		ex := newAnchoredExecutor(t, tr, anchors)
		own := sampleOwn("att-anchor-payload")

		inv, err := ex.PrepareAttemptAnchor(t.Context(), own)
		if err != nil || inv == "" {
			t.Fatalf("PrepareAttemptAnchor = (%q, %v)", inv, err)
		}
		res, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-create-1", Ownership: own, Policy: pol, AnchorInvocationRef: inv,
		})
		if err != nil || res.InstanceID == "" {
			t.Fatalf("Create = (%+v, %v)", res, err)
		}
		spec := tr.lastCreateSpec
		if got, _ := spec["cgroups_mode"].(string); got != "no-conmon" {
			t.Fatalf("cgroups_mode = %q, want no-conmon", got)
		}
		if got, _ := spec["cgroup_parent"].(string); !strings.HasPrefix(got, "morningstarm8") || !strings.HasSuffix(got, ".slice") {
			t.Fatalf("cgroup_parent = %q, want morningstarm8*.slice", got)
		}
		if rlimits, ok := spec["r_limits"].([]any); !ok || len(rlimits) != 2 {
			t.Fatalf("r_limits = %#v, want 2 entries", spec["r_limits"])
		} else {
			r0, _ := rlimits[0].(map[string]any)
			r1, _ := rlimits[1].(map[string]any)
			if r0["type"] != "fsize" || r1["type"] != "cpu" {
				t.Fatalf("r_limits types = (%v, %v), want (fsize, cpu)", r0["type"], r1["type"])
			}
		}
		if mounts, ok := spec["mounts"].([]any); !ok || len(mounts) != 1 {
			t.Fatalf("mounts = %#v, want 1 tmpfs mount", spec["mounts"])
		} else {
			m0, _ := mounts[0].(map[string]any)
			if m0["type"] != "tmpfs" || m0["source"] != "tmpfs" || m0["destination"] != "/tmp" {
				t.Fatalf("mount[0] = %#v, want lowercase type/source/destination for libpod", m0)
			}
		}
	})

	t.Run("Anchor absent or replaced refuses Create and Start with zero daemon mutations", func(t *testing.T) {
		tr := newFakePodmanTransport()
		anchors := newFakeAnchorController()
		ex := newAnchoredExecutor(t, tr, anchors)
		own := sampleOwn("att-anchor-absent-replaced")

		// Absent anchor -> Create refused with zero HTTP calls.
		if _, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-c1", Ownership: own, Policy: pol, AnchorInvocationRef: strings.Repeat("a", 32),
		}); !errors.Is(err, containerexecutor.ErrIdentityMismatch) {
			t.Fatalf("Create with absent anchor = %v, want ErrIdentityMismatch", err)
		}
		if tr.countEvents("podman.create") != 0 {
			t.Fatalf("expected 0 create calls on absent anchor, got %v", tr.copyEvents())
		}

		// Prepare anchor, create container, then replace InvocationID before Start.
		inv, err := ex.PrepareAttemptAnchor(t.Context(), own)
		if err != nil {
			t.Fatal(err)
		}
		cRes, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-c2", Ownership: own, Policy: pol, AnchorInvocationRef: inv,
		})
		if err != nil {
			t.Fatal(err)
		}
		anchors.mu.Lock()
		for k, s := range anchors.slices {
			s.InvocationID = strings.Repeat("b", 32)
			anchors.slices[k] = s
		}
		anchors.mu.Unlock()

		if _, err := ex.Start(t.Context(), containerexecutor.StartRequest{
			OperationID: "op-s1", Ownership: own, InstanceID: cRes.InstanceID, AnchorInvocationRef: inv,
		}); !errors.Is(err, podmanexecutor.ErrStartNotDispatched) || !errors.Is(err, containerexecutor.ErrIdentityMismatch) {
			t.Fatalf("Start with replaced anchor = %v, want ErrStartNotDispatched+ErrIdentityMismatch", err)
		}
		if tr.countEvents("podman.start:") != 0 {
			t.Fatalf("expected 0 start calls on replaced anchor, got %v", tr.copyEvents())
		}
	})

	t.Run("Wrong CgroupParent refuses Start before dispatch", func(t *testing.T) {
		tr := newFakePodmanTransport()
		anchors := newFakeAnchorController()
		ex := newAnchoredExecutor(t, tr, anchors)
		own := sampleOwn("att-wrong-parent")

		inv, err := ex.PrepareAttemptAnchor(t.Context(), own)
		if err != nil {
			t.Fatal(err)
		}
		cRes, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-c1", Ownership: own, Policy: pol, AnchorInvocationRef: inv,
		})
		if err != nil {
			t.Fatal(err)
		}
		tr.overrideCgroupParent = "foreign.slice"
		if _, err := ex.Start(t.Context(), containerexecutor.StartRequest{
			OperationID: "op-s1", Ownership: own, InstanceID: cRes.InstanceID, AnchorInvocationRef: inv,
		}); !errors.Is(err, podmanexecutor.ErrStartNotDispatched) {
			t.Fatalf("Start with wrong CgroupParent = %v, want ErrStartNotDispatched", err)
		}
		if tr.countEvents("podman.start:") != 0 {
			t.Fatalf("expected 0 start calls on wrong CgroupParent, got %v", tr.copyEvents())
		}
	})

	t.Run("Conmon inside anchor slice after Start freezes slice and returns ambiguous", func(t *testing.T) {
		tr := newFakePodmanTransport()
		anchors := newFakeAnchorController()
		ex := newAnchoredExecutor(t, tr, anchors)
		own := sampleOwn("att-conmon-inside")

		inv, err := ex.PrepareAttemptAnchor(t.Context(), own)
		if err != nil {
			t.Fatal(err)
		}
		// Point anchor.Cgroup at our own process cgroup so ConmonPid=os.Getpid()
		// is observed inside the slice via real /proc/<pid>/cgroup read.
		myCg := selfProcCgroup(t)
		anchors.mu.Lock()
		for k, s := range anchors.slices {
			s.Cgroup = myCg
			anchors.slices[k] = s
		}
		anchors.mu.Unlock()

		cRes, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-c1", Ownership: own, Policy: pol, AnchorInvocationRef: inv,
		})
		if err != nil {
			t.Fatal(err)
		}
		tr.overrideCgroupPath = myCg + "/libpod-" + cRes.InstanceID + ".scope"
		tr.overrideConmonPid = os.Getpid()

		if _, err := ex.Start(t.Context(), containerexecutor.StartRequest{
			OperationID: "op-s1", Ownership: own, InstanceID: cRes.InstanceID, AnchorInvocationRef: inv,
		}); !errors.Is(err, podmanexecutor.ErrStartOutcomeAmbiguous) || !errors.Is(err, containerexecutor.ErrIdentityMismatch) {
			t.Fatalf("Start with conmon inside slice = %v, want ErrStartOutcomeAmbiguous+ErrIdentityMismatch", err)
		}
		anchors.mu.Lock()
		fc := anchors.freezeCalls
		anchors.mu.Unlock()
		if fc < 1 {
			t.Fatalf("expected anchor slice to be frozen when conmon is inside slice, freezeCalls=%d", fc)
		}
	})

	t.Run("Host libpod 6.1.4 inspect format parses CgroupMode, LogConfig.Size string, Tmpfs, and expanded CapDrop", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.useLibpod614Format = true
		ex := newAnchoredExecutor(t, tr, newFakeAnchorController())
		own := sampleOwn("att-libpod614-inspect")

		inv, err := ex.PrepareAttemptAnchor(t.Context(), own)
		if err != nil {
			t.Fatal(err)
		}
		cRes, err := ex.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-c1", Ownership: own, Policy: pol, AnchorInvocationRef: inv,
		})
		if err != nil {
			t.Fatal(err)
		}
		ins, err := ex.Inspect(t.Context(), containerexecutor.InspectRequest{
			OperationID: "op-c1", Ownership: own, InstanceID: cRes.InstanceID,
		})
		if err != nil || len(ins.Instances) != 1 {
			t.Fatalf("Inspect = (%+v, %v)", ins, err)
		}
		obs := ins.Instances[0].Policy
		if err := containerexecutor.VerifyEffectivePolicy(pol, own.OperationDigest, obs); err != nil {
			t.Fatalf("VerifyEffectivePolicy on libpod 6.1.4 format failed: %v (obs=%+v)", err, obs)
		}
	})
}

func TestPodmanProtectiveRecoveryDEC5(t *testing.T) {
	pin := samplePin()
	pol := samplePolicy(pin)

	newAnchoredStack := func(t *testing.T, tr *fakePodmanTransport, anchors *fakeAnchorController, store containerexecutor.AttemptStore, evSink containerexecutor.EvidenceSink) (*podmanexecutor.Executor, *containerexecutor.Coordinator) {
		t.Helper()
		monCtx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		var coord *containerexecutor.Coordinator
		ex, err := podmanexecutor.New(podmanexecutor.Config{
			BackendID:          "podman-rootless-1",
			BackendGeneration:  7,
			ExpectedPin:        pin,
			ExactBytesVerifier: matchingVerifier(pin),
			Anchors:            anchors,
			CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
				Limit:          30 * time.Second,
				QuotaPeriod:    100 * time.Millisecond,
				SampleInterval: 15 * time.Millisecond,
				ReadTimeout:    25 * time.Millisecond,
				StopGrace:      200 * time.Millisecond,
				CPUQuotaCores:  0.5,
				Reader:         fakeCPUReader{fn: func(context.Context) (uint64, error) { return 10_000, nil }},
				CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
				ContainCgroup:  mockContainment,
				ReadyCheck:     func(context.Context, string, string) error { return nil },
				MonitorContext: monCtx,
				OnStop: func(ctx context.Context, own containerexecutor.OwnershipBinding, instanceID, _ string) error {
					_, serr := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
						OperationID: "cas-mon-" + own.AttemptID, Ownership: own, InstanceID: instanceID,
					})
					return serr
				},
			},
			Transport: tr,
		})
		if err != nil {
			t.Fatalf("podmanexecutor.New: %v", err)
		}
		if store == nil {
			store = newMemStore()
		}
		if evSink == nil {
			evSink = &recordingEvidenceSink{tr: tr}
		}
		coord, err = containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: ex, Store: store, Evidence: evSink, Redactor: redactorStub{},
			Now: time.Now, OpTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewCoordinator: %v", err)
		}
		return ex, coord
	}

	setValidRunningScope := func(tr *fakePodmanTransport, anchors *fakeAnchorController, instanceID string) {
		anchors.mu.Lock()
		var cg string
		for _, s := range anchors.slices {
			cg = s.Cgroup
			break
		}
		anchors.mu.Unlock()
		tr.mu.Lock()
		tr.overrideCgroupPath = cg + "/libpod-" + instanceID + ".scope"
		tr.overrideConmonPid = os.Getpid()
		tr.mu.Unlock()
	}

	t.Run("Lost Start reply recovers via RecoverProtective with 5A reason, held fence, and post-terminal anchor release", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.dropStartReply = true
		anchors := newFakeAnchorController()
		store := newMemStore()
		_, coord := newAnchoredStack(t, tr, anchors, store, nil)
		own := sampleOwn("att-dec5-lost-start")

		lOut, lErr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lErr == nil || lOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Launch = (%+v, %v), want OutcomeUnknown", lOut, lErr)
		}
		rec, ok, _ := store.Get(t.Context(), own.AttemptID)
		if !ok || rec.State != containerexecutor.StateUnknown || rec.LastIntent != containerexecutor.IntentStart || rec.AnchorInvocationRef == "" || rec.InstanceID == "" {
			t.Fatalf("stored record = %+v", rec)
		}
		setValidRunningScope(tr, anchors, rec.InstanceID)

		// Ordinary StopAndCleanup MUST still refuse UNKNOWN(START).
		if sOut, sErr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-plain", Ownership: own, InstanceID: rec.InstanceID,
		}); !errors.Is(sErr, containerexecutor.ErrUnknownState) || sOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("plain StopAndCleanup = (%+v, %v), want ErrUnknownState", sOut, sErr)
		}

		// Protective recovery succeeds, sets ambiguous_start, keeps TimedOut=false, releases anchor after terminal.
		pOut, pErr := coord.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-prot-1", Ownership: own, InstanceID: rec.InstanceID,
		})
		if pErr != nil || pOut.Kind != containerexecutor.OutcomeRemoved {
			t.Fatalf("RecoverProtective = (%+v, %v), want OutcomeRemoved", pOut, pErr)
		}
		if pOut.Record.RetryBlockReason != "ambiguous_start" || pOut.Record.TimedOut {
			t.Fatalf("RetryBlockReason=%q TimedOut=%v, want ambiguous_start / false", pOut.Record.RetryBlockReason, pOut.Record.TimedOut)
		}
		if containerexecutor.CanAdmitRetry(pOut.Record) == nil {
			t.Fatal("CanAdmitRetry must reject 5A ambiguous_start terminal receipt")
		}
		anchors.mu.Lock()
		fc, rc, rem := anchors.freezeCalls, anchors.releaseCalls, len(anchors.slices)
		anchors.mu.Unlock()
		if fc < 1 || rc != 1 || rem != 0 {
			t.Fatalf("anchor lifecycle freezeCalls=%d releaseCalls=%d remaining=%d, want >=1, 1, 0", fc, rc, rem)
		}
	})

	t.Run("Lost Stop reply retains containment without another mutation", func(t *testing.T) {
		tr := newFakePodmanTransport()
		anchors := newFakeAnchorController()
		store := newMemStore()
		_, coord := newAnchoredStack(t, tr, anchors, store, nil)
		own := sampleOwn("att-dec5-lost-stop")

		// Seed running container with valid scope.
		tr.mu.Lock()
		tr.overrideConmonPid = os.Getpid()
		tr.mu.Unlock()
		// Create + inspect + start requires CgroupPath after start; set via hook by running Create first?
		// Simpler: let's prepare and launch by seeding overrideCgroupPath for podctr-1.
		keySlice, _ := anchors.Prepare(t.Context(), [32]byte{})
		_ = keySlice
		// Use Coordinator.Launch with pre-computed slice cgroup.
		inv, _ := anchors.Prepare(t.Context(), func() [32]byte {
			b, _ := json.Marshal(own)
			return sha256.Sum256(b)
		}())
		tr.overrideCgroupPath = inv.Cgroup + "/libpod-podctr-1.scope"
		tr.overrideConmonPid = os.Getpid()

		lOut, lErr := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lErr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lErr)
		}
		tr.mu.Lock()
		tr.failStop = true
		tr.mu.Unlock()
		if sOut, sErr := coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-lost", Ownership: own, InstanceID: lOut.Record.InstanceID,
		}); sErr == nil || sOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("lost Stop = (%+v, %v), want OutcomeUnknown", sOut, sErr)
		}
		tr.mu.Lock()
		tr.failStop = false
		tr.mu.Unlock()

		pOut, pErr := coord.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-prot-stop", Ownership: own, InstanceID: lOut.Record.InstanceID,
		})
		if !errors.Is(pErr, containerexecutor.ErrUnknownState) || pOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("RecoverProtective without previous Stop settlement = (%+v, %v), want OutcomeUnknown", pOut, pErr)
		}
		if tr.countEvents("podman.stop:") != 0 || tr.countEvents("podman.remove:") != 0 {
			t.Fatal("an unsettled prior Stop authorized another mutation")
		}
	})

	t.Run("Replaced anchor refuses protective recovery with zero Stop or Remove", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.dropStartReply = true
		anchors := newFakeAnchorController()
		store := newMemStore()
		_, coord := newAnchoredStack(t, tr, anchors, store, nil)
		own := sampleOwn("att-dec5-replaced-anchor")

		lOut, _ := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		setValidRunningScope(tr, anchors, lOut.Record.InstanceID)

		// Replace anchor InvocationID while preserving slice name.
		anchors.mu.Lock()
		for k, s := range anchors.slices {
			s.InvocationID = strings.Repeat("d", 32)
			anchors.slices[k] = s
		}
		anchors.mu.Unlock()

		pOut, pErr := coord.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-prot-replaced", Ownership: own, InstanceID: lOut.Record.InstanceID,
		})
		if pErr == nil || pOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("RecoverProtective with replaced anchor = (%+v, %v), want OutcomeUnknown", pOut, pErr)
		}
		if tr.countEvents("podman.stop:") != 0 || tr.countEvents("podman.remove:") != 0 {
			t.Fatalf("unexpected mutations on replaced anchor: %v", tr.copyEvents())
		}
	})

	t.Run("Two concurrent reapers serialize via CAS with exactly one Stop and Remove", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.dropStartReply = true
		tr.stopDelay = 40 * time.Millisecond
		anchors := newFakeAnchorController()
		store := newMemStore()
		_, coord := newAnchoredStack(t, tr, anchors, store, nil)
		own := sampleOwn("att-dec5-two-reapers")

		lOut, _ := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		setValidRunningScope(tr, anchors, lOut.Record.InstanceID)

		var wg sync.WaitGroup
		type res struct {
			out containerexecutor.Outcome
			err error
		}
		results := make([]res, 2)
		startCh := make(chan struct{})
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-startCh
				o, e := coord.RecoverProtective(t.Context(), containerexecutor.StopRequest{
					OperationID: "op-reaper-" + strconv.Itoa(idx), Ownership: own, InstanceID: lOut.Record.InstanceID,
				})
				results[idx] = res{out: o, err: e}
			}(i)
		}
		close(startCh)
		wg.Wait()

		removedCount := 0
		conflictCount := 0
		for _, r := range results {
			if r.err == nil && r.out.Kind == containerexecutor.OutcomeRemoved {
				removedCount++
			} else if errors.Is(r.err, containerexecutor.ErrConcurrentMutation) {
				conflictCount++
			} else {
				t.Fatalf("unexpected concurrent reaper outcome: (%+v, %v)", r.out, r.err)
			}
		}
		if removedCount != 1 || conflictCount != 1 {
			t.Fatalf("removed=%d conflict=%d, want 1 and 1", removedCount, conflictCount)
		}
		if tr.countEvents("podman.stop:") != 1 || tr.countEvents("podman.remove:") != 1 {
			t.Fatalf("expected exactly 1 stop and 1 remove, got events: %v", tr.copyEvents())
		}
	})

	t.Run("Dead worker in-flight STARTING and crash between steps recover cleanly on replay", func(t *testing.T) {
		tr := newFakePodmanTransport()
		anchors := newFakeAnchorController()
		store := newMemStore()
		evSink := &recordingEvidenceSink{tr: tr, failNext: true}
		_, coord := newAnchoredStack(t, tr, anchors, store, evSink)
		own := sampleOwn("att-dec5-dead-worker")

		// Simulate worker dying after Create + CAS to STARTING (in-flight).
		tr.dropStartReply = true
		lOut, _ := coord.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		setValidRunningScope(tr, anchors, lOut.Record.InstanceID)
		// Rewind in-memory store to expired STARTING (as if worker died before markUnknown
		// and its bounded OpTimeout window elapsed).
		store.mu.Lock()
		rec := store.recs[own.AttemptID]
		rec.State = containerexecutor.StateStarting
		rec.LastDispatch = containerexecutor.DispatchInFlight
		rec.UpdatedAt = time.Now().Add(-10 * time.Second)
		store.recs[own.AttemptID] = rec
		store.mu.Unlock()

		// First recovery pass fails at Evidence.Retain (simulating crash between EXITED and REMOVING).
		pOut1, pErr1 := coord.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-dead-1", Ownership: own, InstanceID: rec.InstanceID,
		})
		if pErr1 == nil || !errors.Is(pErr1, containerexecutor.ErrEvidenceRetentionFailed) || pOut1.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("first pass = (%+v, %v), want ErrEvidenceRetentionFailed", pOut1, pErr1)
		}
		anchors.mu.Lock()
		rc1 := anchors.releaseCalls
		anchors.mu.Unlock()
		if rc1 != 0 {
			t.Fatalf("anchor released prematurely before terminal commit: releaseCalls=%d", rc1)
		}

		// Replay finishes cleanly without issuing a second Stop, then releases anchor.
		evSink.mu.Lock()
		evSink.failNext = false
		evSink.mu.Unlock()
		pOut2, pErr2 := coord.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-dead-2", Ownership: own, InstanceID: rec.InstanceID,
		})
		if pErr2 != nil || pOut2.Kind != containerexecutor.OutcomeRemoved || pOut2.Record.RetryBlockReason != "ambiguous_start" {
			t.Fatalf("replay pass = (%+v, %v), want OutcomeRemoved + ambiguous_start", pOut2, pErr2)
		}
		if tr.countEvents("podman.stop:") != 1 || tr.countEvents("podman.remove:") != 1 {
			t.Fatalf("replay issued duplicate stop/remove: %v", tr.copyEvents())
		}
		anchors.mu.Lock()
		rc2 := anchors.releaseCalls
		anchors.mu.Unlock()
		if rc2 != 1 {
			t.Fatalf("expected 1 anchor release after terminal commit, got %d", rc2)
		}
	})

	t.Run("Lost Start followed by lost protective Stop preserves ambiguous_start across restart and blocks active-window takeover", func(t *testing.T) {
		tr := newFakePodmanTransport()
		tr.dropStartReply = true
		anchors := newFakeAnchorController()
		store := newMemStore()
		_, coord1 := newAnchoredStack(t, tr, anchors, store, nil)
		own := sampleOwn("att-dec5-lost-start-then-stop")

		lOut, _ := coord1.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		setValidRunningScope(tr, anchors, lOut.Record.InstanceID)

		// Reaper 1 attempts protective recovery, but Stop reply is lost!
		tr.mu.Lock()
		tr.failStop = true
		tr.mu.Unlock()
		pOut1, pErr1 := coord1.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-prot-r1", Ownership: own, InstanceID: lOut.Record.InstanceID,
		})
		if pErr1 == nil || pOut1.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Reaper 1 lost Stop = (%+v, %v), want OutcomeUnknown", pOut1, pErr1)
		}
		mid, _, _ := store.Get(t.Context(), own.AttemptID)
		if mid.State != containerexecutor.StateUnknown || mid.LastIntent != containerexecutor.IntentStop || mid.RetryBlockReason != "ambiguous_start" {
			t.Fatalf("after lost protective Stop, rec = %+v, want UNKNOWN/STOP with sticky ambiguous_start", mid)
		}

		// Simulate Reaper 1 still in-flight STOPPING within OpTimeout: Reaper 2 must NOT hijack.
		store.mu.Lock()
		inFlight := store.recs[own.AttemptID]
		inFlight.State = containerexecutor.StateStopping
		inFlight.LastDispatch = containerexecutor.DispatchInFlight
		inFlight.UpdatedAt = time.Now()
		store.recs[own.AttemptID] = inFlight
		store.mu.Unlock()

		tr.mu.Lock()
		tr.failStop = false
		tr.mu.Unlock()
		_, coord2 := newAnchoredStack(t, tr, anchors, store, nil)
		if hijackOut, hijackErr := coord2.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-prot-hijack", Ownership: own, InstanceID: lOut.Record.InstanceID,
		}); !errors.Is(hijackErr, containerexecutor.ErrConcurrentMutation) || hijackOut.Kind != containerexecutor.OutcomeDenied {
			t.Fatalf("Reaper 2 during active STOPPING window = (%+v, %v), want OutcomeDenied+ErrConcurrentMutation", hijackOut, hijackErr)
		}

		// Restore UNKNOWN(STOP) (as left by failed Stop) and run fresh Reaper 2 after restart.
		store.mu.Lock()
		store.recs[own.AttemptID] = mid
		store.mu.Unlock()

		pOut2, pErr2 := coord2.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-prot-r2", Ownership: own, InstanceID: lOut.Record.InstanceID,
		})
		if !errors.Is(pErr2, containerexecutor.ErrUnknownState) || pOut2.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("Reaper 2 without settlement = (%+v, %v), want OutcomeUnknown", pOut2, pErr2)
		}
		if pOut2.Record.RetryBlockReason != "ambiguous_start" || pOut2.Record.TimedOut {
			t.Fatalf("RetryBlockReason=%q TimedOut=%v, want ambiguous_start / false", pOut2.Record.RetryBlockReason, pOut2.Record.TimedOut)
		}
		if tr.countEvents("podman.stop:") != 0 || tr.countEvents("podman.remove:") != 0 {
			t.Fatal("a new reaper issued a mutation before settlement")
		}
	})

	t.Run("Remove without an operation-bound acknowledgement stays unresolved after restart", func(t *testing.T) {
		newRecoveryStack := func(t *testing.T, tr *fakePodmanTransport, anchors *fakeAnchorController, store containerexecutor.AttemptStore, evSink containerexecutor.EvidenceSink) *containerexecutor.Coordinator {
			t.Helper()
			monCtx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			ex, err := podmanexecutor.New(podmanexecutor.Config{
				BackendID:          "podman-rootless-1",
				BackendGeneration:  7,
				ExpectedPin:        pin,
				ExactBytesVerifier: matchingVerifier(pin),
				Anchors:            anchors,
				CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
					Limit:          30 * time.Second,
					QuotaPeriod:    100 * time.Millisecond,
					SampleInterval: 15 * time.Millisecond,
					ReadTimeout:    25 * time.Millisecond,
					StopGrace:      200 * time.Millisecond,
					CPUQuotaCores:  0.5,
					Reader:         fakeCPUReader{fn: func(context.Context) (uint64, error) { return 10_000, nil }},
					CgroupPath:     func(id string) (string, error) { return "/sys/fs/cgroup/" + id, nil },
					ContainCgroup:  mockContainment,
					ReadyCheck:     func(context.Context, string, string) error { return nil },
					MonitorContext: monCtx,
					OnStop:         func(context.Context, containerexecutor.OwnershipBinding, string, string) error { return nil },
				},
				Transport: tr,
			})
			if err != nil {
				t.Fatalf("podmanexecutor.New: %v", err)
			}
			c, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
				Executor: ex, Store: store, Evidence: evSink, Redactor: redactorStub{},
				Now: time.Now, OpTimeout: 5 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewCoordinator: %v", err)
			}
			return c
		}

		// The daemon recorded a Remove event, but it cannot attest the operation ID.
		tr := newFakePodmanTransport()
		anchors := newFakeAnchorController()
		store := newMemStore()
		evSink := &recordingEvidenceSink{tr: tr}
		own := sampleOwn("att-restart-remove-ok")
		inv, _ := anchors.Prepare(t.Context(), func() [32]byte { b, _ := json.Marshal(own); return sha256.Sum256(b) }())
		tr.overrideCgroupPath = inv.Cgroup + "/libpod-podctr-1.scope"
		tr.overrideConmonPid = os.Getpid()
		coord1 := newRecoveryStack(t, tr, anchors, store, evSink)

		lOut, lErr := coord1.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own, Policy: pol})
		if lErr != nil || lOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Launch = (%+v, %v)", lOut, lErr)
		}
		tr.mu.Lock()
		tr.dropRemoveReply = true
		tr.mu.Unlock()
		if sOut, sErr := coord1.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-rm-lost", Ownership: own, InstanceID: lOut.Record.InstanceID,
		}); sErr == nil || sOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("StopAndCleanup with lost Remove reply = (%+v, %v), want OutcomeUnknown", sOut, sErr)
		}

		// A fresh executor has no operation-bound acknowledgement.
		coord2 := newRecoveryStack(t, tr, anchors, store, evSink)
		rOut, rErr := coord2.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if rErr == nil || rOut.Kind != containerexecutor.OutcomeUnknown || rOut.Record.TerminalProof {
			t.Fatalf("post-restart Reconcile = (%+v, %v), want OutcomeUnknown", rOut, rErr)
		}
		anchors.mu.Lock()
		rem := len(anchors.slices)
		anchors.mu.Unlock()
		if rem != 1 {
			t.Fatalf("anchor was released without proof: remaining=%d", rem)
		}

		// 2. Negative: bare HTTP 404 with NO remove event in /events MUST fail closed.
		tr2 := newFakePodmanTransport()
		tr2.suppressRemoveEvents = true
		anchors2 := newFakeAnchorController()
		store2 := newMemStore()
		evSink2 := &recordingEvidenceSink{tr: tr2}
		own2 := sampleOwn("att-restart-remove-bare404")
		inv2, _ := anchors2.Prepare(t.Context(), func() [32]byte { b, _ := json.Marshal(own2); return sha256.Sum256(b) }())
		tr2.overrideCgroupPath = inv2.Cgroup + "/libpod-podctr-1.scope"
		tr2.overrideConmonPid = os.Getpid()
		coordBare1 := newRecoveryStack(t, tr2, anchors2, store2, evSink2)
		lOut2, _ := coordBare1.Launch(t.Context(), containerexecutor.LaunchRequest{Ownership: own2, Policy: pol})
		tr2.mu.Lock()
		tr2.dropRemoveReply = true
		tr2.mu.Unlock()
		_, _ = coordBare1.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-rm-bare404", Ownership: own2, InstanceID: lOut2.Record.InstanceID,
		})
		coordBare2 := newRecoveryStack(t, tr2, anchors2, store2, evSink2)
		if bareOut, bareErr := coordBare2.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own2}); bareErr == nil || bareOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("bare 404 without remove event = (%+v, %v), want OutcomeUnknown+error", bareOut, bareErr)
		}
		anchors2.mu.Lock()
		rem2 := len(anchors2.slices)
		anchors2.mu.Unlock()
		if rem2 != 1 {
			t.Fatalf("anchor released on unverified bare 404: remaining=%d, want 1", rem2)
		}

		// 3. Negative: remove event with mismatched backend generation MUST fail closed.
		tr2.mu.Lock()
		tr2.removedEvents = []map[string]any{{
			"Type": "container", "Action": "remove", "status": "remove",
			"Actor": map[string]any{
				"ID": lOut2.Record.InstanceID,
				"Attributes": map[string]string{
					"morn1ngst4r.job_id":      own2.JobID,
					"morn1ngst4r.attempt_id":  own2.AttemptID,
					"morn1ngst4r.epoch":       strconv.Itoa(own2.Epoch),
					"morn1ngst4r.op_digest":   own2.OperationDigest,
					"morn1ngst4r.backend_id":  own2.BackendID,
					"morn1ngst4r.backend_gen": "999",
				},
			},
		}}
		tr2.mu.Unlock()
		if genOut, genErr := coordBare2.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own2}); genErr == nil || genOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("remove event with wrong backend_gen = (%+v, %v), want OutcomeUnknown+error", genOut, genErr)
		}
	})
}
