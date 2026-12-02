// Package podmanexecutor implements a narrow, fail-closed
// containerexecutor.ContainerExecutor over one private rootless Podman Unix
// domain socket using the native libpod HTTP API (zero os/exec, zero network
// egress).
package podmanexecutor

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/posix"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/systemd"
)

var (
	ErrInvalidConfig         = errors.New("podmanexecutor: invalid configuration")
	ErrInvalidSocket         = errors.New("podmanexecutor: invalid private unix socket")
	ErrBackendFence          = errors.New("podmanexecutor: backend identity or generation mismatch")
	ErrExactBytesViolation   = errors.New("podmanexecutor: exact-bytes verification failed")
	ErrCPUTimeLimitExceeded  = errors.New("podmanexecutor: cumulative cpu time limit exceeded")
	ErrCPUMonitorFailed      = errors.New("podmanexecutor: cpu monitor failed closed")
	ErrStartNotDispatched    = errors.New("podmanexecutor: start proved not dispatched before backend mutation")
	ErrStartOutcomeAmbiguous = errors.New("podmanexecutor: start outcome ambiguous; cpu supervision remains active")
)

const (
	labelJobID       = "morn1ngst4r.job_id"
	labelAttemptID   = "morn1ngst4r.attempt_id"
	labelEpoch       = "morn1ngst4r.epoch"
	labelOpDigest    = "morn1ngst4r.op_digest"
	labelBackendID   = "morn1ngst4r.backend_id"
	labelBackendGen  = "morn1ngst4r.backend_gen"
	labelOperationID = "morn1ngst4r.operation_id"

	defaultAPIVersion         = "v5.0.0"
	syntheticBaseURL          = "http://d"
	ContainerEgressSocketPath = "/run/morningstar/egress.sock"
)

// ExactBytesPin binds the pinned manifest digest to the actual immutable image
// digest, executable path & digest, and entrypoint executed inside the
// read-only rootfs. No mount may shadow ExecutablePath.
type ExactBytesPin struct {
	ManifestDigest string
	ImageDigest    string
	// ImageRef optionally supplies the local Podman image reference (e.g.
	// "<repo>@<ImageDigest>" or 64-hex image ID) passed to /containers/create
	// while ImageDigest remains the verified immutable digest checked on inspect.
	ImageRef         string
	ExecutablePath   string
	ExecutableDigest string
	Entrypoint       []string
}

func (p ExactBytesPin) createImageRef() string {
	if strings.TrimSpace(p.ImageRef) != "" {
		return strings.TrimSpace(p.ImageRef)
	}
	return p.ImageDigest
}

func (p ExactBytesPin) validate() error {
	if !isSHA256Digest(p.ManifestDigest) || !isSHA256Digest(p.ImageDigest) || !isSHA256Digest(p.ExecutableDigest) {
		return fmt.Errorf("%w: manifest, image, and executable digests must be sha256:<64-hex>", ErrExactBytesViolation)
	}
	if !strings.HasPrefix(p.ExecutablePath, "/") || path.Clean(p.ExecutablePath) != p.ExecutablePath || p.ExecutablePath == "/" {
		return fmt.Errorf("%w: executable path %q must be a clean absolute path", ErrExactBytesViolation, p.ExecutablePath)
	}
	if len(p.Entrypoint) == 0 || p.Entrypoint[0] != p.ExecutablePath {
		return fmt.Errorf("%w: entrypoint must start with pinned executable path %q", ErrExactBytesViolation, p.ExecutablePath)
	}
	return nil
}

// ExactBytesEvidence is an independent, non-label attestation binding the
// pinned manifest digest, actual image digest, executable path & bytes digest,
// and effective entrypoint for a created container.
type ExactBytesEvidence struct {
	ManifestDigest   string
	ImageDigest      string
	ExecutablePath   string
	ExecutableDigest string
	Entrypoint       []string
}

// ExactBytesVerifier independently verifies the immutable manifest, image,
// executable bytes, and entrypoint behind a container without trusting
// self-written container labels.
type ExactBytesVerifier interface {
	VerifyContainer(ctx context.Context, containerID, observedImageDigest string, observedEntrypoint []string) (ExactBytesEvidence, error)
}

// RemovalSettlement is an authoritative backend settlement attestation proving
// that a specific Remove operation settled for an exact instance under the
// recorded ownership and backend generation.
type RemovalSettlement struct {
	Confirmed   bool
	OperationID string
	InstanceID  string
	Ownership   containerexecutor.OwnershipBinding
}

// RemovalSettlementProbe optionally queries an authoritative backend journal or
// event stream for Remove settlement when reconciling after a lost reply or
// worker restart. HTTP 404 alone never substitutes for settlement proof.
type RemovalSettlementProbe interface {
	VerifyRemoved(ctx context.Context, instanceID, operationID string) (RemovalSettlement, error)
}

// StartSettlement is an authoritative backend attestation proving whether a
// specific Start operation settled with effect or conclusively rejected with
// NoEffect under the recorded ownership and backend generation.
type StartSettlement struct {
	Confirmed   bool
	OperationID string
	InstanceID  string
	Ownership   containerexecutor.OwnershipBinding
	NoEffect    bool
}

// StartSettlementProbe optionally queries an authoritative backend journal or
// event stream when reconciling an unresolved Start after crash or lost reply.
type StartSettlementProbe interface {
	VerifyStarted(ctx context.Context, instanceID, operationID string) (StartSettlement, error)
}

// StopSettlement is an authoritative backend attestation proving whether a
// specific Stop operation settled with effect (EXITED) or conclusively with
// NoEffect (still RUNNING/CREATED) under the recorded ownership and backend
// generation.
type StopSettlement struct {
	Confirmed   bool
	OperationID string
	InstanceID  string
	Ownership   containerexecutor.OwnershipBinding
	NoEffect    bool
}

// StopSettlementProbe optionally queries an authoritative backend journal or
// event stream when reconciling an unresolved Stop after crash or lost reply.
type StopSettlementProbe interface {
	VerifyStopped(ctx context.Context, instanceID, operationID string) (StopSettlement, error)
}

// StopTrigger routes a CPU-monitor-initiated stop strictly through the
// coordinator's CAS intent lifecycle (e.g., Coordinator.StopAndCleanup).
// The monitor never bypasses the attempt journal by calling Executor.Stop directly.
type StopTrigger func(ctx context.Context, own containerexecutor.OwnershipBinding, instanceID, reason string) error

// CPUEnforcementConfig configures mandatory pre-Start cumulative cgroup v2 CPU
// supervision. ReadyCheck, MonitorContext, OnStop, Reader, CgroupPath, and ContainCgroup are
// all required; Start refuses with ErrStartNotDispatched before /start if any
// is nil, canceled, or fails readiness.
type CPUEnforcementConfig struct {
	Limit          time.Duration
	QuotaPeriod    time.Duration
	SampleInterval time.Duration
	ReadTimeout    time.Duration
	StopGrace      time.Duration
	CPUQuotaCores  float64
	Reader         CgroupCPUReader
	CgroupPath     func(instanceID string) (string, error)
	OnStop         StopTrigger
	// ContainCgroup engages non-destructive kernel containment
	// (e.g., FreezeCgroup) if CAS OnStop is stalled, fails, or is blocked on
	// an unresolved attempt. It never bypasses CAS IntentStop.
	ContainCgroup  func(ctx context.Context, instanceID, cgroupPath, reason string) error
	ReadyCheck     func(ctx context.Context, instanceID, cgroupPath string) error
	MonitorContext context.Context
}

// Config configures Executor fail-closed.
type Config struct {
	SocketPath         string
	BackendID          string
	BackendGeneration  uint64
	ExpectedPin        ExactBytesPin
	ExactBytesVerifier ExactBytesVerifier
	RemovalProbe       RemovalSettlementProbe
	StartProbe         StartSettlementProbe
	StopProbe          StopSettlementProbe
	CPUEnforcement     *CPUEnforcementConfig
	Anchors            AnchorController
	// Transport optionally overrides the Unix-socket HTTP transport for
	// offline/mock tests. When nil, SocketPath is validated and dialed over
	// unix domain sockets only.
	Transport  http.RoundTripper
	APIVersion string
}

type activeMonitor struct {
	cancel       context.CancelFunc
	done         chan struct{}
	firstTryDone chan struct{}
	triggerCh    chan struct{}

	mu        sync.Mutex
	cleanStop bool
	triggered bool
	err       error
}

func (a *activeMonitor) markClean() {
	a.mu.Lock()
	a.cleanStop = true
	a.mu.Unlock()
}

func (a *activeMonitor) isClean() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cleanStop
}

func (a *activeMonitor) fail(err error) {
	a.mu.Lock()
	if a.err == nil {
		a.err = err
	}
	already := a.triggered
	a.triggered = true
	a.mu.Unlock()
	if !already {
		close(a.triggerCh)
	}
}

func (a *activeMonitor) getErr() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err
}

// Executor implements containerexecutor.ContainerExecutor over Podman's native
// libpod Unix-socket HTTP API.
type Executor struct {
	client        *http.Client
	apiVersion    string
	backendID     string
	backendGen    uint64
	pin           ExactBytesPin
	exactBytes    ExactBytesVerifier
	removalProbe  RemovalSettlementProbe
	startProbe    StartSettlementProbe
	stopProbe     StopSettlementProbe
	cpuCfg        *CPUEnforcementConfig
	anchors       AnchorController
	mockTransport bool

	mu              sync.Mutex
	settledRemovals map[string]RemovalSettlement
	settledStarts   map[string]StartSettlement
	settledStops    map[string]StopSettlement
	egressMounts    map[string]string // instanceID -> validated per-job egress socket path
	monitors        map[string]*activeMonitor
}

var _ containerexecutor.ContainerExecutor = (*Executor)(nil)

// New constructs an Executor, failing closed on invalid config, invalid pin,
// or unsafe Unix socket permissions.
func New(cfg Config) (*Executor, error) {
	if strings.TrimSpace(cfg.BackendID) == "" || cfg.BackendGeneration == 0 {
		return nil, fmt.Errorf("%w: backend id and positive generation required", ErrInvalidConfig)
	}
	if err := cfg.ExpectedPin.validate(); err != nil {
		return nil, err
	}
	var cpuCopy *CPUEnforcementConfig
	if cfg.CPUEnforcement != nil {
		cp := *cfg.CPUEnforcement
		if cp.CgroupPath == nil {
			return nil, fmt.Errorf("%w: cpu enforcement requires CgroupPath resolver", ErrInvalidConfig)
		}
		if _, err := NewCPUMonitor(CPUMonitorConfig{
			Limit:          cp.Limit,
			QuotaPeriod:    cp.QuotaPeriod,
			SampleInterval: cp.SampleInterval,
			ReadTimeout:    cp.ReadTimeout,
			StopGrace:      cp.StopGrace,
			CPUQuotaCores:  cp.CPUQuotaCores,
			Reader:         cp.Reader,
			OnExceed:       func(context.Context, string) error { return nil },
		}); err != nil {
			return nil, err
		}
		cpuCopy = &cp
	}
	apiVer := strings.TrimSpace(cfg.APIVersion)
	if apiVer == "" {
		apiVer = defaultAPIVersion
	}
	rt := cfg.Transport
	if rt == nil {
		sockPath, err := validatePrivateUnixSocket(cfg.SocketPath)
		if err != nil {
			return nil, err
		}
		rt = &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
			DisableKeepAlives: true,
		}
	}
	pinCopy := cfg.ExpectedPin
	pinCopy.Entrypoint = append([]string(nil), cfg.ExpectedPin.Entrypoint...)
	ex := &Executor{
		client:          &http.Client{Transport: rt},
		apiVersion:      apiVer,
		backendID:       cfg.BackendID,
		backendGen:      cfg.BackendGeneration,
		pin:             pinCopy,
		exactBytes:      cfg.ExactBytesVerifier,
		removalProbe:    cfg.RemovalProbe,
		startProbe:      cfg.StartProbe,
		stopProbe:       cfg.StopProbe,
		cpuCfg:          cpuCopy,
		anchors:         cfg.Anchors,
		mockTransport:   cfg.Transport != nil,
		settledRemovals: map[string]RemovalSettlement{},
		settledStarts:   map[string]StartSettlement{},
		settledStops:    map[string]StopSettlement{},
		egressMounts:    map[string]string{},
		monitors:        map[string]*activeMonitor{},
	}

	return ex, nil
}

func validatePrivateUnixSocket(sockPath string) (string, error) {
	p := strings.TrimSpace(sockPath)
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", fmt.Errorf("%w: socket path %q must be clean absolute path", ErrInvalidSocket, p)
	}
	parent := filepath.Dir(p)
	pfi, err := os.Lstat(parent)
	if err != nil {
		return "", fmt.Errorf("%w: stat parent %q: %v", ErrInvalidSocket, parent, err)
	}
	if pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
		return "", fmt.Errorf("%w: parent %q must be a real directory", ErrInvalidSocket, parent)
	}
	if puid, ok := posix.Owner(pfi); !ok || puid != posix.CurrentUser() {
		return "", fmt.Errorf("%w: parent %q is not owned by current user", ErrInvalidSocket, parent)
	}
	if pfi.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("%w: parent %q mode %o must not be group/world-writable", ErrInvalidSocket, parent, pfi.Mode().Perm())
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return "", fmt.Errorf("%w: stat %q: %v", ErrInvalidSocket, p, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink %q refused", ErrInvalidSocket, p)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("%w: %q is not a unix socket", ErrInvalidSocket, p)
	}
	uid, ok := posix.Owner(fi)
	if !ok || uid != posix.CurrentUser() {
		return "", fmt.Errorf("%w: socket %q is not owned by current user", ErrInvalidSocket, p)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%w: socket %q mode %o must be owner-only (0600)", ErrInvalidSocket, p, fi.Mode().Perm())
	}
	return p, nil
}

func (e *Executor) checkFence(own containerexecutor.OwnershipBinding) error {
	if err := containerexecutor.ValidateOwnership(own); err != nil {
		return err
	}
	if own.BackendID != e.backendID || own.BackendGeneration != e.backendGen {
		return fmt.Errorf("%w: request (%s,%d) != executor (%s,%d)", ErrBackendFence, own.BackendID, own.BackendGeneration, e.backendID, e.backendGen)
	}
	return nil
}

func (e *Executor) endpoint(suffix string) string {
	return syntheticBaseURL + "/" + e.apiVersion + "/libpod" + suffix
}

func (e *Executor) doJSON(ctx context.Context, method, suffix string, body any) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, e.endpoint(suffix), bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

// Create creates one hardened rootless Podman container pinned to ExpectedPin
// with --userns=auto:size=4096, --network none, empty environment, read-only
// rootfs, bounded daemon log storage, and ownership labels.
func (e *Executor) Create(ctx context.Context, req containerexecutor.CreateRequest) (containerexecutor.CreateResult, error) {
	if err := e.checkFence(req.Ownership); err != nil {
		return containerexecutor.CreateResult{}, err
	}
	if err := containerexecutor.ValidatePolicy(req.Policy); err != nil {
		return containerexecutor.CreateResult{}, err
	}
	if e.exactBytes == nil {
		return containerexecutor.CreateResult{}, fmt.Errorf("%w: independent exact-bytes verifier unavailable", ErrExactBytesViolation)
	}
	if req.Policy.ImageDigest != e.pin.ImageDigest {
		return containerexecutor.CreateResult{}, fmt.Errorf("%w: policy image digest disagrees with pinned digest", ErrExactBytesViolation)
	}
	for _, m := range req.Policy.Mounts {
		if mountShadowsPath(m.Target, e.pin.ExecutablePath) {
			return containerexecutor.CreateResult{}, fmt.Errorf("%w: mount %q shadows pinned executable %q", ErrExactBytesViolation, m.Target, e.pin.ExecutablePath)
		}
	}
	anchor, err := e.lookupBoundAnchor(ctx, req.Ownership, req.AnchorInvocationRef)
	if err != nil {
		return containerexecutor.CreateResult{}, err
	}

	mounts := make([]map[string]any, 0, len(req.Policy.Mounts))
	for _, m := range req.Policy.Mounts {
		mounts = append(mounts, map[string]any{
			"type":        string(m.Type),
			"source":      string(m.Type),
			"destination": m.Target,
			"options":     []string{"rw", "noexec", "nosuid", "nodev", fmt.Sprintf("size=%d", m.SizeBytes)},
		})
	}
	cpuLimitSecs := int64(req.Policy.Limits.CPUTimeLimit / time.Second)
	if cpuLimitSecs < 1 {
		cpuLimitSecs = 1
	}
	wallSecs := int64(req.Policy.Limits.WallDeadline / time.Second)
	if wallSecs < 1 {
		wallSecs = 1
	}

	var egressSockForCreate string
	if req.Egress != nil && req.Egress.Required {
		if strings.TrimSpace(req.Egress.SocketPath) == "" ||
			req.Egress.JobID != req.Ownership.JobID ||
			req.Egress.AttemptID != req.Ownership.AttemptID {
			return containerexecutor.CreateResult{}, fmt.Errorf("%w: egress binding missing or mismatched", containerexecutor.ErrIdentityMismatch)
		}
		validatedEgress, err := validatePrivateUnixSocket(req.Egress.SocketPath)
		if err != nil {
			return containerexecutor.CreateResult{}, fmt.Errorf("%w: egress socket: %v", ErrInvalidSocket, err)
		}
		egressSockForCreate = validatedEgress
	}
	if egressSockForCreate != "" {
		mounts = append(mounts, map[string]any{
			"Type":        "bind",
			"Source":      egressSockForCreate,
			"Destination": ContainerEgressSocketPath,
			// "U" chowns only this per-job 0600 socket to the container's
			// userns=auto mapped UID:GID while keeping its host parent dir 0700.
			"Options": []string{"rw", "nosuid", "nodev", "noexec", "U"},
		})
	}

	payload := map[string]any{
		"image":                e.pin.createImageRef(),
		"entrypoint":           e.pin.Entrypoint,
		"env":                  map[string]string{},
		"unsetenvall":          true,
		"unsetenv":             []string{"HOME", "HOSTNAME"},
		"user":                 fmt.Sprintf("%d:%d", req.Policy.UID, req.Policy.GID),
		"read_only_filesystem": true,
		"privileged":           false,
		"cap_drop":             []string{"ALL"},
		"no_new_privileges":    true,
		"seccomp_policy":       req.Policy.SeccompProfile,
		"netns":                map[string]string{"nsmode": "none"},
		"userns":               map[string]string{"nsmode": "auto", "value": "size=4096"},
		"pidns":                map[string]string{"nsmode": "private"},
		"ipcns":                map[string]string{"nsmode": "private"},
		"utsns":                map[string]string{"nsmode": "private"},
		"cgroupns":             map[string]string{"nsmode": "private"},
		"restart_policy":       "no",
		"timeout":              wallSecs,
		"mounts":               mounts,
		"devices":              []any{},
		"portmappings":         []any{},
		"log_configuration": map[string]any{
			"driver": "k8s-file",
			"size":   req.Policy.Limits.MaxOutputBytes,
			"options": map[string]string{
				"max-size": strconv.FormatInt(req.Policy.Limits.MaxOutputBytes, 10),
			},
		},
		"resource_limits": map[string]any{
			"cpu":    map[string]any{"quota": req.Policy.Limits.CPUQuotaNanos / 10_000, "period": 100_000},
			"memory": map[string]any{"limit": req.Policy.Limits.MemoryBytes, "swap": req.Policy.Limits.MemoryBytes},
			"pids":   map[string]any{"limit": req.Policy.Limits.PIDsLimit},
		},
		"r_limits": []map[string]any{
			{"type": "fsize", "soft": req.Policy.Limits.MaxFileSizeBytes, "hard": req.Policy.Limits.MaxFileSizeBytes},
			{"type": "cpu", "soft": cpuLimitSecs, "hard": cpuLimitSecs},
		},
		"labels": map[string]string{
			labelJobID:       req.Ownership.JobID,
			labelAttemptID:   req.Ownership.AttemptID,
			labelEpoch:       strconv.Itoa(req.Ownership.Epoch),
			labelOpDigest:    req.Ownership.OperationDigest,
			labelBackendID:   req.Ownership.BackendID,
			labelBackendGen:  strconv.FormatUint(req.Ownership.BackendGeneration, 10),
			labelOperationID: req.OperationID,
		},
	}

	if strings.HasPrefix(req.Policy.SeccompProfile, "/") {
		delete(payload, "seccomp_policy")
		payload["seccomp_profile_path"] = req.Policy.SeccompProfile
	}
	if anchor.Name != "" {
		payload["cgroup_parent"] = anchor.Name
		payload["cgroups_mode"] = "no-conmon"
	}
	status, data, err := e.doJSON(ctx, http.MethodPost, "/containers/create", payload)
	if err != nil {
		return containerexecutor.CreateResult{}, err
	}
	if status != http.StatusCreated {
		return containerexecutor.CreateResult{}, fmt.Errorf("podman create returned status %d", status)
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(data, &out); err != nil || strings.TrimSpace(out.ID) == "" {
		return containerexecutor.CreateResult{}, fmt.Errorf("podman create returned invalid container id")
	}
	if egressSockForCreate != "" {
		e.mu.Lock()
		e.egressMounts[out.ID] = egressSockForCreate
		e.mu.Unlock()
	}
	return containerexecutor.CreateResult{InstanceID: out.ID, Ownership: req.Ownership}, nil
}

// Start verifies that cumulative CPU supervision (including ReadyCheck and
// MonitorContext) is configured, armed, and wired through the coordinator CAS
// stop path BEFORE dispatching Podman /start.
//
// Errors are distinguished strictly:
//   - ErrStartNotDispatched: proved zero /start call reached the daemon (monitor
//     is aborted cleanly).
//   - ErrStartOutcomeAmbiguous: /start reached transport and its reply was lost,
//     timed out, or daemon returned an ambiguous error; the pre-armed CPU
//     monitor stays ACTIVE to supervise the potentially running container.
func (e *Executor) expectedEgressSocket(instanceID string) string {
	e.mu.Lock()
	sock := e.egressMounts[instanceID]
	e.mu.Unlock()
	return sock
}

func (e *Executor) Start(ctx context.Context, req containerexecutor.StartRequest) (containerexecutor.StartResult, error) {
	if err := e.checkFence(req.Ownership); err != nil {
		return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartNotDispatched, err)
	}
	if strings.TrimSpace(req.InstanceID) == "" || strings.TrimSpace(req.OperationID) == "" {
		return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartNotDispatched, containerexecutor.ErrIdentityMismatch)
	}
	expectedEgress := e.expectedEgressSocket(req.InstanceID)
	if expectedEgress != "" && (req.Egress == nil || !req.Egress.Required) {
		return containerexecutor.StartResult{}, fmt.Errorf("%w: %w: missing egress binding before start", ErrStartNotDispatched, containerexecutor.ErrIdentityMismatch)
	}
	if req.Egress != nil && req.Egress.Required {
		if strings.TrimSpace(req.Egress.SocketPath) == "" ||
			req.Egress.JobID != req.Ownership.JobID ||
			req.Egress.AttemptID != req.Ownership.AttemptID {
			return containerexecutor.StartResult{}, fmt.Errorf("%w: %w: egress binding mismatch before start", ErrStartNotDispatched, containerexecutor.ErrIdentityMismatch)
		}
		validatedEgress, verr := validatePrivateUnixSocket(req.Egress.SocketPath)
		if verr != nil {
			return containerexecutor.StartResult{}, fmt.Errorf("%w: %w: %v", ErrStartNotDispatched, ErrInvalidSocket, verr)
		}
		if expectedEgress != validatedEgress {
			return containerexecutor.StartResult{}, fmt.Errorf("%w: %w: container egress socket mount disagrees with job binding", ErrStartNotDispatched, containerexecutor.ErrIdentityMismatch)
		}
	}
	anchor, err := e.lookupBoundAnchor(ctx, req.Ownership, req.AnchorInvocationRef)
	if err != nil {
		return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartNotDispatched, err)
	}
	if anchor.Name != "" {
		obs, found, inspectErr := e.inspectOne(ctx, req.InstanceID, "")
		if inspectErr != nil || !found || !obs.OwnershipProved || obs.Ownership != req.Ownership ||
			obs.InstanceID != req.InstanceID || obs.State != containerexecutor.StateCreated || obs.CgroupParent != anchor.Name {
			return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartNotDispatched, containerexecutor.ErrIdentityMismatch)
		}
	}
	am, startGate, err := e.armMonitorBeforeStart(ctx, req.Ownership, req.InstanceID, anchor)
	if err != nil {
		return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartNotDispatched, err)
	}

	// Prove non-dispatch before invoking HTTP transport when caller context
	// already expired.
	if cerr := ctx.Err(); cerr != nil {
		e.abortArmedMonitor(req.InstanceID, am, startGate)
		return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartNotDispatched, cerr)
	}

	httpReq, rerr := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint("/containers/"+url.PathEscape(req.InstanceID)+"/start"), nil)
	if rerr != nil {
		e.abortArmedMonitor(req.InstanceID, am, startGate)
		return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartNotDispatched, rerr)
	}

	resp, err := e.client.Do(httpReq)
	if err != nil {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			e.abortArmedMonitor(req.InstanceID, am, startGate)
			return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartNotDispatched, err)
		}
		// Ambiguous / lost Start reply or timeout after transport handoff: keep
		// the pre-armed CPU monitor active on the potentially running workload.
		close(startGate)
		return containerexecutor.StartResult{}, fmt.Errorf("%w: %w", ErrStartOutcomeAmbiguous, err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	if resp.StatusCode == http.StatusNoContent {
		if anchor.Name != "" {
			if err := e.verifyRunningAnchor(ctx, req, anchor); err != nil {
				close(startGate)
				containCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cpuCfg.StopGrace)
				defer cancel()
				freezeErr := e.anchors.Freeze(containCtx, anchorKey(req.Ownership), anchor)
				return containerexecutor.StartResult{}, errors.Join(ErrStartOutcomeAmbiguous, err, freezeErr)
			}
		}
		e.mu.Lock()
		e.settledStarts[removalKey(req.InstanceID, req.OperationID)] = StartSettlement{
			Confirmed:   true,
			OperationID: req.OperationID,
			InstanceID:  req.InstanceID,
			Ownership:   req.Ownership,
		}
		e.mu.Unlock()
		close(startGate)
		return containerexecutor.StartResult{InstanceID: req.InstanceID}, nil
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		if e.proveStartSafeToDisarmAfter4xx(ctx, req) {
			e.abortArmedMonitor(req.InstanceID, am, startGate)
			return containerexecutor.StartResult{}, fmt.Errorf("podman start returned status %d", resp.StatusCode)
		}
		// Post-dispatch 4xx without proof of non-dispatch, NoEffect, or
		// termination keeps the pre-armed CPU monitor active and leaves Start UNKNOWN.
		close(startGate)
		return containerexecutor.StartResult{}, fmt.Errorf("%w: podman start returned status %d", ErrStartOutcomeAmbiguous, resp.StatusCode)
	}
	// Ambiguous 304, 5xx, or unexpected status: keep CPU monitor active.
	close(startGate)
	return containerexecutor.StartResult{}, fmt.Errorf("%w: podman start returned status %d", ErrStartOutcomeAmbiguous, resp.StatusCode)
}

func (e *Executor) proveStartSafeToDisarmAfter4xx(ctx context.Context, req containerexecutor.StartRequest) bool {
	obs, found, ierr := e.inspectOne(ctx, req.InstanceID, req.OperationID)
	if ierr != nil {
		return false
	}
	if !found {
		abs := e.verifiedRemovalAbsence(ctx, containerexecutor.InspectRequest{
			Ownership:   req.Ownership,
			InstanceID:  req.InstanceID,
			OperationID: req.OperationID,
		})
		return abs != nil && abs.Confirmed
	}
	if !obs.OwnershipProved || obs.InstanceID == "" || obs.InstanceID != req.InstanceID || obs.Ownership != req.Ownership {
		return false
	}
	if obs.State == containerexecutor.StateExited {
		proof := obs.Settlement
		return proof != nil && proof.Confirmed && proof.Intent == containerexecutor.IntentStart &&
			!proof.NoEffect && proof.OperationID == req.OperationID &&
			proof.InstanceID == req.InstanceID && proof.Ownership == req.Ownership
	}
	if obs.State == containerexecutor.StateCreated && e.startProbe != nil {
		probed, perr := e.startProbe.VerifyStarted(ctx, req.InstanceID, req.OperationID)
		return perr == nil && probed.Confirmed && probed.NoEffect &&
			probed.OperationID == req.OperationID &&
			probed.InstanceID == req.InstanceID &&
			probed.Ownership == req.Ownership &&
			probed.Ownership.BackendID == e.backendID &&
			probed.Ownership.BackendGeneration == e.backendGen
	}
	return false
}

func (e *Executor) armMonitorBeforeStart(ctx context.Context, own containerexecutor.OwnershipBinding, instanceID string, anchor systemd.Slice) (*activeMonitor, chan struct{}, error) {
	if e.cpuCfg == nil || e.cpuCfg.OnStop == nil || e.cpuCfg.Reader == nil || e.cpuCfg.CgroupPath == nil ||
		e.cpuCfg.ReadyCheck == nil || e.cpuCfg.MonitorContext == nil || e.cpuCfg.ContainCgroup == nil {
		return nil, nil, fmt.Errorf("%w: cpu supervision, OnStop, CgroupPath, ReadyCheck, MonitorContext, and ContainCgroup are required before start", ErrCPUMonitorFailed)
	}
	baseCtx := e.cpuCfg.MonitorContext
	if baseCtx.Err() != nil {
		return nil, nil, fmt.Errorf("%w: cpu monitor context already canceled before start", ErrCPUMonitorFailed)
	}
	var cgroupPath string
	var cgErr error
	if anchor.Name != "" {
		cgroupPath = filepath.Join("/sys/fs/cgroup", anchor.Cgroup)
	} else {
		cgroupPath, cgErr = e.cpuCfg.CgroupPath(instanceID)
	}
	if cgErr != nil || strings.TrimSpace(cgroupPath) == "" {
		return nil, nil, fmt.Errorf("%w: cgroup path unavailable before start: %v", ErrCPUMonitorFailed, cgErr)
	}
	if rerr := e.cpuCfg.ReadyCheck(ctx, instanceID, cgroupPath); rerr != nil {
		return nil, nil, fmt.Errorf("%w: pre-start cpu monitor readiness check failed: %v", ErrCPUMonitorFailed, rerr)
	}

	onStop := e.cpuCfg.OnStop
	containCgroup := e.cpuCfg.ContainCgroup
	if anchor.Name != "" {
		containCgroup = func(ctx context.Context, _, _, _ string) error {
			return e.anchors.Freeze(ctx, anchorKey(own), anchor)
		}
	}
	stopGrace := e.cpuCfg.StopGrace
	sampleInterval := e.cpuCfg.SampleInterval

	monCtx, cancel := context.WithCancel(baseCtx)
	am := &activeMonitor{
		cancel:       cancel,
		done:         make(chan struct{}),
		firstTryDone: make(chan struct{}),
		triggerCh:    make(chan struct{}),
	}

	causeErrForReason := func(reason string) error {
		if reason == "cpu_time_limit_exceeded" {
			return fmt.Errorf("%w: %s", ErrCPUTimeLimitExceeded, reason)
		}
		return fmt.Errorf("%w: %s", ErrCPUMonitorFailed, reason)
	}

	var casStopSettled atomic.Bool
	var lastReason atomic.Value
	var firstTryOnce sync.Once
	closeFirstTry := func() {
		firstTryOnce.Do(func() { close(am.firstTryDone) })
	}

	engageContainment := func(reason string) {
		cctx, ccancel := context.WithTimeout(context.Background(), stopGrace)
		if cerr := containCgroup(cctx, instanceID, cgroupPath, reason); cerr != nil {
			am.fail(fmt.Errorf("%w: secondary cgroup containment failed (%s): %v", ErrCPUMonitorFailed, reason, cerr))
		}
		ccancel()
	}

	dispatchCASStop := func(sctx context.Context, reason string) error {
		lastReason.Store(reason)
		// Record the monitor trip BEFORE calling OnStop so that Stop unblocking
		// /wait can never race and make Wait report a clean nil exit.
		am.fail(causeErrForReason(reason))
		for {
			serr := onStop(sctx, own, instanceID, reason)
			if serr == nil {
				casStopSettled.Store(true)
				return nil
			}
			// Retry briefly ONLY while another CAS holder owns an in-flight
			// transition (e.g., Launch finishing STARTING -> RUNNING or Worker/
			// Reaper finishing STOPPING -> REMOVED). Never dispatch direct Stop.
			if !errors.Is(serr, containerexecutor.ErrConcurrentMutation) {
				return serr
			}
			select {
			case <-sctx.Done():
				return serr
			case <-time.After(5 * time.Millisecond):
			}
		}
	}

	retryCASWhileActive := func(reason string) {
		engageContainment(reason)
		closeFirstTry()
		ticker := time.NewTicker(sampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-monCtx.Done():
				return
			case <-ticker.C:
				if am.isClean() || casStopSettled.Load() {
					return
				}
				sctx, scancel := context.WithTimeout(context.Background(), stopGrace)
				serr := dispatchCASStop(sctx, reason)
				scancel()
				if serr == nil {
					return
				}
				engageContainment(reason)
			}
		}
	}

	mon, err := NewCPUMonitor(CPUMonitorConfig{
		Limit:          e.cpuCfg.Limit,
		QuotaPeriod:    e.cpuCfg.QuotaPeriod,
		SampleInterval: sampleInterval,
		ReadTimeout:    e.cpuCfg.ReadTimeout,
		StopGrace:      stopGrace,
		CPUQuotaCores:  e.cpuCfg.CPUQuotaCores,
		Reader:         e.cpuCfg.Reader,
		OnExceed:       dispatchCASStop,
	})
	if err != nil {
		cancel()
		return nil, nil, err
	}

	armedCh := make(chan struct{})
	startGate := make(chan struct{})

	e.mu.Lock()
	e.monitors[instanceID] = am
	e.mu.Unlock()

	go func() {
		defer close(am.done)
		defer closeFirstTry()
		close(armedCh)
		select {
		case <-startGate:
			if am.isClean() {
				return
			}
		case <-monCtx.Done():
			if am.isClean() {
				return
			}
			// Wait for startGate before deciding if Start succeeded; if Start
			// aborted, am.isClean() will be true once startGate closes.
			<-startGate
			if am.isClean() {
				return
			}
			sctx, scancel := context.WithTimeout(context.Background(), stopGrace)
			serr := dispatchCASStop(sctx, "cpu_monitor_stopped_prematurely")
			scancel()
			if serr != nil {
				engageContainment("cpu_monitor_stopped_prematurely")
				am.fail(fmt.Errorf("%w: monitor lost while workload active (coordinator stop error: %v)", ErrCPUMonitorFailed, serr))
			}
			return
		}

		werr := mon.Watch(monCtx, cgroupPath)
		if werr != nil {
			// Always record monitor failure even if Stop (triggered by mon.Watch)
			// already disarmed the monitor handle.
			am.fail(werr)
			closeFirstTry()
			if !casStopSettled.Load() && !am.isClean() && monCtx.Err() == nil {
				reason, _ := lastReason.Load().(string)
				if reason == "" {
					reason = "cpu_monitor_failed"
				}
				retryCASWhileActive(reason)
			}
			return
		}
		if am.isClean() {
			return
		}
		// mon.Watch returned nil (e.g., MonitorContext canceled) while workload
		// is still active: fail closed via Coordinator CAS stop.
		sctx, scancel := context.WithTimeout(context.Background(), stopGrace)
		serr := dispatchCASStop(sctx, "cpu_monitor_stopped_prematurely")
		scancel()
		if serr != nil {
			engageContainment("cpu_monitor_stopped_prematurely")
			am.fail(fmt.Errorf("%w: monitor lost while workload active (coordinator stop error: %v)", ErrCPUMonitorFailed, serr))
		}
	}()

	// Wait until supervisor goroutine is scheduled and armed before sending /start.
	<-armedCh
	return am, startGate, nil
}

func (e *Executor) abortArmedMonitor(instanceID string, am *activeMonitor, startGate chan struct{}) {
	am.markClean()
	am.cancel()
	close(startGate)
	<-am.done
	e.mu.Lock()
	if e.monitors[instanceID] == am {
		delete(e.monitors, instanceID)
	}
	e.mu.Unlock()
}

// disarmMonitorNonBlocking marks an active monitor clean and cancels it without
// blocking on <-am.done (safe when called from inside the monitor's own OnStop
// -> Coordinator.StopAndCleanup -> Executor.Stop/Remove call stack).
func (e *Executor) disarmMonitorNonBlocking(instanceID string) {
	e.mu.Lock()
	am := e.monitors[instanceID]
	delete(e.monitors, instanceID)
	e.mu.Unlock()
	if am != nil {
		am.markClean()
		am.cancel()
	}
}

func (e *Executor) getMonitor(instanceID string) *activeMonitor {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.monitors[instanceID]
}

func (e *Executor) Inspect(ctx context.Context, req containerexecutor.InspectRequest) (containerexecutor.InspectResult, error) {
	if err := e.checkFence(req.Ownership); err != nil {
		return containerexecutor.InspectResult{}, err
	}
	if req.InstanceID != "" {
		obs, found, err := e.inspectOne(ctx, req.InstanceID, req.OperationID)
		if err != nil {
			return containerexecutor.InspectResult{}, err
		}
		if !found {
			res := containerexecutor.InspectResult{}
			if absence := e.verifiedRemovalAbsence(ctx, req); absence != nil {
				res.Absence = absence
			}
			return res, nil
		}
		return containerexecutor.InspectResult{Instances: []containerexecutor.ObservedInstance{obs}}, nil
	}

	// Empty InstanceID: list by attempt label and independently inspect every
	// candidate so duplicates and label mismatches are always detected.
	// An empty list NEVER emits AbsenceProof because an in-flight Create may
	// still complete on the daemon after this query.
	filters := url.QueryEscape(fmt.Sprintf(`{"label":["%s=%s"]}`, labelAttemptID, req.Ownership.AttemptID))
	status, data, err := e.doJSON(ctx, http.MethodGet, "/containers/json?all=true&filters="+filters, nil)
	if err != nil {
		return containerexecutor.InspectResult{}, err
	}
	if status != http.StatusOK {
		return containerexecutor.InspectResult{}, fmt.Errorf("podman list returned status %d", status)
	}
	var listed []struct {
		ID     string            `json:"Id"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(data, &listed); err != nil {
		return containerexecutor.InspectResult{}, err
	}
	var instances []containerexecutor.ObservedInstance
	for _, item := range listed {
		if item.Labels[labelAttemptID] != req.Ownership.AttemptID {
			continue
		}
		obs, found, ierr := e.inspectOne(ctx, item.ID, req.OperationID)
		if ierr != nil {
			return containerexecutor.InspectResult{}, ierr
		}
		if found {
			instances = append(instances, obs)
		}
	}
	return containerexecutor.InspectResult{Instances: instances}, nil
}

// verifiedRemovalAbsence issues an AbsenceProof ONLY when an authoritative
// Remove settlement bound to OperationID, InstanceID, and backend generation
// exists. HTTP 404 alone never creates an AbsenceProof and request authority
// is never blindly echoed back.
func (e *Executor) verifiedRemovalAbsence(ctx context.Context, req containerexecutor.InspectRequest) *containerexecutor.AbsenceProof {
	opID := strings.TrimSpace(req.OperationID)
	if opID == "" || strings.TrimSpace(req.InstanceID) == "" {
		return nil
	}
	key := removalKey(req.InstanceID, opID)
	e.mu.Lock()
	settled, ok := e.settledRemovals[key]
	e.mu.Unlock()
	if ok && e.settlementMatches(settled, req) {
		return &containerexecutor.AbsenceProof{
			Confirmed:   true,
			OperationID: settled.OperationID,
			InstanceID:  settled.InstanceID,
			Ownership:   settled.Ownership,
		}
	}
	if e.removalProbe != nil {
		probed, err := e.removalProbe.VerifyRemoved(ctx, req.InstanceID, opID)
		if err == nil && e.settlementMatches(probed, req) {
			return &containerexecutor.AbsenceProof{
				Confirmed:   true,
				OperationID: probed.OperationID,
				InstanceID:  probed.InstanceID,
				Ownership:   probed.Ownership,
			}
		}
	}
	return nil
}

func (e *Executor) settlementMatches(s RemovalSettlement, req containerexecutor.InspectRequest) bool {
	return s.Confirmed &&
		s.OperationID != "" &&
		s.OperationID == req.OperationID &&
		s.InstanceID == req.InstanceID &&
		s.Ownership == req.Ownership &&
		s.Ownership.BackendID == e.backendID &&
		s.Ownership.BackendGeneration == e.backendGen
}

func removalKey(instanceID, opID string) string {
	return instanceID + "\x00" + opID
}

type podmanDeviceJSON struct {
	PathOnHost      string `json:"PathOnHost"`
	PathInContainer string `json:"PathInContainer"`
}

type podmanMountJSON struct {
	Type        string   `json:"Type"`
	Source      string   `json:"Source"`
	Destination string   `json:"Destination"`
	Options     []string `json:"Options"`
}

type podmanInspectJSON struct {
	ID           string `json:"Id"`
	Image        string `json:"Image"`
	ImageDigest  string `json:"ImageDigest"`
	OCIRuntime   string `json:"OCIRuntime"`
	Platform     string `json:"Platform"`
	OS           string `json:"Os"`
	Architecture string `json:"Architecture"`
	State        struct {
		Status     string `json:"Status"`
		Pid        int    `json:"Pid"`
		ExitCode   int    `json:"ExitCode"`
		CgroupPath string `json:"CgroupPath"`
		ConmonPid  int    `json:"ConmonPid"`
	} `json:"State"`
	Config struct {
		User       string            `json:"User"`
		Entrypoint []string          `json:"Entrypoint"`
		Env        json.RawMessage   `json:"Env"`
		Labels     map[string]string `json:"Labels"`
		Timeout    int64             `json:"Timeout"`
	} `json:"Config"`
	HostConfig struct {
		CgroupParent   string          `json:"CgroupParent"`
		ReadonlyRootfs *bool           `json:"ReadonlyRootfs"`
		NetworkMode    string          `json:"NetworkMode"`
		Privileged     *bool           `json:"Privileged"`
		CapDrop        []string        `json:"CapDrop"`
		CapAdd         json.RawMessage `json:"CapAdd"`
		SecurityOpt    []string        `json:"SecurityOpt"`
		RestartPolicy  struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		PidMode      string            `json:"PidMode"`
		IpcMode      string            `json:"IpcMode"`
		UTSMode      string            `json:"UTSMode"`
		MountnsMode  string            `json:"MountnsMode"`
		CgroupnsMode string            `json:"CgroupnsMode"`
		CgroupMode   string            `json:"CgroupMode"`
		UsernsMode   string            `json:"UsernsMode"`
		Tmpfs        map[string]string `json:"Tmpfs"`
		NanoCpus     int64             `json:"NanoCpus"`
		Memory       int64             `json:"Memory"`
		MemorySwap   int64             `json:"MemorySwap"`
		PidsLimit    int64             `json:"PidsLimit"`
		Ulimits      []struct {
			Name string `json:"Name"`
			Soft int64  `json:"Soft"`
			Hard int64  `json:"Hard"`
		} `json:"Ulimits"`
		PortBindings json.RawMessage `json:"PortBindings"`
		Devices      json.RawMessage `json:"Devices"`
		Binds        json.RawMessage `json:"Binds"`
		HostSockets  []string        `json:"HostSockets"`
		LogConfig    struct {
			Type   string            `json:"Type"`
			Size   json.RawMessage   `json:"Size"`
			Config map[string]string `json:"Config"`
		} `json:"LogConfig"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Ports json.RawMessage `json:"Ports"`
	} `json:"NetworkSettings"`
	Mounts json.RawMessage `json:"Mounts"`
}

func parsePresentJSON(raw json.RawMessage, dst any) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	return json.Unmarshal(trimmed, dst) == nil
}

func (e *Executor) inspectOne(ctx context.Context, id, operationID string) (containerexecutor.ObservedInstance, bool, error) {
	status, data, err := e.doJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return containerexecutor.ObservedInstance{}, false, err
	}
	if status == http.StatusNotFound {
		return containerexecutor.ObservedInstance{}, false, nil
	}
	if status != http.StatusOK {
		return containerexecutor.ObservedInstance{}, false, fmt.Errorf("podman inspect returned status %d", status)
	}
	var raw podmanInspectJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return containerexecutor.ObservedInstance{}, false, err
	}
	if strings.TrimSpace(raw.Platform) == "" && strings.TrimSpace(raw.OS) == "" && strings.TrimSpace(raw.Architecture) == "" && strings.TrimSpace(raw.Image) != "" {
		if imgStatus, imgData, ierr := e.doJSON(ctx, http.MethodGet, "/images/"+url.PathEscape(raw.Image)+"/json", nil); ierr == nil && imgStatus == http.StatusOK {
			var img struct {
				OS           string `json:"Os"`
				Architecture string `json:"Architecture"`
			}
			if json.Unmarshal(imgData, &img) == nil && strings.TrimSpace(img.OS) != "" && strings.TrimSpace(img.Architecture) != "" {
				raw.OS = img.OS
				raw.Architecture = img.Architecture
			}
		}
	}
	own, proved := parseOwnershipLabels(raw.Config.Labels)

	// Independent exact-bytes verification (never trusts self-written labels).
	var exactEv *ExactBytesEvidence
	if e.exactBytes != nil {
		if ev, verr := e.exactBytes.VerifyContainer(ctx, raw.ID, raw.ImageDigest, raw.Config.Entrypoint); verr == nil {
			exactEv = &ev
		}
	}

	pol := e.buildObservedPolicy(raw, own.OperationDigest, exactEv)
	state := mapPodmanState(raw.State.Status)
	settlement := e.buildSettlementProof(ctx, raw, own, proved, state, operationID)
	return containerexecutor.ObservedInstance{
		InstanceID:      raw.ID,
		Ownership:       own,
		OwnershipProved: proved,
		State:           state,
		ExitCode:        raw.State.ExitCode,
		Policy:          pol,
		Settlement:      settlement,
		CgroupParent:    raw.HostConfig.CgroupParent,
	}, true, nil
}

func (e *Executor) buildSettlementProof(
	ctx context.Context,
	raw podmanInspectJSON,
	own containerexecutor.OwnershipBinding,
	proved bool,
	state containerexecutor.AttemptState,
	operationID string,
) *containerexecutor.SettlementProof {
	if !proved || strings.TrimSpace(raw.ID) == "" || strings.TrimSpace(operationID) == "" || own.BackendID != e.backendID || own.BackendGeneration != e.backendGen {
		return nil
	}
	if state == containerexecutor.StateCreated && raw.Config.Labels[labelOperationID] == operationID {
		return &containerexecutor.SettlementProof{
			Confirmed:   true,
			OperationID: operationID,
			Intent:      containerexecutor.IntentCreate,
			Ownership:   own,
			InstanceID:  raw.ID,
			NoEffect:    false,
		}
	}
	// Only an explicit HTTP 204 Start acknowledgement OR an authoritative backend
	// StartSettlementProbe bound to OperationID, InstanceID, Ownership, and
	// BackendGeneration can settle IntentStart; local dispatch + RUNNING/EXITED
	// observation alone never synthesizes a SettlementProof.
	if state == containerexecutor.StateRunning || state == containerexecutor.StateExited {
		e.mu.Lock()
		rec, ok := e.settledStarts[removalKey(raw.ID, operationID)]
		e.mu.Unlock()
		if ok && rec.Confirmed && rec.OperationID == operationID && rec.InstanceID == raw.ID &&
			rec.Ownership == own && rec.Ownership.BackendID == e.backendID && rec.Ownership.BackendGeneration == e.backendGen {
			return &containerexecutor.SettlementProof{
				Confirmed:   true,
				OperationID: operationID,
				Intent:      containerexecutor.IntentStart,
				Ownership:   own,
				InstanceID:  raw.ID,
				NoEffect:    false,
			}
		}
	}
	if e.startProbe != nil {
		probed, err := e.startProbe.VerifyStarted(ctx, raw.ID, operationID)
		if err == nil && probed.Confirmed && probed.OperationID == operationID &&
			probed.InstanceID == raw.ID && probed.Ownership == own &&
			probed.Ownership.BackendID == e.backendID && probed.Ownership.BackendGeneration == e.backendGen {
			if !probed.NoEffect && (state == containerexecutor.StateRunning || state == containerexecutor.StateExited) {
				return &containerexecutor.SettlementProof{
					Confirmed:   true,
					OperationID: operationID,
					Intent:      containerexecutor.IntentStart,
					Ownership:   own,
					InstanceID:  raw.ID,
					NoEffect:    false,
				}
			}
			if probed.NoEffect && state == containerexecutor.StateCreated {
				return &containerexecutor.SettlementProof{
					Confirmed:   true,
					OperationID: operationID,
					Intent:      containerexecutor.IntentStart,
					Ownership:   own,
					InstanceID:  raw.ID,
					NoEffect:    true,
				}
			}
		}
	}
	// Only an explicit HTTP 204 Stop acknowledgement OR an authoritative
	// backend StopSettlementProbe bound to OperationID, InstanceID, Ownership,
	// and BackendGeneration can settle IntentStop. HTTP 304 ("already stopped")
	// never records a settlement proof.
	if state == containerexecutor.StateExited {
		e.mu.Lock()
		rec, ok := e.settledStops[removalKey(raw.ID, operationID)]
		e.mu.Unlock()
		if ok && rec.Confirmed && !rec.NoEffect && rec.OperationID == operationID && rec.InstanceID == raw.ID &&
			rec.Ownership == own && rec.Ownership.BackendID == e.backendID && rec.Ownership.BackendGeneration == e.backendGen {
			return &containerexecutor.SettlementProof{
				Confirmed:   true,
				OperationID: operationID,
				Intent:      containerexecutor.IntentStop,
				Ownership:   own,
				InstanceID:  raw.ID,
				NoEffect:    false,
			}
		}
	}
	if e.stopProbe != nil {
		probed, err := e.stopProbe.VerifyStopped(ctx, raw.ID, operationID)
		if err == nil && probed.Confirmed && probed.OperationID == operationID &&
			probed.InstanceID == raw.ID && probed.Ownership == own &&
			probed.Ownership.BackendID == e.backendID && probed.Ownership.BackendGeneration == e.backendGen {
			if !probed.NoEffect && state == containerexecutor.StateExited {
				return &containerexecutor.SettlementProof{
					Confirmed:   true,
					OperationID: operationID,
					Intent:      containerexecutor.IntentStop,
					Ownership:   own,
					InstanceID:  raw.ID,
					NoEffect:    false,
				}
			}
			if probed.NoEffect && (state == containerexecutor.StateRunning || state == containerexecutor.StateCreated) {
				return &containerexecutor.SettlementProof{
					Confirmed:   true,
					OperationID: operationID,
					Intent:      containerexecutor.IntentStop,
					Ownership:   own,
					InstanceID:  raw.ID,
					NoEffect:    true,
				}
			}
		}
	}
	return nil
}

func (e *Executor) buildObservedPolicy(raw podmanInspectJSON, opDigest string, exactEv *ExactBytesEvidence) containerexecutor.ObservedPolicy {
	var uid, gid uint32
	if parts := strings.Split(raw.Config.User, ":"); len(parts) == 2 {
		if u, err := strconv.ParseUint(parts[0], 10, 32); err == nil {
			uid = uint32(u)
		}
		if g, err := strconv.ParseUint(parts[1], 10, 32); err == nil {
			gid = uint32(g)
		}
	}
	platform := strings.TrimSpace(raw.Platform)
	if platform == "" && strings.TrimSpace(raw.OS) != "" && strings.TrimSpace(raw.Architecture) != "" {
		platform = strings.TrimSpace(raw.OS) + "/" + strings.TrimSpace(raw.Architecture)
	}
	noNewPrivs := slices.Contains(raw.HostConfig.SecurityOpt, "no-new-privileges=true") || slices.Contains(raw.HostConfig.SecurityOpt, "no-new-privileges")
	var seccompProfile string
	for _, opt := range raw.HostConfig.SecurityOpt {
		if strings.HasPrefix(opt, "seccomp=") {
			seccompProfile = strings.TrimPrefix(opt, "seccomp=")
		} else if strings.HasPrefix(opt, "seccomp:") {
			seccompProfile = strings.TrimPrefix(opt, "seccomp:")
		}
	}
	if seccompProfile == "" && raw.OCIRuntime != "" && raw.HostConfig.Privileged != nil && !*raw.HostConfig.Privileged {
		seccompProfile = "default"
	}

	// Strictly distinguish missing/null fields from explicitly verified empty
	// collections. Missing required evidence fails closed (Enforced = false).
	var envList []string
	envObserved := parsePresentJSON(raw.Config.Env, &envList)

	var capAdd []string
	capAddObserved := parsePresentJSON(raw.HostConfig.CapAdd, &capAdd)

	var rawPortBindings map[string]any
	portBindingsObserved := parsePresentJSON(raw.HostConfig.PortBindings, &rawPortBindings)

	var rawNetPorts map[string]any
	netPortsObserved := parsePresentJSON(raw.NetworkSettings.Ports, &rawNetPorts)

	var rawDevices []podmanDeviceJSON
	devicesObserved := parsePresentJSON(raw.HostConfig.Devices, &rawDevices)

	var rawBinds []string
	bindsObserved := parsePresentJSON(raw.HostConfig.Binds, &rawBinds)

	var rawMounts []podmanMountJSON
	mountsObserved := parsePresentJSON(raw.Mounts, &rawMounts)

	readOnlyObserved := raw.HostConfig.ReadonlyRootfs != nil
	readOnly := readOnlyObserved && *raw.HostConfig.ReadonlyRootfs

	privilegedObserved := raw.HostConfig.Privileged != nil
	privileged := !privilegedObserved || *raw.HostConfig.Privileged

	requiredFieldsObserved := envObserved &&
		capAddObserved &&
		portBindingsObserved &&
		netPortsObserved &&
		devicesObserved &&
		bindsObserved &&
		mountsObserved &&
		readOnlyObserved &&
		privilegedObserved

	var mounts []containerexecutor.MountSpec
	var totalScratch int64
	mountShadowed := false
	hostBinds := append([]string(nil), rawBinds...)
	hostSockets := append([]string(nil), raw.HostConfig.HostSockets...)
	expectedEgress := e.expectedEgressSocket(raw.ID)
	for _, b := range rawBinds {
		if expectedEgress != "" && strings.HasPrefix(b, expectedEgress+":"+ContainerEgressSocketPath) {
			continue
		}
		if looksLikeSocketPath(b) {
			hostSockets = append(hostSockets, b)
		}
	}
	if expectedEgress != "" {
		filtered := hostBinds[:0]
		for _, b := range hostBinds {
			if strings.HasPrefix(b, expectedEgress+":"+ContainerEgressSocketPath) {
				continue
			}
			filtered = append(filtered, b)
		}
		hostBinds = filtered
	}
	for _, m := range rawMounts {
		if expectedEgress != "" && m.Source == expectedEgress && m.Destination == ContainerEgressSocketPath {
			continue
		}
		if mountShadowsPath(m.Destination, e.pin.ExecutablePath) {
			mountShadowed = true
		}
		isTmpfs := m.Type == string(containerexecutor.MountTypeTmpfs) && (m.Source == "" || m.Source == string(containerexecutor.MountTypeTmpfs))
		if !isTmpfs {
			bindDesc := m.Source + ":" + m.Destination
			hostBinds = append(hostBinds, bindDesc)
			if looksLikeSocketPath(m.Source) || looksLikeSocketPath(m.Destination) {
				hostSockets = append(hostSockets, bindDesc)
			}
		}
		ms := containerexecutor.MountSpec{
			Type:   containerexecutor.MountType(m.Type),
			Target: m.Destination,
			NoExec: slices.Contains(m.Options, "noexec"),
			NoSuid: slices.Contains(m.Options, "nosuid"),
			NoDev:  slices.Contains(m.Options, "nodev"),
		}
		if !isTmpfs {
			ms.HostPath = m.Source
		}
		for _, opt := range m.Options {
			if strings.HasPrefix(opt, "size=") {
				if sz, err := strconv.ParseInt(strings.TrimPrefix(opt, "size="), 10, 64); err == nil {
					ms.SizeBytes = sz
					totalScratch += sz
				}
			}
		}
		mounts = append(mounts, ms)
	}
	if len(raw.HostConfig.Tmpfs) > 0 {
		tmpfsTargets := make([]string, 0, len(raw.HostConfig.Tmpfs))
		for target := range raw.HostConfig.Tmpfs {
			tmpfsTargets = append(tmpfsTargets, target)
		}
		sort.Strings(tmpfsTargets)
		for _, target := range tmpfsTargets {
			if mountShadowsPath(target, e.pin.ExecutablePath) {
				mountShadowed = true
			}
			opts := strings.Split(raw.HostConfig.Tmpfs[target], ",")
			ms := containerexecutor.MountSpec{
				Type:   containerexecutor.MountTypeTmpfs,
				Target: target,
				NoExec: slices.Contains(opts, "noexec"),
				NoSuid: slices.Contains(opts, "nosuid"),
				NoDev:  slices.Contains(opts, "nodev"),
			}
			for _, opt := range opts {
				if strings.HasPrefix(opt, "size=") {
					if sz, err := strconv.ParseInt(strings.TrimPrefix(opt, "size="), 10, 64); err == nil {
						ms.SizeBytes = sz
						totalScratch += sz
					}
				}
			}
			mounts = append(mounts, ms)
		}
	}

	var publishedPorts []string
	for k, v := range rawPortBindings {
		if v != nil {
			publishedPorts = append(publishedPorts, k)
		}
	}
	for k, v := range rawNetPorts {
		if v != nil && !slices.Contains(publishedPorts, k) {
			publishedPorts = append(publishedPorts, k)
		}
	}
	sort.Strings(publishedPorts)

	var devices []string
	for _, d := range rawDevices {
		if strings.TrimSpace(d.PathOnHost) != "" || strings.TrimSpace(d.PathInContainer) != "" {
			devices = append(devices, d.PathOnHost+":"+d.PathInContainer)
		}
	}

	var fsize, cpuSecs int64
	for _, ul := range raw.HostConfig.Ulimits {
		switch ul.Name {
		case "RLIMIT_FSIZE":
			fsize = ul.Hard
		case "RLIMIT_CPU":
			cpuSecs = ul.Hard
		}
	}

	// Observed daemon log storage cap (never fabricated from labels).
	rawLogSize, logSizeValid := parseLogConfigSize(raw.HostConfig.LogConfig.Size)
	daemonLogBytes, daemonLogBounded := int64(0), false
	if logSizeValid {
		daemonLogBytes, daemonLogBounded = observedDaemonLogLimit(
			raw.HostConfig.LogConfig.Type,
			rawLogSize,
			raw.HostConfig.LogConfig.Config,
		)
	}

	var wallDeadline time.Duration
	if raw.Config.Timeout > 0 {
		wallDeadline = time.Duration(raw.Config.Timeout) * time.Second
	}

	// Exact-bytes enforcement via independent ExactBytesEvidence (labels are
	// never trusted): pinned manifest -> actual image digest -> executable
	// path & digest -> entrypoint -> read-only rootfs -> zero mount shadowing ->
	// empty env.
	exactBytesOK := exactEv != nil &&
		exactEv.ManifestDigest == e.pin.ManifestDigest &&
		exactEv.ImageDigest == e.pin.ImageDigest &&
		raw.ImageDigest == e.pin.ImageDigest &&
		exactEv.ExecutablePath == e.pin.ExecutablePath &&
		exactEv.ExecutableDigest == e.pin.ExecutableDigest &&
		slices.Equal(exactEv.Entrypoint, e.pin.Entrypoint) &&
		slices.Equal(raw.Config.Entrypoint, e.pin.Entrypoint) &&
		readOnly &&
		!mountShadowed &&
		envObserved &&
		envCleanForRuntime(envList, raw.OCIRuntime, raw.ID)

	swapDisabled := raw.HostConfig.Memory > 0 && raw.HostConfig.MemorySwap == raw.HostConfig.Memory
	return containerexecutor.ObservedPolicy{
		Enforced:         exactBytesOK && daemonLogBounded && requiredFieldsObserved,
		OperationDigest:  opDigest,
		ImageDigest:      raw.ImageDigest,
		Platform:         platform,
		UID:              uid,
		GID:              gid,
		ReadOnlyRootFS:   readOnly,
		Mounts:           mounts,
		CapDropAll:       slices.Contains(raw.HostConfig.CapDrop, "ALL") || hasAllDefaultCapsDropped(raw.HostConfig.CapDrop),
		CapAdd:           capAdd,
		NoNewPrivileges:  noNewPrivs,
		Privileged:       privileged,
		SeccompProfile:   seccompProfile,
		SeccompEnforcing: seccompProfile != "" && !strings.EqualFold(seccompProfile, "unconfined") && !strings.EqualFold(seccompProfile, "none") && !strings.EqualFold(seccompProfile, "disabled"),
		Namespaces: containerexecutor.NamespacePolicy{
			PIDPrivate:    raw.HostConfig.PidMode == "private",
			IPCPrivate:    raw.HostConfig.IpcMode == "private",
			UTSPrivate:    raw.HostConfig.UTSMode == "private",
			MountPrivate:  raw.HostConfig.MountnsMode == "private" || (raw.HostConfig.MountnsMode == "" && raw.OCIRuntime != "" && len(hostBinds) == 0),
			NetPrivate:    raw.HostConfig.NetworkMode == "none",
			UserPrivate:   strings.HasPrefix(raw.HostConfig.UsernsMode, "auto") || (raw.HostConfig.UsernsMode == "" && raw.OCIRuntime != "" && privilegedObserved && !privileged),
			CgroupPrivate: raw.HostConfig.CgroupnsMode == "private" || raw.HostConfig.CgroupMode == "private",
		},
		NetworkMode:    raw.HostConfig.NetworkMode,
		PublishedPorts: publishedPorts,
		HostBinds:      hostBinds,
		HostSockets:    hostSockets,
		Devices:        devices,
		RestartPolicy:  raw.HostConfig.RestartPolicy.Name,
		Limits: containerexecutor.ResourceLimits{
			CPUQuotaNanos:    raw.HostConfig.NanoCpus,
			CPUTimeLimit:     time.Duration(cpuSecs) * time.Second,
			MemoryBytes:      raw.HostConfig.Memory,
			SwapDisabled:     swapDisabled,
			SwapBytes:        0,
			PIDsLimit:        raw.HostConfig.PidsLimit,
			MaxScratchBytes:  totalScratch,
			MaxFileSizeBytes: fsize,
			MaxOutputBytes:   daemonLogBytes,
			WallDeadline:     wallDeadline,
		},
	}
}

func observedDaemonLogLimit(driver string, size int64, opts map[string]string) (int64, bool) {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "k8s-file", "json-file", "local":
	default:
		return 0, false
	}
	var optSize int64
	hasOpt := false
	if raw, ok := opts["max-size"]; ok && strings.TrimSpace(raw) != "" {
		v, err := parseByteSize(raw)
		if err != nil || v <= 0 {
			return 0, false
		}
		optSize = v
		hasOpt = true
	}
	if size < 0 {
		return 0, false
	}
	if size > 0 && hasOpt && size != optSize {
		return 0, false
	}
	effective := size
	if effective == 0 {
		effective = optSize
	}
	if effective <= 0 {
		return 0, false
	}
	return effective, true
}

func parseLogConfigSize(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, true
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err == nil {
		return n, n >= 0
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		if strings.TrimSpace(s) == "" || strings.TrimSpace(s) == "0B" {
			return 0, true
		}
		v, perr := parseByteSize(s)
		if perr != nil {
			return 0, false
		}
		return v, true
	}
	return 0, false
}

var defaultPodmanDroppedCaps = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT",
}

func hasAllDefaultCapsDropped(capDrop []string) bool {
	if len(capDrop) < len(defaultPodmanDroppedCaps) {
		return false
	}
	for _, want := range defaultPodmanDroppedCaps {
		if !slices.Contains(capDrop, want) {
			return false
		}
	}
	return true
}

func parseByteSize(s string) (int64, error) {
	v := strings.TrimSpace(strings.ToLower(s))
	var mult float64 = 1
	switch {
	case strings.HasSuffix(v, "kib"):
		mult = 1 << 10
		v = strings.TrimSuffix(v, "kib")
	case strings.HasSuffix(v, "mib"):
		mult = 1 << 20
		v = strings.TrimSuffix(v, "mib")
	case strings.HasSuffix(v, "gib"):
		mult = 1 << 30
		v = strings.TrimSuffix(v, "gib")
	case strings.HasSuffix(v, "kb"):
		mult = 1000
		v = strings.TrimSuffix(v, "kb")
	case strings.HasSuffix(v, "mb"):
		mult = 1000 * 1000
		v = strings.TrimSuffix(v, "mb")
	case strings.HasSuffix(v, "gb"):
		mult = 1000 * 1000 * 1000
		v = strings.TrimSuffix(v, "gb")
	case strings.HasSuffix(v, "k"):
		mult = 1 << 10
		v = strings.TrimSuffix(v, "k")
	case strings.HasSuffix(v, "m"):
		mult = 1 << 20
		v = strings.TrimSuffix(v, "m")
	case strings.HasSuffix(v, "g"):
		mult = 1 << 30
		v = strings.TrimSuffix(v, "g")
	case strings.HasSuffix(v, "b"):
		mult = 1
		v = strings.TrimSuffix(v, "b")
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || f <= 0 {
		return 0, fmt.Errorf("invalid byte size %q", s)
	}
	return int64(f * mult), nil
}

func envCleanForRuntime(envList []string, ociRuntime, containerID string) bool {
	if len(envList) == 0 {
		return true
	}
	if ociRuntime == "" || len(containerID) < 12 {
		return false
	}
	wantHost := "HOSTNAME=" + containerID[:12]
	for _, entry := range envList {
		if entry != "HOME=/" && entry != wantHost {
			return false
		}
	}
	return true
}

func looksLikeSocketPath(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, ".sock") || strings.Contains(low, "podman.sock") || strings.Contains(low, "docker.sock")
}

func (e *Executor) Stop(ctx context.Context, req containerexecutor.StopRequest) (containerexecutor.StopResult, error) {
	if err := e.checkFence(req.Ownership); err != nil {
		return containerexecutor.StopResult{}, err
	}
	if strings.TrimSpace(req.InstanceID) == "" {
		return containerexecutor.StopResult{}, containerexecutor.ErrIdentityMismatch
	}
	status, _, err := e.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(req.InstanceID)+"/stop?timeout=2", nil)
	if err != nil {
		return containerexecutor.StopResult{}, err
	}
	if status != http.StatusNoContent && status != http.StatusNotModified {
		return containerexecutor.StopResult{}, fmt.Errorf("podman stop returned status %d", status)
	}
	// Only HTTP 204 proves this exact Stop operation stopped the container.
	// HTTP 304 ("already stopped") is idempotent but does not prove OperationID
	// caused the stop, nor does it authorize a second Stop or retry.
	if status == http.StatusNoContent && strings.TrimSpace(req.OperationID) != "" {
		e.mu.Lock()
		e.settledStops[removalKey(req.InstanceID, req.OperationID)] = StopSettlement{
			Confirmed:   true,
			OperationID: req.OperationID,
			InstanceID:  req.InstanceID,
			Ownership:   req.Ownership,
			NoEffect:    false,
		}
		e.mu.Unlock()
	}
	e.disarmMonitorNonBlocking(req.InstanceID)
	return containerexecutor.StopResult{InstanceID: req.InstanceID}, nil
}

// Wait waits for the container to exit and retrieves bounded output.
//   - When an armed pre-Start CPU monitor is active, Wait supervises alongside it.
//     If Wait errors first while the workload may still be active, the monitor
//     stays alive.
//   - When no active monitor is attached (e.g., after Wait #1 detached it on
//     normal exit, after Stop, or after worker recovery), Wait positively verifies
//     via backend inspect that the owned instance is EXITED before collecting
//     output; active or ambiguous instances are never assumed stopped.
func (e *Executor) Wait(ctx context.Context, req containerexecutor.WaitRequest) (containerexecutor.WaitResult, error) {
	if err := e.checkFence(req.Ownership); err != nil {
		return containerexecutor.WaitResult{}, err
	}
	if strings.TrimSpace(req.InstanceID) == "" {
		return containerexecutor.WaitResult{}, containerexecutor.ErrIdentityMismatch
	}
	am := e.getMonitor(req.InstanceID)
	if am == nil {
		obs, found, err := e.inspectOne(ctx, req.InstanceID, "")
		if err != nil {
			return containerexecutor.WaitResult{}, fmt.Errorf("%w: inspect before unmonitored wait failed: %v", ErrCPUMonitorFailed, err)
		}
		if !found {
			return containerexecutor.WaitResult{}, fmt.Errorf("%w: instance %q absent before unmonitored wait", ErrCPUMonitorFailed, req.InstanceID)
		}
		if !obs.OwnershipProved || obs.InstanceID == "" || obs.InstanceID != req.InstanceID || obs.Ownership != req.Ownership {
			return containerexecutor.WaitResult{}, containerexecutor.ErrIdentityMismatch
		}
		if obs.State != containerexecutor.StateExited {
			return containerexecutor.WaitResult{}, fmt.Errorf("%w: instance state is %s (active or ambiguous), refusing unmonitored wait", ErrCPUMonitorFailed, obs.State)
		}
		return e.waitRaw(ctx, req)
	}
	if merr := am.getErr(); merr != nil {
		return containerexecutor.WaitResult{}, merr
	}

	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()

	type waitOut struct {
		res containerexecutor.WaitResult
		err error
	}
	waitCh := make(chan waitOut, 1)
	go func() {
		r, werr := e.waitRaw(waitCtx, req)
		waitCh <- waitOut{res: r, err: werr}
	}()

	select {
	case w := <-waitCh:
		if w.err != nil {
			// Wait failed first while workload may still be active: keep the
			// pre-Start armed monitor running to enforce CPU limits fail-closed.
			return containerexecutor.WaitResult{}, w.err
		}
		// Workload exited cleanly: verify backend exited state before releasing
		// monitor only after exit is confirmed, and return Wait result.
		e.disarmMonitorNonBlocking(req.InstanceID)
		<-am.done
		if merr := am.getErr(); merr != nil {
			return containerexecutor.WaitResult{}, merr
		}
		return w.res, nil
	case <-am.triggerCh:
		cancelWait()
		<-waitCh
		<-am.firstTryDone
		return containerexecutor.WaitResult{}, am.getErr()
	}
}

func (e *Executor) waitRaw(ctx context.Context, req containerexecutor.WaitRequest) (containerexecutor.WaitResult, error) {
	if err := e.checkFence(req.Ownership); err != nil {
		return containerexecutor.WaitResult{}, err
	}
	if strings.TrimSpace(req.InstanceID) == "" {
		return containerexecutor.WaitResult{}, containerexecutor.ErrIdentityMismatch
	}
	status, data, err := e.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(req.InstanceID)+"/wait", nil)
	if err != nil {
		return containerexecutor.WaitResult{}, err
	}
	if status != http.StatusOK {
		return containerexecutor.WaitResult{}, fmt.Errorf("podman wait returned status %d", status)
	}
	var exitCode int
	if err := json.Unmarshal(data, &exitCode); err != nil {
		return containerexecutor.WaitResult{}, fmt.Errorf("parse podman wait exit code: %w", err)
	}

	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = 1
	}
	logReq, err := http.NewRequestWithContext(ctx, http.MethodGet, e.endpoint("/containers/"+url.PathEscape(req.InstanceID)+"/logs?stdout=true&stderr=true"), nil)
	if err != nil {
		return containerexecutor.WaitResult{}, err
	}
	logResp, err := e.client.Do(logReq)
	if err != nil {
		return containerexecutor.WaitResult{}, err
	}
	defer logResp.Body.Close()
	if logResp.StatusCode != http.StatusOK {
		return containerexecutor.WaitResult{}, fmt.Errorf("podman logs returned status %d", logResp.StatusCode)
	}
	// Bound read at transport boundary in addition to daemon-side log caps.
	rawLogs, err := io.ReadAll(io.LimitReader(logResp.Body, maxOut+4096))
	if err != nil {
		return containerexecutor.WaitResult{}, err
	}
	unwrapped := unwrapMuxStream(rawLogs)
	reported := int64(len(unwrapped))
	if reported > maxOut {
		unwrapped = unwrapped[:maxOut]
	}
	return containerexecutor.WaitResult{
		InstanceID:  req.InstanceID,
		ExitCode:    exitCode,
		Output:      unwrapped,
		OutputBytes: reported,
	}, nil
}

func (e *Executor) Remove(ctx context.Context, req containerexecutor.RemoveRequest) (containerexecutor.RemoveResult, error) {
	if err := e.checkFence(req.Ownership); err != nil {
		return containerexecutor.RemoveResult{}, err
	}
	if strings.TrimSpace(req.InstanceID) == "" || strings.TrimSpace(req.OperationID) == "" {
		return containerexecutor.RemoveResult{}, containerexecutor.ErrIdentityMismatch
	}
	status, _, err := e.doJSON(ctx, http.MethodDelete, "/containers/"+url.PathEscape(req.InstanceID)+"?v=true", nil)
	if err != nil {
		return containerexecutor.RemoveResult{}, err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return containerexecutor.RemoveResult{}, fmt.Errorf("podman remove returned status %d", status)
	}
	// Record operation- and generation-bound settlement ONLY after explicit 2xx
	// daemon acknowledgement. Lost Remove replies record nothing.
	e.disarmMonitorNonBlocking(req.InstanceID)
	e.mu.Lock()
	e.settledRemovals[removalKey(req.InstanceID, req.OperationID)] = RemovalSettlement{
		Confirmed:   true,
		OperationID: req.OperationID,
		InstanceID:  req.InstanceID,
		Ownership:   req.Ownership,
	}
	e.mu.Unlock()
	return containerexecutor.RemoveResult{InstanceID: req.InstanceID}, nil
}

func parseOwnershipLabels(lbls map[string]string) (containerexecutor.OwnershipBinding, bool) {
	if len(lbls) == 0 {
		return containerexecutor.OwnershipBinding{}, false
	}
	epoch, err1 := strconv.Atoi(lbls[labelEpoch])
	gen, err2 := strconv.ParseUint(lbls[labelBackendGen], 10, 64)
	if err1 != nil || err2 != nil {
		return containerexecutor.OwnershipBinding{}, false
	}
	own := containerexecutor.OwnershipBinding{
		JobID:             lbls[labelJobID],
		AttemptID:         lbls[labelAttemptID],
		Epoch:             epoch,
		OperationDigest:   lbls[labelOpDigest],
		BackendID:         lbls[labelBackendID],
		BackendGeneration: gen,
	}
	if err := containerexecutor.ValidateOwnership(own); err != nil {
		return containerexecutor.OwnershipBinding{}, false
	}
	return own, true
}

func mapPodmanState(s string) containerexecutor.AttemptState {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "created", "configured":
		return containerexecutor.StateCreated
	case "running":
		return containerexecutor.StateRunning
	case "stopping":
		return containerexecutor.StateStopping
	case "exited", "stopped":
		return containerexecutor.StateExited
	case "removing":
		return containerexecutor.StateRemoving
	default:
		return containerexecutor.StateUnknown
	}
}

// mountShadowsPath returns true if mountTarget equals targetPath or is an
// ancestor directory that would hide/replace targetPath inside the container.
func mountShadowsPath(mountTarget, targetPath string) bool {
	mt := path.Clean(mountTarget)
	tp := path.Clean(targetPath)
	if mt == "/" || mt == tp {
		return true
	}
	return strings.HasPrefix(tp, mt+"/")
}

func unwrapMuxStream(raw []byte) []byte {
	if len(raw) < 8 || (raw[0] != 1 && raw[0] != 2) || raw[1] != 0 || raw[2] != 0 || raw[3] != 0 {
		return raw
	}
	var out bytes.Buffer
	pos := 0
	for pos+8 <= len(raw) {
		stream := raw[pos]
		if (stream != 1 && stream != 2) || raw[pos+1] != 0 || raw[pos+2] != 0 || raw[pos+3] != 0 {
			return raw
		}
		n := int(binary.BigEndian.Uint32(raw[pos+4 : pos+8]))
		pos += 8
		if n < 0 || pos+n > len(raw) {
			return raw
		}
		out.Write(raw[pos : pos+n])
		pos += n
	}
	if pos != len(raw) {
		return raw
	}
	return out.Bytes()
}

func isSHA256Digest(s string) bool {
	if !strings.HasPrefix(s, "sha256:") || len(s) != 7+64 {
		return false
	}
	for _, r := range s[7:] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}
