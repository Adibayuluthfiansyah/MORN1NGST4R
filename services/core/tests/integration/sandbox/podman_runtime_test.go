//go:build linux

package sandbox_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/evidencefile"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/podmanexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/recoverymarker"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/sandboxrunner"
	appjob "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/recovery"
	appscope "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/platform/systemd"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/tests/integration/pgtest"
)

func TestMain(m *testing.M) {
	if os.Getenv("MORNINGSTAR_REQUIRE_PODMAN_RUNTIME_TESTS") == "1" && os.Getenv("MORNINGSTAR_RUNTIME_SUBPROCESS_CFG") == "" {
		os.Exit(pgtest.Run(m))
	}
	os.Exit(m.Run())
}

const (
	inertFixtureRelPath   = ".local/m8-antigravity-handoff/evidence/m8-podman-ns.FjSbTxli/fixture.oci.tar"
	inertFixtureTarSHA256 = "f8573172d7cb09eac4bb156e479887df8f8ff95f2c0f1f5df23b3283ed0921ee"
	inertManifestDigest   = "sha256:c69e3e4207a767ebeaded3e48b6b7d12d43d40e08a133efa84afc66a8fe05287"
	inertExecPath         = "/fixture"
	inertExecDigest       = "sha256:3baa5ef55aabc564f9e4827ad080f6e58687ebd7ef3332a8f11c4411337278e5"
	hostSeccompProfile    = "/usr/share/containers/seccomp.json"
)

type runtimePodmanDaemon struct {
	workDir    string
	session    string
	sockPath   string
	uri        string
	imageID    string
	serviceCmd *exec.Cmd
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "AGENTS.md")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate repository root")
		}
		dir = parent
	}
}

func startDisposablePodman(t *testing.T) *runtimePodmanDaemon {
	t.Helper()
	repoRoot := findRepoRoot(t)
	fixturePath := filepath.Join(repoRoot, inertFixtureRelPath)
	rawTar, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read pinned inert fixture %q: %v", fixturePath, err)
	}
	sum := sha256.Sum256(rawTar)
	if got := hex.EncodeToString(sum[:]); got != inertFixtureTarSHA256 {
		t.Fatalf("fixture tar sha256 = %s, want %s", got, inertFixtureTarSHA256)
	}
	if _, err := os.Stat(hostSeccompProfile); err != nil {
		t.Fatalf("host seccomp profile %q unavailable: %v", hostSeccompProfile, err)
	}

	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = fmt.Sprintf("/run/user/%d", os.Geteuid())
	}
	workDir, err := os.MkdirTemp(runtimeDir, "m8runtime.")
	if err != nil {
		t.Fatalf("mktemp in XDG_RUNTIME_DIR: %v", err)
	}
	if err := os.Chmod(workDir, 0o700); err != nil {
		t.Fatalf("chmod workDir: %v", err)
	}
	session := filepath.Base(workDir)
	sockPath := filepath.Join(workDir, "p.sock")
	uri := "unix://" + sockPath

	logFile, err := os.OpenFile(filepath.Join(workDir, "service.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	svcCmd := exec.Command("/usr/bin/systemd-run",
		"--user", "--unit="+session, "--collect", "--wait", "--pipe", "--quiet",
		"--property=Delegate=yes",
		"/usr/bin/timeout", "240s",
		"podman", "--root", filepath.Join(workDir, "storage"),
		"--runroot", filepath.Join(workDir, "run"),
		"--storage-driver=vfs",
		"--events-backend=file",
		"system", "service", "--time=0", uri,
	)
	svcCmd.Stdout = logFile
	svcCmd.Stderr = logFile
	if err := svcCmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start disposable podman service: %v", err)
	}

	d := &runtimePodmanDaemon{
		workDir:    workDir,
		session:    session,
		sockPath:   sockPath,
		uri:        uri,
		serviceCmd: svcCmd,
	}

	t.Cleanup(func() {
		if _, err := os.Stat(sockPath); err == nil {
			out, perr := exec.Command("podman", "--remote", "--url", uri, "ps", "-aq").CombinedOutput()
			if perr != nil {
				t.Errorf("teardown ps -aq failed: %v (%s)", perr, string(out))
			} else if strings.TrimSpace(string(out)) != "" {
				t.Errorf("teardown found leftover containers: %s", strings.TrimSpace(string(out)))
			}
			if d.imageID != "" {
				_, _ = exec.Command("podman", "--remote", "--url", uri, "rmi", d.imageID).CombinedOutput()
			}
		}
		_, _ = exec.Command("/usr/bin/systemctl", "--user", "stop", session+".service").CombinedOutput()
		_ = svcCmd.Wait()
		_ = logFile.Close()

		if uout, uerr := exec.Command("/usr/bin/systemctl", "--user", "list-units", "--all", "--no-legend", "morningstarm8*").CombinedOutput(); uerr == nil {
			if strings.TrimSpace(string(uout)) != "" {
				t.Errorf("teardown found leftover morningstarm8 units:\n%s", string(uout))
			}
		}

		_ = filepath.Walk(workDir, func(p string, info os.FileInfo, werr error) error {
			if werr == nil && info != nil {
				if info.IsDir() {
					_ = os.Chmod(p, 0o700)
				} else if info.Mode().IsRegular() {
					_ = os.Chmod(p, 0o600)
				}
			}
			return nil
		})
		if err := os.RemoveAll(workDir); err != nil {
			t.Errorf("remove disposable workspace %q: %v", workDir, err)
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if fi, err := os.Lstat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
			if err := os.Chmod(sockPath, 0o600); err != nil {
				t.Fatalf("chmod socket 0600: %v", err)
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	fi, err := os.Lstat(sockPath)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		svcLog, _ := os.ReadFile(filepath.Join(workDir, "service.log"))
		t.Fatalf("disposable podman socket %q not ready (err=%v, log=%s)", sockPath, err, string(svcLog))
	}

	infoOut, err := exec.Command("podman", "--remote", "--url", uri, "info", "--format", "json").Output()
	if err != nil {
		t.Fatalf("podman info: %v", err)
	}
	var info struct {
		Host struct {
			Security struct {
				Rootless bool `json:"rootless"`
			} `json:"security"`
			CgroupVersion     string   `json:"cgroupVersion"`
			CgroupControllers []string `json:"cgroupControllers"`
		} `json:"host"`
	}
	if err := json.Unmarshal(infoOut, &info); err != nil {
		t.Fatalf("parse podman info: %v", err)
	}
	hasCPU := false
	for _, c := range info.Host.CgroupControllers {
		if c == "cpu" {
			hasCPU = true
		}
	}
	if !info.Host.Security.Rootless || info.Host.CgroupVersion != "v2" || !hasCPU {
		t.Fatalf("host podman missing rootless/cgroupv2/cpu: %+v", info.Host)
	}

	if out, err := exec.Command("podman", "--remote", "--url", uri, "load", "--input", fixturePath).CombinedOutput(); err != nil {
		t.Fatalf("podman load: %v (%s)", err, string(out))
	}
	digOut, err := exec.Command("podman", "--remote", "--url", uri, "image", "inspect", "--format", "{{.Digest}}", "localhost/m8-namespace-fixture:probe").Output()
	if err != nil {
		t.Fatalf("image inspect digest: %v", err)
	}
	if got := strings.TrimSpace(string(digOut)); got != inertManifestDigest {
		t.Fatalf("loaded image digest = %q, want %q", got, inertManifestDigest)
	}
	idOut, err := exec.Command("podman", "--remote", "--url", uri, "image", "inspect", "--format", "{{.Id}}", "localhost/m8-namespace-fixture:probe").Output()
	if err != nil {
		t.Fatalf("image inspect id: %v", err)
	}
	d.imageID = strings.TrimSpace(string(idOut))
	return d
}

// realOnDiskExactBytesVerifier independently extracts and SHA-256 hashes the
// actual executable binary from that exact container via Podman's container
// archive API (never copying digests from the pin and refusing symlinks).
type realOnDiskExactBytesVerifier struct {
	uri        string
	storageDir string
}

func (v realOnDiskExactBytesVerifier) VerifyContainer(ctx context.Context, containerID, observedImageDigest string, observedEntrypoint []string) (podmanexecutor.ExactBytesEvidence, error) {
	if len(observedEntrypoint) == 0 || !strings.HasPrefix(observedEntrypoint[0], "/") {
		return podmanexecutor.ExactBytesEvidence{}, errors.New("missing absolute entrypoint")
	}
	execPath := filepath.Clean(observedEntrypoint[0])
	out, err := exec.CommandContext(ctx, "podman", "--remote", "--url", v.uri, "inspect", "--format", "{{.ImageDigest}}", containerID).Output()
	if err != nil {
		return podmanexecutor.ExactBytesEvidence{}, fmt.Errorf("inspect container image: %w", err)
	}
	gotDigest := strings.TrimSpace(string(out))
	if gotDigest != observedImageDigest {
		return podmanexecutor.ExactBytesEvidence{}, fmt.Errorf("observed image digest mismatch: %q vs %q", gotDigest, observedImageDigest)
	}
	tarBytes, err := exec.CommandContext(ctx, "podman", "--remote", "--url", v.uri, "cp", containerID+":"+execPath, "-").Output()
	if err != nil {
		return podmanexecutor.ExactBytesEvidence{}, fmt.Errorf("extract container executable %q: %w", execPath, err)
	}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	hdr, err := tr.Next()
	if err != nil {
		return podmanexecutor.ExactBytesEvidence{}, fmt.Errorf("read executable tar header: %w", err)
	}
	if hdr.Typeflag != tar.TypeReg {
		return podmanexecutor.ExactBytesEvidence{}, fmt.Errorf("executable %q is not a regular file (type=%d)", execPath, hdr.Typeflag)
	}
	h := sha256.New()
	if _, err := io.Copy(h, tr); err != nil {
		return podmanexecutor.ExactBytesEvidence{}, fmt.Errorf("hash executable bytes: %w", err)
	}
	foundHash := "sha256:" + hex.EncodeToString(h.Sum(nil))
	return podmanexecutor.ExactBytesEvidence{
		ManifestDigest:   gotDigest,
		ImageDigest:      gotDigest,
		ExecutablePath:   execPath,
		ExecutableDigest: foundHash,
		Entrypoint:       append([]string(nil), observedEntrypoint...),
	}, nil
}

type runtimeStaticScopeInputs struct {
	mu      sync.Mutex
	entries map[string]outbound.ScopeInput
}

func (s *runtimeStaticScopeInputs) Load(_ context.Context, j outbound.JobRecord) (outbound.ScopeInput, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	in, ok := s.entries[j.ID]
	if !ok {
		return outbound.ScopeInput{}, fmt.Errorf("missing scope input for job %s", j.ID)
	}
	return in, nil
}

type runtimePodmanLayerProbe struct {
	uri string
}

func (p runtimePodmanLayerProbe) Probe(ctx context.Context, _ sandboxrunner.HardenedPolicy) (sandboxrunner.RuntimeCapabilities, error) {
	out, err := exec.CommandContext(ctx, "podman", "--remote", "--url", p.uri, "info", "--format", "json").Output()
	if err != nil {
		return sandboxrunner.RuntimeCapabilities{}, err
	}
	var info struct {
		Host struct {
			Security struct {
				Rootless          bool   `json:"rootless"`
				SeccompEnabled    bool   `json:"seccompEnabled"`
				SeccompPolicyPath string `json:"seccompProfilePath"`
			} `json:"security"`
			CgroupVersion     string   `json:"cgroupVersion"`
			CgroupControllers []string `json:"cgroupControllers"`
			OCIRuntime        struct {
				Name string `json:"name"`
			} `json:"ociRuntime"`
		} `json:"host"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return sandboxrunner.RuntimeCapabilities{}, err
	}
	hasCPU, hasMem, hasPids := false, false, false
	for _, c := range info.Host.CgroupControllers {
		switch c {
		case "cpu":
			hasCPU = true
		case "memory":
			hasMem = true
		case "pids":
			hasPids = true
		}
	}
	seccompOK := info.Host.Security.SeccompEnabled
	if seccompOK {
		rawSec, rerr := os.ReadFile(hostSeccompProfile)
		var parsed map[string]any
		seccompOK = rerr == nil && json.Unmarshal(rawSec, &parsed) == nil && parsed["defaultAction"] != nil
	}
	ociOK := info.Host.OCIRuntime.Name == "runc" || info.Host.OCIRuntime.Name == "crun"
	limitsOK := info.Host.CgroupVersion == "v2" && hasCPU && hasMem && hasPids
	return sandboxrunner.RuntimeCapabilities{
		RuntimeAvailable:    ociOK,
		RootlessUserNS:      info.Host.Security.Rootless,
		Seccomp:             seccompOK,
		ReadOnlyRootFS:      ociOK,
		CapDropAll:          ociOK,
		NoNewPrivileges:     ociOK,
		PrivateNamespaces:   ociOK && info.Host.Security.Rootless,
		NetworkNone:         ociOK,
		ResourceLimits:      limitsOK,
		BoundedTmpfsScratch: ociOK,
		Detail:              "podman 6.1.4 rootless cgroupv2 (" + info.Host.OCIRuntime.Name + ")",
	}, nil
}

type runtimeSimpleRedactor struct{}

func (runtimeSimpleRedactor) Redact(_ context.Context, raw []byte, _ bool) ([]byte, bool, error) {
	return raw, false, nil
}

type runtimeSubprocessCfg struct {
	HoldStartResult bool
	PGSocketDir     string `json:"pg_socket_dir"`
	PodmanSock      string `json:"podman_sock"`
	PodmanURI       string `json:"podman_uri"`
	StorageDir      string `json:"storage_dir"`
	ImageID         string `json:"image_id"`
	EvidenceDir     string `json:"evidence_dir"`
	MarkerDir       string `json:"marker_dir"`
	ProgramID       string `json:"program_id"`
	AssessmentID    string `json:"assessment_id"`
	ScopeID         string `json:"scope_id"`
	ValidationID    string `json:"validation_id"`
	PolicyHash      string `json:"policy_hash"`
	JobID           string `json:"job_id"`
}

func buildRuntimePolicy() sandboxrunner.HardenedPolicy {
	return sandboxrunner.HardenedPolicy{
		ImageDigest:      inertManifestDigest,
		Platform:         "linux/amd64",
		UID:              1000,
		GID:              1000,
		ReadOnlyRootFS:   true,
		Mounts:           []sandboxrunner.MountSpec{{Type: "tmpfs", Target: "/tmp", SizeBytes: 16 << 20, NoExec: true, NoSuid: true, NoDev: true}},
		CapDropAll:       true,
		NoNewPrivileges:  true,
		SeccompProfile:   "default",
		SeccompEnforcing: true,
		Namespaces: sandboxrunner.NamespacePolicy{
			PIDPrivate: true, IPCPrivate: true, UTSPrivate: true,
			MountPrivate: true, NetPrivate: true, UserPrivate: true, CgroupPrivate: true,
		},
		NetworkMode:   "none",
		RestartPolicy: "no",
		Limits: sandboxrunner.ResourceLimits{
			CPUQuotaNanos:    250_000_000,
			CPUTimeLimit:     12 * time.Second,
			MemoryBytes:      32 << 20,
			SwapDisabled:     true,
			PIDsLimit:        16,
			MaxScratchBytes:  16 << 20,
			MaxFileSizeBytes: 1 << 20,
			MaxOutputBytes:   1_000_000,
			WallDeadline:     25 * time.Second,
		},
	}
}

func buildRuntimeOperation(assessmentID string) (operation.Operation, error) {
	return operation.New(operation.Spec{
		AssessmentID:   assessmentID,
		ToolKey:        "inert-fixture",
		Kind:           "sandbox-probe",
		Category:       operation.CategoryPassiveRecon,
		Target:         "inert.example.test",
		Port:           443,
		ManifestDigest: sha256.Sum256([]byte(inertManifestDigest)),
		Limits:         operation.Limits{MaxConcurrency: 1, MaxDuration: 25 * time.Second, RequestsPerMinute: 1},
	})
}

// TestRuntimePodmanWorkerSubprocess is the real separate OS worker process
// spawned by TestRuntimePodmanGSandboxAndGRevoke to prove cross-process SIGKILL
// G-revoke without any in-process state sharing or manual journal editing.
func TestRuntimePodmanWorkerSubprocess(t *testing.T) {
	rawCfg := os.Getenv("MORNINGSTAR_RUNTIME_SUBPROCESS_CFG")
	if rawCfg == "" || os.Getenv("MORNINGSTAR_REQUIRE_PODMAN_RUNTIME_TESTS") != "1" {
		return
	}
	var cfg runtimeSubprocessCfg
	if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
		t.Fatalf("parse subprocess cfg: %v", err)
	}
	policyHashBytes, err := hex.DecodeString(cfg.PolicyHash)
	if err != nil || len(policyHashBytes) != 32 {
		t.Fatalf("invalid policy hash")
	}

	wdb, err := persistence.Open(t.Context(), cfg.PGSocketDir, persistence.RoleWorker, 4)
	if err != nil {
		t.Fatalf("open worker db: %v", err)
	}
	defer wdb.Close()
	adb, err := persistence.Open(t.Context(), cfg.PGSocketDir, persistence.RoleAPI, 2)
	if err != nil {
		t.Fatalf("open api db: %v", err)
	}
	defer adb.Close()

	markers, err := recoverymarker.New(cfg.MarkerDir)
	if err != nil {
		t.Fatal(err)
	}
	recSvc := recovery.NewService(recovery.Deps{
		Markers: markers, Repo: adb.Recovery(), NewID: ids.New, Now: time.Now,
	})
	if st, err := recSvc.Check(t.Context()); err != nil || st.Required {
		t.Fatalf("subprocess recovery.Check = (%+v, %v)", st, err)
	}

	evFiles, err := evidencefile.New(cfg.EvidenceDir, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = evFiles.Close() }()

	slices, err := systemd.NewSliceController()
	if err != nil {
		t.Fatal(err)
	}
	journalPG := wdb.ContainerJournal()
	durableStore, err := bootstrap.NewDurableAttemptStore(journalPG)
	if err != nil {
		t.Fatal(err)
	}
	durableEvSink, err := bootstrap.NewDurableEvidenceSink(evFiles, journalPG, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	pin := podmanexecutor.ExactBytesPin{
		ManifestDigest:   inertManifestDigest,
		ImageDigest:      inertManifestDigest,
		ImageRef:         cfg.ImageID,
		ExecutablePath:   inertExecPath,
		ExecutableDigest: inertExecDigest,
		Entrypoint:       []string{inertExecPath},
	}
	monCtx, cancelMon := context.WithCancel(t.Context())
	defer cancelMon()
	var coord *containerexecutor.Coordinator
	podExec, err := podmanexecutor.New(podmanexecutor.Config{
		SocketPath:         cfg.PodmanSock,
		BackendID:          "podman-rootless-runtime",
		BackendGeneration:  1,
		ExpectedPin:        pin,
		ExactBytesVerifier: realOnDiskExactBytesVerifier{uri: cfg.PodmanURI, storageDir: cfg.StorageDir},
		Anchors:            slices,
		CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
			Limit:          12 * time.Second,
			QuotaPeriod:    100 * time.Millisecond,
			SampleInterval: 100 * time.Millisecond,
			ReadTimeout:    200 * time.Millisecond,
			StopGrace:      3 * time.Second,
			CPUQuotaCores:  0.25,
			Reader:         podmanexecutor.FileCgroupCPUReader{},
			CgroupPath:     func(id string) (string, error) { return "", fmt.Errorf("anchor required for %s", id) },
			ContainCgroup:  func(ctx context.Context, _, cgPath, _ string) error { return podmanexecutor.FreezeCgroup(ctx, cgPath) },
			ReadyCheck: func(ctx context.Context, _, cgPath string) error {
				_, rerr := (podmanexecutor.FileCgroupCPUReader{}).ReadUsageUsec(ctx, cgPath)
				return rerr
			},
			MonitorContext: monCtx,
			OnStop: func(ctx context.Context, own containerexecutor.OwnershipBinding, instanceID, _ string) error {
				_, serr := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
					OperationID: "sub-mon-stop-" + own.AttemptID, Ownership: own, InstanceID: instanceID,
				})
				return serr
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var executor containerexecutor.ContainerExecutor = podExec
	if cfg.HoldStartResult {
		executor = heldStartResultExecutor{Executor: podExec}
	}
	coordCfg := containerexecutor.CoordinatorConfig{
		Executor: executor, Store: durableStore, Evidence: durableEvSink,
		Redactor: runtimeSimpleRedactor{}, Now: time.Now, OpTimeout: 10 * time.Second,
	}
	coord, err = containerexecutor.NewCoordinator(coordCfg)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := bootstrap.NewSandboxController(coordCfg)
	if err != nil {
		t.Fatal(err)
	}
	srPolicy := buildRuntimePolicy()
	runner, err := sandboxrunner.New(sandboxrunner.Config{
		Backend:        outbound.BackendIdentity{ID: "podman-rootless-runtime", Generation: 1},
		Policy:         srPolicy,
		Probe:          runtimePodmanLayerProbe{uri: cfg.PodmanURI},
		Controller:     ctrl,
		Now:            time.Now,
		CleanupTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	rule, err := scope.NewRule(scope.KindDomain, false, "inert.example.test", "443", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	op, err := buildRuntimeOperation(cfg.AssessmentID)
	if err != nil {
		t.Fatal(err)
	}
	scopeInputs := &runtimeStaticScopeInputs{entries: map[string]outbound.ScopeInput{
		cfg.JobID: {
			Operation:  op,
			Rules:      scope.RuleSet{rule},
			Policy:     scope.PolicyState{ScopeVersionID: cfg.ScopeID, PolicySnapshot: [32]byte(policyHashBytes)},
			Validation: scope.ValidationState{ID: cfg.ValidationID, Current: true},
		},
	}}
	auditPolicy := audit.RetryPolicy{MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second}
	auditSink, err := wdb.AuditSink(auditPolicy, nil)
	if err != nil {
		t.Fatal(err)
	}
	jobsStore := wdb.Jobs()
	evaluator := appscope.New(appscope.Deps{
		Inputs: scopeInputs, Decisions: jobsStore, Audit: auditSink, NewID: ids.New, Now: time.Now,
	})
	worker, err := appjob.New(appjob.Deps{
		Store: jobsStore, Uses: wdb.ApprovalUses(), Tx: wdb.Transactor(),
		Evaluator: evaluator, Runner: runner, Alerts: wdb.SystemAlerts(),
		Audit: auditSink, Recovery: recSvc, Timing: job.DefaultTiming(),
		WorkerID: "worker-subprocess-1", ClaimPoll: 100 * time.Millisecond, NewID: ids.New, Now: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	claim, err := worker.ClaimNext(t.Context())
	if err != nil || claim == nil || claim.Job.ID != cfg.JobID {
		t.Fatalf("subprocess ClaimNext = (%+v, %v)", claim, err)
	}
	launched, err := worker.Launch(t.Context(), claim)
	if err != nil {
		t.Fatalf("subprocess Launch: %v", err)
	}
	jRec, _, _ := journalPG.GetContainerJournal(t.Context(), launched.Attempt.ID)
	ready := map[string]string{
		"attempt_id":  launched.Attempt.ID,
		"instance_id": jRec.InstanceRef,
		"anchor":      jRec.AnchorInvocationRef,
	}
	b, _ := json.Marshal(ready)
	fmt.Printf("SUBPROCESS_READY=%s\n", string(b))
	// Hold container running until parent kills this OS process with SIGKILL.
	_ = worker.Supervise(t.Context(), launched)
}

type heldStartResultExecutor struct {
	*podmanexecutor.Executor
}

func (e heldStartResultExecutor) Start(ctx context.Context, req containerexecutor.StartRequest) (containerexecutor.StartResult, error) {
	result, err := e.Executor.Start(ctx, req)
	if err != nil {
		return result, err
	}
	// Podman started the inert fixture. Hold its acknowledgement before the
	// coordinator can settle the durable STARTING intent.
	ready, err := json.Marshal(map[string]string{"attempt_id": req.Ownership.AttemptID})
	if err != nil {
		return containerexecutor.StartResult{}, err
	}
	fmt.Printf("SUBPROCESS_READY=%s\n", ready)
	<-ctx.Done()
	return containerexecutor.StartResult{}, ctx.Err()
}

func TestRuntimePodmanGSandboxAndGRevoke(t *testing.T) {
	if os.Getenv("MORNINGSTAR_REQUIRE_PODMAN_RUNTIME_TESTS") != "1" {
		t.Skip("requires explicit opt-in MORNINGSTAR_REQUIRE_PODMAN_RUNTIME_TESTS=1 for real rootless Podman 6.1.4 + systemd user runtime")
	}

	daemon := startDisposablePodman(t)
	slices, err := systemd.NewSliceController()
	if err != nil {
		t.Fatalf("systemd.NewSliceController: %v", err)
	}

	cluster := pgtest.Get(t)
	cluster.Fresh(t)
	apiPool := cluster.Pool(t, persistence.RoleAPI, 4)
	markerDir := filepath.Join(t.TempDir(), "state")
	markerStore, err := recoverymarker.New(markerDir)
	if err != nil {
		t.Fatal(err)
	}
	recSvc := recovery.NewService(recovery.Deps{
		Markers: markerStore, Repo: persistence.NewRecovery(apiPool), NewID: ids.New, Now: time.Now,
	})
	if st, err := recSvc.Check(t.Context()); err != nil || st.Required {
		t.Fatalf("recovery.Check = (%+v, %v)", st, err)
	}
	base := cluster.SeedBaseWithoutRecovery(t)
	pool := cluster.Pool(t, persistence.RoleWorker, 8)

	evDir := t.TempDir()
	if err := os.Chmod(evDir, 0o700); err != nil {
		t.Fatal(err)
	}
	evFiles, err := evidencefile.New(evDir, 4<<20)
	if err != nil {
		t.Fatalf("evidencefile.New: %v", err)
	}
	t.Cleanup(func() { _ = evFiles.Close() })

	journalPG := persistence.NewContainerJournal(pool)
	durableStore, err := bootstrap.NewDurableAttemptStore(journalPG)
	if err != nil {
		t.Fatalf("NewDurableAttemptStore: %v", err)
	}
	durableEvSink, err := bootstrap.NewDurableEvidenceSink(evFiles, journalPG, time.Now)
	if err != nil {
		t.Fatalf("NewDurableEvidenceSink: %v", err)
	}

	pin := podmanexecutor.ExactBytesPin{
		ManifestDigest:   inertManifestDigest,
		ImageDigest:      inertManifestDigest,
		ImageRef:         daemon.imageID,
		ExecutablePath:   inertExecPath,
		ExecutableDigest: inertExecDigest,
		Entrypoint:       []string{inertExecPath},
	}
	verifier := realOnDiskExactBytesVerifier{
		uri:        daemon.uri,
		storageDir: filepath.Join(daemon.workDir, "storage"),
	}

	monCtx, cancelMon := context.WithCancel(t.Context())
	t.Cleanup(cancelMon)

	var coord *containerexecutor.Coordinator
	execCfg := podmanexecutor.Config{
		SocketPath:         daemon.sockPath,
		BackendID:          "podman-rootless-runtime",
		BackendGeneration:  1,
		ExpectedPin:        pin,
		ExactBytesVerifier: verifier,
		Anchors:            slices,
		CPUEnforcement: &podmanexecutor.CPUEnforcementConfig{
			Limit:          12 * time.Second,
			QuotaPeriod:    100 * time.Millisecond,
			SampleInterval: 100 * time.Millisecond,
			ReadTimeout:    200 * time.Millisecond,
			StopGrace:      3 * time.Second,
			CPUQuotaCores:  0.25,
			Reader:         podmanexecutor.FileCgroupCPUReader{},
			CgroupPath:     func(id string) (string, error) { return "", fmt.Errorf("anchor path required for %s", id) },
			ContainCgroup:  func(ctx context.Context, _, cgPath, _ string) error { return podmanexecutor.FreezeCgroup(ctx, cgPath) },
			ReadyCheck: func(ctx context.Context, _, cgPath string) error {
				_, rerr := (podmanexecutor.FileCgroupCPUReader{}).ReadUsageUsec(ctx, cgPath)
				return rerr
			},
			MonitorContext: monCtx,
			OnStop: func(ctx context.Context, own containerexecutor.OwnershipBinding, instanceID, _ string) error {
				_, serr := coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
					OperationID: "mon-stop-" + own.AttemptID, Ownership: own, InstanceID: instanceID,
				})
				return serr
			},
		},
	}
	podExec, err := podmanexecutor.New(execCfg)
	if err != nil {
		t.Fatalf("podmanexecutor.New: %v", err)
	}

	coordCfg := containerexecutor.CoordinatorConfig{
		Executor:  podExec,
		Store:     durableStore,
		Evidence:  durableEvSink,
		Redactor:  runtimeSimpleRedactor{},
		Now:       time.Now,
		OpTimeout: 10 * time.Second,
	}
	coord, err = containerexecutor.NewCoordinator(coordCfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	ctrl, err := bootstrap.NewSandboxController(coordCfg)
	if err != nil {
		t.Fatalf("NewSandboxController: %v", err)
	}
	srPolicy := buildRuntimePolicy()
	layerProbe := runtimePodmanLayerProbe{uri: daemon.uri}

	runner, err := sandboxrunner.New(sandboxrunner.Config{
		Backend:        outbound.BackendIdentity{ID: "podman-rootless-runtime", Generation: 1},
		Policy:         srPolicy,
		Probe:          layerProbe,
		Controller:     ctrl,
		Now:            time.Now,
		CleanupTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("sandboxrunner.New: %v", err)
	}

	auditPolicy := audit.RetryPolicy{MaxAttempts: 3, Delays: []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}, AttemptTimeout: 2 * time.Second}
	auditSink, err := persistence.NewAuditSink(pool, auditPolicy, nil)
	if err != nil {
		t.Fatalf("NewAuditSink: %v", err)
	}
	jobsStore := persistence.NewJobs(pool)
	scopeInputs := &runtimeStaticScopeInputs{entries: map[string]outbound.ScopeInput{}}
	evaluator := appscope.New(appscope.Deps{
		Inputs: scopeInputs, Decisions: jobsStore, Audit: auditSink, NewID: ids.New, Now: time.Now,
	})

	timing := job.DefaultTiming()
	worker, err := appjob.New(appjob.Deps{
		Store: jobsStore, Uses: persistence.NewApprovalUses(pool), Tx: persistence.NewTransactor(pool),
		Evaluator: evaluator, Runner: runner, Alerts: persistence.NewAlerts(pool),
		Audit: auditSink, Recovery: recSvc, Timing: timing,
		WorkerID: "worker-runtime-1", ClaimPoll: 100 * time.Millisecond, NewID: ids.New, Now: time.Now,
	})
	if err != nil {
		t.Fatalf("appjob.New: %v", err)
	}
	control := &appjob.Control{
		Store: persistence.NewJobs(apiPool), Tx: persistence.NewTransactor(apiPool),
		Audit: auditSink, NewID: ids.New,
	}
	humanAudit, err := audit.User(base.UserID)
	if err != nil {
		t.Fatal(err)
	}
	stopCause := func(reason string) appjob.StopCause {
		return appjob.StopCause{
			Audit:      humanAudit,
			Transition: outbound.TransitionActor{Kind: "user", UserID: base.UserID},
			Reason:     reason,
		}
	}

	seedRuntimeJob := func(t *testing.T, retry job.RetryPolicy, maxAttempts int) string {
		t.Helper()
		rule, rerr := scope.NewRule(scope.KindDomain, false, "inert.example.test", "443", scope.DefaultPrefixMin())
		if rerr != nil {
			t.Fatal(rerr)
		}
		op, oerr := buildRuntimeOperation(base.AssessmentID)
		if oerr != nil {
			t.Fatal(oerr)
		}
		appr := cluster.SeedApproval(t, base, pgtest.ApprovalSpec{})
		jobID := cluster.SeedJob(t, base, appr, "passive", maxAttempts)
		if retry == job.RetryBounded {
			if _, err := cluster.Owner(t).Exec(t.Context(), `UPDATE morningstar.jobs SET retry_policy = 'bounded' WHERE id = $1`, jobID); err != nil {
				t.Fatal(err)
			}
		}
		scopeInputs.mu.Lock()
		scopeInputs.entries[jobID] = outbound.ScopeInput{
			Operation:  op,
			Rules:      scope.RuleSet{rule},
			Policy:     scope.PolicyState{ScopeVersionID: base.ScopeID, PolicySnapshot: [32]byte(base.PolicyHash)},
			Validation: scope.ValidationState{ID: base.ValidationID, Current: true},
		}
		scopeInputs.mu.Unlock()
		return jobID
	}

	t.Run("G-sandbox_selftest_per_layer_refusals_and_exact_bytes_mismatch", func(t *testing.T) {
		stRes, stErr := runner.SelfTest(t.Context())
		if stErr != nil || !stRes.Passed {
			t.Fatalf("baseline SelfTest = (%+v, %v)", stRes, stErr)
		}
		// Verify per-layer refusal for every single required layer on the real baseline.
		baseCaps, cerr := layerProbe.Probe(t.Context(), srPolicy)
		if cerr != nil || len(baseCaps.Missing()) != 0 {
			t.Fatalf("real baseline probe = (%+v, %v)", baseCaps, cerr)
		}
		dropLayer := map[string]func(*sandboxrunner.RuntimeCapabilities){
			"runtime_available":     func(c *sandboxrunner.RuntimeCapabilities) { c.RuntimeAvailable = false },
			"rootless_userns":       func(c *sandboxrunner.RuntimeCapabilities) { c.RootlessUserNS = false },
			"seccomp":               func(c *sandboxrunner.RuntimeCapabilities) { c.Seccomp = false },
			"read_only_rootfs":      func(c *sandboxrunner.RuntimeCapabilities) { c.ReadOnlyRootFS = false },
			"cap_drop_all":          func(c *sandboxrunner.RuntimeCapabilities) { c.CapDropAll = false },
			"no_new_privileges":     func(c *sandboxrunner.RuntimeCapabilities) { c.NoNewPrivileges = false },
			"private_namespaces":    func(c *sandboxrunner.RuntimeCapabilities) { c.PrivateNamespaces = false },
			"network_none":          func(c *sandboxrunner.RuntimeCapabilities) { c.NetworkNone = false },
			"resource_limits":       func(c *sandboxrunner.RuntimeCapabilities) { c.ResourceLimits = false },
			"bounded_tmpfs_scratch": func(c *sandboxrunner.RuntimeCapabilities) { c.BoundedTmpfsScratch = false },
		}
		for _, layer := range sandboxrunner.RequiredRuntimeLayers {
			mut := dropLayer[layer]
			caps := baseCaps
			mut(&caps)
			r, rerr := sandboxrunner.New(sandboxrunner.Config{
				Backend:    outbound.BackendIdentity{ID: "podman-rootless-runtime", Generation: 1},
				Policy:     srPolicy,
				Probe:      staticCapsProbe{caps: caps},
				Controller: ctrl, Now: time.Now, CleanupTimeout: 5 * time.Second,
			})
			if rerr != nil {
				t.Fatalf("sandboxrunner.New(%s): %v", layer, rerr)
			}
			res, serr := r.SelfTest(t.Context())
			if serr == nil || !errors.Is(serr, outbound.ErrSandboxUnavailable) || res.Passed || !strings.Contains(serr.Error(), layer) {
				t.Fatalf("missing layer %q: SelfTest = (%+v, %v), want ErrSandboxUnavailable naming %q", layer, res, serr, layer)
			}
		}

		// Negative exact-bytes check against real VFS binary: tampered expected
		// ExecutableDigest MUST refuse Launch before Start (zero Start).
		badPin := pin
		badPin.ExecutableDigest = "sha256:" + strings.Repeat("0", 64)
		badExecCfg := execCfg
		badExecCfg.ExpectedPin = badPin
		badExec, berr := podmanexecutor.New(badExecCfg)
		if berr != nil {
			t.Fatal(berr)
		}
		// Inspect a real created container with badExec; independent on-disk hash
		// disagrees with badPin.ExecutableDigest -> Enforced MUST be false!
		own := containerexecutor.OwnershipBinding{
			JobID: "00000000-0000-4000-8000-000000000999", AttemptID: "att-bad-exact-bytes",
			Epoch: 1, OperationDigest: strings.Repeat("f", 64),
			BackendID: "podman-rootless-runtime", BackendGeneration: 1,
		}
		inv, perr := badExec.PrepareAttemptAnchor(t.Context(), own)
		if perr != nil {
			t.Fatal(perr)
		}
		cRes, cerr := badExec.Create(t.Context(), containerexecutor.CreateRequest{
			OperationID: "op-bad-eb", Ownership: own, Policy: bootstrap.SandboxExecutorPolicy(srPolicy), AnchorInvocationRef: inv,
		})
		if cerr != nil {
			t.Fatal(cerr)
		}
		ins, ierr := badExec.Inspect(t.Context(), containerexecutor.InspectRequest{
			OperationID: "op-bad-eb", Ownership: own, InstanceID: cRes.InstanceID,
		})
		if ierr != nil || len(ins.Instances) != 1 {
			t.Fatalf("Inspect bad exact-bytes = (%+v, %v)", ins, ierr)
		}
		if err := containerexecutor.VerifyEffectivePolicy(bootstrap.SandboxExecutorPolicy(srPolicy), own.OperationDigest, ins.Instances[0].Policy); err == nil {
			t.Fatalf("VerifyEffectivePolicy accepted mismatched on-disk executable digest!")
		}
		if _, rmErr := badExec.Remove(t.Context(), containerexecutor.RemoveRequest{OperationID: "op-rm-bad-eb", Ownership: own, InstanceID: cRes.InstanceID}); rmErr != nil {
			t.Fatal(rmErr)
		}
		if relErr := badExec.ReleaseAttemptAnchor(t.Context(), own, inv); relErr != nil {
			t.Fatal(relErr)
		}
		t.Logf("G-sandbox self-test (10/10 layers refused when missing) + independent on-disk exact-bytes mismatch PASSED")
	})

	t.Run("G-revoke_queued_job_cancels_immediately", func(t *testing.T) {
		jobID := seedRuntimeJob(t, job.RetryNone, 1)
		start := time.Now()
		if err := control.RequestStop(t.Context(), jobID, stopCause("owner queued cancel")); err != nil {
			t.Fatalf("RequestStop queued: %v", err)
		}
		elapsed := time.Since(start)
		var state, ctrlState string
		if err := cluster.Owner(t).QueryRow(t.Context(), `SELECT state, control_state FROM morningstar.jobs WHERE id = $1`, jobID).Scan(&state, &ctrlState); err != nil {
			t.Fatal(err)
		}
		if state != "cancelled" || ctrlState != "stop_confirmed" || elapsed > 30*time.Second {
			t.Fatalf("queued stop state=%s ctrl=%s elapsed=%s", state, ctrlState, elapsed)
		}
		t.Logf("G-revoke queued elapsed=%s state=%s control=%s", elapsed, state, ctrlState)
	})

	t.Run("G-sandbox_S-suite_and_G-revoke_active_worker_real_container_within_30s", func(t *testing.T) {
		jobID := seedRuntimeJob(t, job.RetryNone, 1)
		claim, err := worker.ClaimNext(t.Context())
		if err != nil || claim == nil || claim.Job.ID != jobID {
			t.Fatalf("ClaimNext = (%+v, %v)", claim, err)
		}
		launched, err := worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatalf("Launch real Podman container: %v", err)
		}
		attemptID := launched.Attempt.ID
		jRec, found, err := journalPG.GetContainerJournal(t.Context(), attemptID)
		if err != nil || !found || jRec.AnchorInvocationRef == "" || jRec.InstanceRef == "" || jRec.State != "RUNNING" {
			t.Fatalf("journal after Launch = (%+v, found=%v, err=%v)", jRec, found, err)
		}

		// Verify live OCI spec & kernel cgroup controls on the real running container (S-suite).
		insOut, err := exec.Command("podman", "--remote", "--url", daemon.uri, "inspect", "--format", "{{.StaticDir}}|{{.State.CgroupPath}}|{{.State.ConmonPid}}|{{.State.Pid}}", jRec.InstanceRef).Output()
		if err != nil {
			t.Fatalf("inspect running container: %v", err)
		}
		parts := strings.Split(strings.TrimSpace(string(insOut)), "|")
		if len(parts) != 4 {
			t.Fatalf("unexpected inspect output: %q", string(insOut))
		}
		staticDir, cgPath := parts[0], parts[1]
		ociRaw, err := os.ReadFile(filepath.Join(staticDir, "config.json"))
		if err != nil {
			t.Fatalf("read OCI config.json: %v", err)
		}
		var oci struct {
			Root struct {
				Readonly bool `json:"readonly"`
			} `json:"root"`
			Linux struct {
				Seccomp *struct {
					DefaultAction string `json:"defaultAction"`
				} `json:"seccomp"`
			} `json:"linux"`
		}
		if err := json.Unmarshal(ociRaw, &oci); err != nil || !oci.Root.Readonly || oci.Linux.Seccomp == nil || oci.Linux.Seccomp.DefaultAction == "" {
			t.Fatalf("OCI config.json failed S-suite check: readonly=%v seccomp=%+v err=%v", oci.Root.Readonly, oci.Linux.Seccomp, err)
		}
		cpuMax, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", cgPath, "cpu.max"))
		if err != nil || strings.TrimSpace(string(cpuMax)) != "25000 100000" {
			t.Fatalf("cpu.max = %q (err=%v), want 25000 100000", strings.TrimSpace(string(cpuMax)), err)
		}

		supDone := make(chan error, 1)
		go func() { supDone <- worker.Supervise(t.Context(), launched) }()

		time.Sleep(300 * time.Millisecond)
		stopStart := time.Now()
		if err := control.RequestStop(t.Context(), jobID, stopCause("G-revoke active worker")); err != nil {
			t.Fatalf("RequestStop active: %v", err)
		}
		if serr := <-supDone; serr != nil {
			t.Fatalf("Supervise: %v", serr)
		}
		elapsed := time.Since(stopStart)
		if elapsed > 30*time.Second {
			t.Fatalf("G-revoke active worker exceeded 30s: %s", elapsed)
		}

		var state, ctrlState string
		if err := cluster.Owner(t).QueryRow(t.Context(), `SELECT state, control_state FROM morningstar.jobs WHERE id = $1`, jobID).Scan(&state, &ctrlState); err != nil {
			t.Fatal(err)
		}
		if state != "cancelled" || ctrlState != "stop_confirmed" {
			t.Fatalf("active stop state=%s ctrl=%s, want cancelled/stop_confirmed", state, ctrlState)
		}

		termRec, found, err := journalPG.GetContainerJournal(t.Context(), attemptID)
		if err != nil || !found || termRec.State != "REMOVED" || !termRec.CleanupVerified || !termRec.EvidenceRetained {
			t.Fatalf("terminal journal = (%+v, found=%v, err=%v)", termRec, found, err)
		}
		evMeta, evFound, err := journalPG.GetContainerEvidence(t.Context(), termRec.EvidenceKey)
		if err != nil || !evFound {
			t.Fatalf("GetContainerEvidence = (%+v, %v, %v)", evMeta, evFound, err)
		}
		evBytes, err := os.ReadFile(filepath.Join(evDir, evMeta.StorageKey))
		if err != nil {
			t.Fatalf("read retained evidence file: %v", err)
		}
		evText := string(evBytes)
		// Verify uid=1000 and all 7 namespaces differ from host /proc/self/ns/*.
		if !strings.Contains(evText, "uid=1000 gid=1000") {
			t.Fatalf("evidence missing uid=1000 gid=1000:\n%s", evText)
		}
		for _, ns := range []string{"pid", "ipc", "uts", "mnt", "net", "user", "cgroup"} {
			hostLink, lerr := os.Readlink("/proc/self/ns/" + ns)
			if lerr != nil {
				t.Fatalf("readlink host ns %s: %v", ns, lerr)
			}
			if !strings.Contains(evText, ns+" "+ns+":[") || strings.Contains(evText, hostLink) {
				t.Fatalf("namespace %s not isolated from host (%s):\n%s", ns, hostLink, evText)
			}
		}
		t.Logf("G-sandbox S-suite + G-revoke active worker PASSED: elapsed=%s oci_seccomp=%s cpu.max=25000/100000 evidence_bytes=%d", elapsed, oci.Linux.Seccomp.DefaultAction, len(evBytes))
	})

	for _, scenario := range []struct {
		name            string
		holdStartResult bool
	}{
		{name: "SIGKILL_subprocess_worker_after_Start"},
		{name: "SIGKILL_subprocess_worker_before_Start_result_commits", holdStartResult: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			jobID := seedRuntimeJob(t, job.RetryBounded, 2)
			subCfg := runtimeSubprocessCfg{
				HoldStartResult: scenario.holdStartResult,
				PGSocketDir:     cluster.SocketDir,
				PodmanSock:      daemon.sockPath,
				PodmanURI:       daemon.uri,
				StorageDir:      filepath.Join(daemon.workDir, "storage"),
				ImageID:         daemon.imageID,
				EvidenceDir:     evDir,
				MarkerDir:       markerDir,
				ProgramID:       base.ProgramID,
				AssessmentID:    base.AssessmentID,
				ScopeID:         base.ScopeID,
				ValidationID:    base.ValidationID,
				PolicyHash:      hex.EncodeToString(base.PolicyHash),
				JobID:           jobID,
			}
			cfgJSON, _ := json.Marshal(subCfg)
			subCmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestRuntimePodmanWorkerSubprocess$")
			subCmd.Env = append(os.Environ(),
				"MORNINGSTAR_REQUIRE_PODMAN_RUNTIME_TESTS=1",
				"MORNINGSTAR_RUNTIME_SUBPROCESS_CFG="+string(cfgJSON),
			)
			stdout, err := subCmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			subCmd.Stderr = os.Stderr
			if err := subCmd.Start(); err != nil {
				t.Fatalf("start worker subprocess: %v", err)
			}
			t.Cleanup(func() {
				if subCmd.Process != nil {
					_ = subCmd.Process.Kill()
					_ = subCmd.Wait()
				}
			})

			// Wait for real subprocess worker to launch real Podman container.
			readyCh := make(chan map[string]string, 1)
			go func() {
				buf := make([]byte, 4096)
				var acc string
				for {
					n, rerr := stdout.Read(buf)
					if n > 0 {
						acc += string(buf[:n])
						for _, line := range strings.Split(acc, "\n") {
							if strings.HasPrefix(line, "SUBPROCESS_READY=") {
								var m map[string]string
								if json.Unmarshal([]byte(strings.TrimPrefix(line, "SUBPROCESS_READY=")), &m) == nil {
									readyCh <- m
									return
								}
							}
						}
					}
					if rerr != nil {
						return
					}
				}
			}()
			var ready map[string]string
			select {
			case ready = <-readyCh:
			case <-time.After(15 * time.Second):
				t.Fatal("worker subprocess did not reach SUBPROCESS_READY within 15s")
			}

			before, found, err := journalPG.GetContainerJournal(t.Context(), ready["attempt_id"])
			if err != nil || !found {
				t.Fatalf("worker journal before process death: found=%v, err=%v", found, err)
			}
			// Measure from RequestStop through natural lease expiry and cleanup.
			revokeStart := time.Now()
			if err := control.RequestStop(t.Context(), jobID, stopCause("G-revoke dead subprocess worker")); err != nil {
				t.Fatalf("RequestStop: %v", err)
			}
			if err := subCmd.Process.Kill(); err != nil {
				t.Fatalf("SIGKILL worker subprocess: %v", err)
			}
			if err := subCmd.Wait(); err == nil {
				t.Fatal("worker subprocess exited cleanly instead of SIGKILL")
			}

			// Independent fresh reaper (zero shared in-memory state with dead worker).
			reaperExec, err := podmanexecutor.New(execCfg)
			if err != nil {
				t.Fatal(err)
			}
			reaperCtrl, err := bootstrap.NewSandboxController(containerexecutor.CoordinatorConfig{
				Executor: reaperExec, Store: durableStore, Evidence: durableEvSink,
				Redactor: runtimeSimpleRedactor{}, Now: time.Now, OpTimeout: 10 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			reaperRunner, err := sandboxrunner.New(sandboxrunner.Config{
				Backend: outbound.BackendIdentity{ID: "podman-rootless-runtime", Generation: 1},
				Policy:  srPolicy, Probe: layerProbe, Controller: reaperCtrl,
				Now: time.Now, CleanupTimeout: 10 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			reaperWorker, err := appjob.New(appjob.Deps{
				Store: jobsStore, Uses: persistence.NewApprovalUses(pool), Tx: persistence.NewTransactor(pool),
				Evaluator: evaluator, Runner: reaperRunner, Alerts: persistence.NewAlerts(pool),
				Audit: auditSink, Recovery: recSvc, Timing: timing,
				WorkerID: "worker-reaper-independent", ClaimPoll: 100 * time.Millisecond, NewID: ids.New, Now: time.Now,
			})
			if err != nil {
				t.Fatal(err)
			}

			// Poll real Reap() until the natural 12s lease expires and cleanup completes.
			var state, ctrlState string
			deadline := revokeStart.Add(30 * time.Second)
			for time.Now().Before(deadline) {
				if err := reaperWorker.Reap(t.Context()); err != nil {
					t.Fatalf("independent Reap: %v", err)
				}
				if err := cluster.Owner(t).QueryRow(t.Context(), `SELECT state, control_state FROM morningstar.jobs WHERE id = $1`, jobID).Scan(&state, &ctrlState); err != nil {
					t.Fatal(err)
				}
				if state == "cancelled" && ctrlState == "stop_confirmed" {
					break
				}
				time.Sleep(500 * time.Millisecond)
			}
			totalElapsed := time.Since(revokeStart)
			if state != "cancelled" || ctrlState != "stop_confirmed" || totalElapsed > 30*time.Second {
				t.Fatalf("real SIGKILL G-revoke failed: state=%s ctrl=%s elapsed=%s (want cancelled/stop_confirmed <= 30s)", state, ctrlState, totalElapsed)
			}
			termRec, found, err := journalPG.GetContainerJournal(t.Context(), ready["attempt_id"])
			if err != nil || !found || termRec.State != "REMOVED" || !termRec.CleanupVerified || !termRec.EvidenceRetained {
				t.Fatalf("terminal journal after real SIGKILL = (%+v, found=%v, err=%v)", termRec, found, err)
			}
			if scenario.holdStartResult {
				if before.State != "STARTING" || before.LastIntent != "START" || before.LastDispatch != "IN_FLIGHT" {
					t.Fatalf("journal before death = %s/%s/%s, want STARTING/START/IN_FLIGHT", before.State, before.LastIntent, before.LastDispatch)
				}
				proof, found, err := jobsStore.AttemptProof(t.Context(), ready["attempt_id"])
				if err != nil || !found || proof.RetryBlockReason != job.RetryBlockAmbiguousStart || proof.TimedOut {
					t.Fatalf("receipt after death in Start = %+v, found=%v, err=%v", proof, found, err)
				}
			}
			t.Logf("SIGKILL recovery elapsed_from_request_stop=%s prior_journal=%s state=%s control=%s", totalElapsed, before.State, state, ctrlState)
		})
	}

	t.Run("Real_Podman_post_restart_keeps_unbound_Remove_unresolved", func(t *testing.T) {
		jobID := seedRuntimeJob(t, job.RetryNone, 1)
		claim, err := worker.ClaimNext(t.Context())
		if err != nil || claim == nil || claim.Job.ID != jobID {
			t.Fatalf("ClaimNext = (%+v, %v)", claim, err)
		}
		launched, err := worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatalf("Launch: %v", err)
		}
		attemptID := launched.Attempt.ID
		jRec, _, _ := journalPG.GetContainerJournal(t.Context(), attemptID)

		// Run real Coordinator.StopAndCleanup through a wrapper that lets real
		// Podman Remove execute (emitting a real daemon remove event) but drops
		// the reply before Coordinator can commit REMOVED.
		own := containerexecutor.OwnershipBinding{
			JobID: jobID, AttemptID: attemptID, Epoch: jRec.ClaimEpoch,
			OperationDigest: hex.EncodeToString(jRec.OperationDigest[:]),
			BackendID:       jRec.BackendKey, BackendGeneration: jRec.BackendGeneration,
		}
		dropCoord, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: dropRemoveReplyExecutor{Executor: podExec},
			Store:    durableStore, Evidence: durableEvSink,
			Redactor: runtimeSimpleRedactor{}, Now: time.Now, OpTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		if sOut, sErr := dropCoord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-rm-drop", Ownership: own, InstanceID: jRec.InstanceRef,
		}); sErr == nil || sOut.Kind != containerexecutor.OutcomeUnknown {
			t.Fatalf("StopAndCleanup with dropped Remove reply = (%+v, %v), want OutcomeUnknown", sOut, sErr)
		}
		// A fresh executor has no operation-bound acknowledgement.
		freshExec, err := podmanexecutor.New(execCfg)
		if err != nil {
			t.Fatal(err)
		}
		freshCoord, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: freshExec, Store: durableStore, Evidence: durableEvSink,
			Redactor: runtimeSimpleRedactor{}, Now: time.Now, OpTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		rOut, rErr := freshCoord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if rErr == nil || rOut.Kind != containerexecutor.OutcomeUnknown || rOut.Record.TerminalProof {
			t.Fatalf("real Podman post-restart Reconcile = (%+v, %v), want OutcomeUnknown", rOut, rErr)
		}
		// The fixture deliberately retains the original executor, which received
		// the exact operation acknowledgement before the wrapper dropped it.
		rOut, rErr = dropCoord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if rErr != nil || rOut.Kind != containerexecutor.OutcomeRemoved || !rOut.Record.CleanupVerified {
			t.Fatalf("real Podman Reconcile with exact acknowledgement = (%+v, %v), want OutcomeRemoved", rOut, rErr)
		}
		t.Log("fresh executor kept Remove unresolved; exact acknowledgement completed cleanup")
	})

	t.Run("Real_Podman_post_restart_keeps_unbound_Stop_unresolved_and_settles_with_proof", func(t *testing.T) {
		jobID := seedRuntimeJob(t, job.RetryNone, 1)
		claim, err := worker.ClaimNext(t.Context())
		if err != nil || claim == nil || claim.Job.ID != jobID {
			t.Fatalf("ClaimNext = (%+v, %v)", claim, err)
		}
		launched, err := worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatalf("Launch: %v", err)
		}
		attemptID := launched.Attempt.ID
		jRec, _, _ := journalPG.GetContainerJournal(t.Context(), attemptID)

		own := containerexecutor.OwnershipBinding{
			JobID: jobID, AttemptID: attemptID, Epoch: jRec.ClaimEpoch,
			OperationDigest: hex.EncodeToString(jRec.OperationDigest[:]),
			BackendID:       jRec.BackendKey, BackendGeneration: jRec.BackendGeneration,
		}
		dropCoord, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: dropStopReplyExecutor{Executor: podExec},
			Store:    durableStore, Evidence: durableEvSink,
			Redactor: runtimeSimpleRedactor{}, Now: time.Now, OpTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		if sOut, sErr := dropCoord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-drop", Ownership: own, InstanceID: jRec.InstanceRef,
		}); sErr == nil || sOut.Kind != containerexecutor.OutcomeUnknown || sOut.Record.TerminalProof {
			t.Fatalf("StopAndCleanup with dropped Stop reply = (%+v, %v), want OutcomeUnknown", sOut, sErr)
		}
		lostRec, ok, err := durableStore.Get(t.Context(), attemptID)
		if err != nil || !ok || lostRec.State != containerexecutor.StateUnknown || lostRec.LastIntent != containerexecutor.IntentStop {
			t.Fatalf("journal after lost Stop = (%+v, %v, %v), want UNKNOWN(STOP)", lostRec, ok, err)
		}

		// Fresh executor (post-restart on stock Podman, no StopProbe) must keep Stop
		// unresolved on BOTH Reconcile and RecoverProtective (zero blind second Stop).
		freshExec, err := podmanexecutor.New(execCfg)
		if err != nil {
			t.Fatal(err)
		}
		freshCoord, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: freshExec, Store: durableStore, Evidence: durableEvSink,
			Redactor: runtimeSimpleRedactor{}, Now: time.Now, OpTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		if rOut, rErr := freshCoord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own}); rErr == nil || rOut.Kind != containerexecutor.OutcomeUnknown || rOut.Record.TerminalProof {
			t.Fatalf("fresh Reconcile on lost Stop = (%+v, %v), want OutcomeUnknown", rOut, rErr)
		}
		if pOut, pErr := freshCoord.RecoverProtective(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-reaper", Ownership: own, InstanceID: jRec.InstanceRef,
		}); pErr == nil || pOut.Kind != containerexecutor.OutcomeUnknown || pOut.Record.TerminalProof {
			t.Fatalf("fresh RecoverProtective on lost Stop = (%+v, %v), want OutcomeUnknown", pOut, pErr)
		}

		// Fresh executor with authoritative StopSettlementProbe bound to exact
		// OperationID, InstanceID, Ownership, and BackendGeneration settles EXITED
		// and completes full cleanup + valid CleanupReceipt + slice release.
		probedCfg := execCfg
		probedCfg.StopProbe = staticRuntimeStopProbe{res: podmanexecutor.StopSettlement{
			Confirmed:   true,
			OperationID: lostRec.LastOperationID,
			InstanceID:  jRec.InstanceRef,
			Ownership:   own,
			NoEffect:    false,
		}}
		probedExec, err := podmanexecutor.New(probedCfg)
		if err != nil {
			t.Fatal(err)
		}
		probedCoord, err := containerexecutor.NewCoordinator(containerexecutor.CoordinatorConfig{
			Executor: probedExec, Store: durableStore, Evidence: durableEvSink,
			Redactor: runtimeSimpleRedactor{}, Now: time.Now, OpTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		rOut, rErr := probedCoord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: own})
		if rErr != nil || rOut.Kind != containerexecutor.OutcomeExited {
			t.Fatalf("probed Reconcile on lost Stop = (%+v, %v), want OutcomeExited", rOut, rErr)
		}
		cOut, cErr := probedCoord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-finalize", Ownership: own, InstanceID: jRec.InstanceRef,
		})
		if cErr != nil || cOut.Kind != containerexecutor.OutcomeRemoved || !cOut.Record.CleanupVerified || !cOut.Record.TerminalProof {
			t.Fatalf("probed StopAndCleanup after settled Stop = (%+v, %v), want OutcomeRemoved", cOut, cErr)
		}
		t.Log("fresh executor kept lost Stop unresolved on Reconcile and RecoverProtective; authoritative StopProbe settled EXITED and completed cleanup")
	})
}

type dropStopReplyExecutor struct {
	*podmanexecutor.Executor
}

func (d dropStopReplyExecutor) Stop(ctx context.Context, req containerexecutor.StopRequest) (containerexecutor.StopResult, error) {
	if _, err := d.Executor.Stop(ctx, req); err != nil {
		return containerexecutor.StopResult{}, err
	}
	return containerexecutor.StopResult{}, context.DeadlineExceeded
}

type staticRuntimeStopProbe struct {
	res podmanexecutor.StopSettlement
}

func (p staticRuntimeStopProbe) VerifyStopped(context.Context, string, string) (podmanexecutor.StopSettlement, error) {
	return p.res, nil
}

type dropRemoveReplyExecutor struct {
	*podmanexecutor.Executor
}

func (d dropRemoveReplyExecutor) Remove(ctx context.Context, req containerexecutor.RemoveRequest) (containerexecutor.RemoveResult, error) {
	if _, err := d.Executor.Remove(ctx, req); err != nil {
		return containerexecutor.RemoveResult{}, err
	}
	return containerexecutor.RemoveResult{}, context.DeadlineExceeded
}

type staticCapsProbe struct {
	caps sandboxrunner.RuntimeCapabilities
}

func (p staticCapsProbe) Probe(context.Context, sandboxrunner.HardenedPolicy) (sandboxrunner.RuntimeCapabilities, error) {
	return p.caps, nil
}
