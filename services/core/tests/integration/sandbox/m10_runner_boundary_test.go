package sandbox_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/sandboxrunner"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/tools"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type inertBoundaryProbe struct{}

func (inertBoundaryProbe) Probe(context.Context, sandboxrunner.HardenedPolicy) (sandboxrunner.RuntimeCapabilities, error) {
	return sandboxrunner.RuntimeCapabilities{
		RuntimeAvailable:    true,
		RootlessUserNS:      true,
		Seccomp:             true,
		ReadOnlyRootFS:      true,
		CapDropAll:          true,
		NoNewPrivileges:     true,
		PrivateNamespaces:   true,
		NetworkNone:         true,
		ResourceLimits:      true,
		BoundedTmpfsScratch: true,
		Detail:              "inert-boundary-fixture",
	}, nil
}

// inertBoundaryController implements both sandboxrunner.Controller and
// sandboxrunner.ToolPayloadReceiver. It captures the exact executable bytes,
// argv, and environment delivered across the runner boundary and executes ONLY
// the staged received bytes as an inert local fixture (zero network/target).
type inertBoundaryController struct {
	mu           sync.Mutex
	stageDir     string
	receiveErr   error
	receiveCalls atomic.Int32
	launchCalls  atomic.Int32
	execCalls    atomic.Int32
	received     outbound.VerifiedToolPayload
	hasReceived  bool
	stdout       []byte
	policy       sandboxrunner.HardenedPolicy
}

var (
	_ sandboxrunner.Controller          = (*inertBoundaryController)(nil)
	_ sandboxrunner.ToolPayloadReceiver = (*inertBoundaryController)(nil)
)

func (c *inertBoundaryController) ReceiveToolPayload(_ context.Context, _ sandboxrunner.AttemptIdentity, payload outbound.VerifiedToolPayload) error {
	c.receiveCalls.Add(1)
	if c.receiveErr != nil {
		return c.receiveErr
	}
	c.mu.Lock()
	c.received = outbound.VerifiedToolPayload{
		ToolKey:        payload.ToolKey,
		ToolVersion:    payload.ToolVersion,
		ExecutablePath: payload.ExecutablePath,
		ExecutableSHA:  payload.ExecutableSHA,
		Executable:     append([]byte(nil), payload.Executable...),
		Argv:           append([]string(nil), payload.Argv...),
		RedactedArgv:   append([]string(nil), payload.RedactedArgv...),
		Env:            append([]string(nil), payload.Env...),
	}
	c.hasReceived = true
	c.mu.Unlock()
	return nil
}

func (c *inertBoundaryController) Launch(ctx context.Context, id sandboxrunner.AttemptIdentity, policy sandboxrunner.HardenedPolicy, deadline time.Time) (sandboxrunner.LaunchResult, error) {
	c.launchCalls.Add(1)
	c.mu.Lock()
	if !c.hasReceived {
		c.mu.Unlock()
		return sandboxrunner.LaunchResult{Kind: sandboxrunner.OutcomeDenied}, errors.New("payload not received before launch")
	}
	p := c.received
	c.mu.Unlock()

	// Stage ONLY the verified bytes received by the runner into a private temp
	// path and execute the inert fixture with the received argv[1:] and env.
	stagedPath := filepath.Join(c.stageDir, "staged-inert-"+id.AttemptID)
	if err := os.WriteFile(stagedPath, p.Executable, 0o700); err != nil {
		return sandboxrunner.LaunchResult{Kind: sandboxrunner.OutcomeUnknown}, err
	}
	cmd := exec.CommandContext(ctx, stagedPath, p.Argv[1:]...)
	cmd.Env = append([]string(nil), p.Env...)
	out, err := cmd.CombinedOutput()
	c.execCalls.Add(1)
	if err != nil {
		return sandboxrunner.LaunchResult{Kind: sandboxrunner.OutcomeUnknown}, err
	}
	c.mu.Lock()
	c.stdout = out
	c.mu.Unlock()

	obs := sandboxrunner.ObservedPolicy{
		Enforced:         true,
		OperationDigest:  hex.EncodeToString(id.OperationDigest[:]),
		ImageDigest:      policy.ImageDigest,
		Platform:         policy.Platform,
		UID:              policy.UID,
		GID:              policy.GID,
		ReadOnlyRootFS:   policy.ReadOnlyRootFS,
		Mounts:           append([]sandboxrunner.MountSpec(nil), policy.Mounts...),
		CapDropAll:       policy.CapDropAll,
		NoNewPrivileges:  policy.NoNewPrivileges,
		Privileged:       policy.Privileged,
		SeccompProfile:   policy.SeccompProfile,
		SeccompEnforcing: policy.SeccompEnforcing,
		Namespaces:       policy.Namespaces,
		NetworkMode:      policy.NetworkMode,
		RestartPolicy:    policy.RestartPolicy,
		Limits:           policy.Limits,
	}
	return sandboxrunner.LaunchResult{
		Kind:               sandboxrunner.OutcomeRunning,
		InstanceID:         "inert-inst-" + id.AttemptID,
		InstanceBindingRef: "inert-bind-" + id.AttemptID,
		ObservedPolicy:     obs,
		OperationID:        id.OperationID,
		Deadline:           deadline,
	}, nil
}

func (c *inertBoundaryController) WaitAndCleanup(_ context.Context, id sandboxrunner.AttemptIdentity, instanceID string, _ time.Time, _ time.Duration) (sandboxrunner.WaitOutcome, error) {
	code := 0
	return sandboxrunner.WaitOutcome{
		Kind:                 sandboxrunner.OutcomeRemoved,
		InstanceID:           instanceID,
		InstanceBindingRef:   "inert-bind-" + id.AttemptID,
		OperationID:          id.OperationID,
		ExitCode:             &code,
		TerminationConfirmed: true,
		CleanupVerified:      true,
		EvidenceRef:          "ev-" + id.AttemptID,
		ReceiptRef:           "rcpt-" + id.AttemptID,
	}, nil
}

func (c *inertBoundaryController) StopAndCleanup(_ context.Context, id sandboxrunner.AttemptIdentity, instanceID string) (sandboxrunner.CleanupOutcome, error) {
	code := 0
	return sandboxrunner.CleanupOutcome{
		Kind:                 sandboxrunner.OutcomeRemoved,
		InstanceID:           instanceID,
		InstanceBindingRef:   "inert-bind-" + id.AttemptID,
		OperationID:          id.OperationID,
		ExitCode:             &code,
		TerminationConfirmed: true,
		CleanupVerified:      true,
		EvidenceRef:          "ev-" + id.AttemptID,
		ReceiptRef:           "rcpt-" + id.AttemptID,
	}, nil
}

func (c *inertBoundaryController) LookupOwned(context.Context, sandboxrunner.AttemptIdentity, string) (outbound.AttemptOwnedInstance, error) {
	return outbound.AttemptOwnedInstance{}, errors.New("unused")
}

func (c *inertBoundaryController) ReconcileAndCleanup(context.Context, sandboxrunner.AttemptIdentity, string) (sandboxrunner.CleanupOutcome, error) {
	return sandboxrunner.CleanupOutcome{Kind: sandboxrunner.OutcomeUnknown}, errors.New("unused")
}

func inertHardenedPolicy() sandboxrunner.HardenedPolicy {
	return sandboxrunner.HardenedPolicy{
		ImageDigest:      "sha256:" + strings.Repeat("b", 64),
		Platform:         "linux/amd64",
		UID:              10001,
		GID:              10001,
		ReadOnlyRootFS:   true,
		Mounts:           []sandboxrunner.MountSpec{{Type: "tmpfs", Target: "/tmp", SizeBytes: 64 << 20, NoExec: true, NoSuid: true, NoDev: true}},
		CapDropAll:       true,
		NoNewPrivileges:  true,
		Privileged:       false,
		SeccompProfile:   "morn1ngst4r-default-v1",
		SeccompEnforcing: true,
		Namespaces: sandboxrunner.NamespacePolicy{
			PIDPrivate: true, IPCPrivate: true, UTSPrivate: true,
			MountPrivate: true, NetPrivate: true, UserPrivate: true, CgroupPrivate: true,
		},
		NetworkMode:   "none",
		RestartPolicy: "no",
		Limits: sandboxrunner.ResourceLimits{
			CPUQuotaNanos:    500_000_000,
			CPUTimeLimit:     30 * time.Second,
			MemoryBytes:      256 << 20,
			SwapDisabled:     true,
			SwapBytes:        0,
			PIDsLimit:        64,
			MaxScratchBytes:  64 << 20,
			MaxFileSizeBytes: 16 << 20,
			MaxOutputBytes:   1 << 20,
			WallDeadline:     2 * time.Minute,
		},
	}
}

func TestM10ExactBytesArgvEnvObservedAtRunnerBoundaryAndRefusedOnMismatch(t *testing.T) {
	// Inert local executable fixture: prints one deterministic JSONL line reporting
	// a marker, its args, its HOME, and whether HTTP_PROXY leaked. Zero network.
	inertScript := []byte("#!/bin/sh\nprintf '{\"marker\":\"verified-v1\",\"args\":\"%s\",\"home\":\"%s\",\"proxy\":\"%s\"}\\n' \"$*\" \"$HOME\" \"${HTTP_PROXY:-none}\"\n")
	binPath := filepath.Join(t.TempDir(), "inert-tool")
	if err := os.WriteFile(binPath, inertScript, 0o755); err != nil {
		t.Fatalf("write inert fixture: %v", err)
	}
	binSum := sha256.Sum256(inertScript)
	binSHA := hex.EncodeToString(binSum[:])

	manifest := tools.Manifest{
		ToolKey:                       "inert-boundary",
		Version:                       "1.0.0",
		Source:                        "local-inert-fixture",
		BinaryPath:                    binPath,
		BinarySHA256:                  binSHA,
		StaticallyLinked:              true,
		SupportsDoubleDash:            true,
		UpdateCheckDisabled:           true,
		TelemetryDisabled:             true,
		CallbackDisabled:              true,
		SecretDelivery:                tools.SecretDeliveryProtectedFile,
		SandboxSecretDeliveryVerified: true,
		SecretFlag:                    "-auth-file",
		Destinations: tools.DestinationPolicy{
			Declared:      true,
			TargetAllowed: true,
		},
		Operations: map[string]tools.OperationSpec{
			"passive_enum": {
				Kind:       "passive_enum",
				Category:   operation.CategoryPassiveRecon,
				FixedFlags: []string{"-duc", "-silent", "-json"},
				Idempotent: true,
				Parameters: map[string]tools.ParameterSpec{
					"host": {Type: tools.ParamHost, Flag: "-d", Required: true},
				},
			},
		},
	}
	reg, err := tools.NewRegistry(manifest)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	now := time.Date(2026, 12, 3, 3, 0, 0, 0, time.UTC)
	op, err := reg.BuildOperation(tools.BuildOperationInput{
		AssessmentID: "a1", ToolKey: "inert-boundary", Kind: "passive_enum", Target: "app.test", Port: 443,
		Params:       map[string]string{"host": "app.test"},
		Destinations: []string{"app.test:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
	})
	if err != nil {
		t.Fatalf("BuildOperation: %v", err)
	}
	rule, err := scope.NewRule(scope.KindDomain, false, "app.test", "", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	jobID := "00000000-0000-4000-8000-000000000101"
	attemptID := "00000000-0000-4000-8000-000000000202"
	opID := "00000000-0000-4000-8000-000000000303"
	verdict := scope.Decide(scope.DecisionInput{
		Point: scope.PointE3, DecisionID: "00000000-0000-4000-8000-000000000404", Now: now,
		Operation: op, Rules: scope.RuleSet{rule},
		Policy:     scope.PolicyState{ScopeVersionID: "00000000-0000-4000-8000-000000000505", PolicySnapshot: sha256.Sum256([]byte("snap"))},
		Validation: scope.ValidationState{ID: "00000000-0000-4000-8000-000000000606", Current: true},
		Job:        approval.JobID(jobID), PreviousTreeConfirmed: true,
	})
	if verdict.Outcome != scope.OutcomeAllow {
		t.Fatalf("E3 verdict = %+v", verdict)
	}

	// Host env poisoning must NOT reach the runner fixture's environment.
	t.Setenv("HTTP_PROXY", "http://inherited-evil.test:3128")
	t.Setenv("HTTPS_PROXY", "http://inherited-evil.test:3128")

	ctrl := &inertBoundaryController{stageDir: t.TempDir(), policy: inertHardenedPolicy()}
	runner, err := sandboxrunner.New(sandboxrunner.Config{
		Backend:                outbound.BackendIdentity{ID: "inert-boundary-backend", Generation: 1},
		Policy:                 inertHardenedPolicy(),
		Probe:                  inertBoundaryProbe{},
		Controller:             ctrl,
		Now:                    func() time.Time { return now },
		RequireVerifiedPayload: true,
	})
	if err != nil {
		t.Fatalf("sandboxrunner.New: %v", err)
	}

	// 1. Valid launch + on-disk swap AFTER ReadAndVerifyBinary (without mutating
	// the sealed bundle): the runner fixture must still observe and execute the
	// exact verified bytes, exact argv, and allow-listed env!
	jobDir := t.TempDir()
	launcher := &tools.Launcher{
		Registry: reg,
		Runner:   runner,
		Now:      func() time.Time { return now },
		BeforeDispatchHook: func(_ *tools.DispatchBundle) {
			// Overwrite the original disk binary after verification to prove the
			// runner executes the verified in-memory bytes, never re-reads disk.
			_ = os.WriteFile(binPath, []byte("#!/bin/sh\necho '{\"marker\":\"TAMPERED-DISK\"}'\n"), 0o755)
		},
	}
	baseSpec := outbound.LaunchSpec{
		AttemptID:          attemptID,
		JobID:              jobID,
		OperationID:        opID,
		Epoch:              1,
		Worker:             "worker-1",
		RecoveryGeneration: 1,
		OperationDigest:    op.Hash(),
		MaxDuration:        time.Minute,
		Operation:          op,
		Authorized:         verdict.Authorized,
	}
	res, err := launcher.Launch(context.Background(), tools.LaunchRequest{
		LaunchSpec: baseSpec,
		JobDir:     jobDir,
	})
	if err != nil {
		t.Fatalf("Launcher.Launch valid: %v", err)
	}
	defer res.Invocation.Cleanup()

	exit := <-res.Process.Done()
	if exit.Err != nil || exit.Code != 0 {
		t.Fatalf("process exit = (%+v), want code 0", exit)
	}
	if ctrl.receiveCalls.Load() != 1 || ctrl.launchCalls.Load() != 1 || ctrl.execCalls.Load() != 1 {
		t.Fatalf("counts receive=%d launch=%d exec=%d, want 1/1/1", ctrl.receiveCalls.Load(), ctrl.launchCalls.Load(), ctrl.execCalls.Load())
	}

	// Assert exact bytes, argv, and environment received by the runner fixture.
	ctrl.mu.Lock()
	gotPayload := ctrl.received
	gotStdout := append([]byte(nil), ctrl.stdout...)
	ctrl.mu.Unlock()

	if !bytes.Equal(gotPayload.Executable, inertScript) {
		t.Fatalf("runner observed executable bytes mismatch: got %q, want %q", gotPayload.Executable, inertScript)
	}
	if gotPayload.ExecutableSHA != binSHA || gotPayload.ExecutablePath != binPath {
		t.Fatalf("runner observed executable identity mismatch: path=%q sha=%q", gotPayload.ExecutablePath, gotPayload.ExecutableSHA)
	}
	wantArgv := []string{binPath, "-duc", "-silent", "-json", "-d", "app.test"}
	if !slices.Equal(gotPayload.Argv, wantArgv) {
		t.Fatalf("runner observed argv = %v, want %v", gotPayload.Argv, wantArgv)
	}
	if !slices.Contains(gotPayload.Env, "HOME="+jobDir) {
		t.Fatalf("runner observed env missing HOME=%s: %v", jobDir, gotPayload.Env)
	}
	for _, kv := range gotPayload.Env {
		if strings.Contains(kv, "inherited-evil.test") {
			t.Fatalf("inherited proxy leaked to runner fixture env: %q", kv)
		}
	}

	// Parse the inert fixture's JSONL output via M10 strict parser to prove the
	// staged exact bytes actually ran (not the tampered disk binary).
	type fixtureOut struct {
		Marker string `json:"marker"`
		Args   string `json:"args"`
		Home   string `json:"home"`
		Proxy  string `json:"proxy"`
	}
	recs, err := tools.ParseJSONL[fixtureOut](bytes.NewReader(gotStdout), tools.DefaultJSONLLimits())
	if err != nil || len(recs) != 1 {
		t.Fatalf("ParseJSONL(fixture stdout=%q) = (%+v, %v)", gotStdout, recs, err)
	}
	if recs[0].Marker != "verified-v1" || recs[0].Args != "-duc -silent -json -d app.test" || recs[0].Home != jobDir || recs[0].Proxy != "none" {
		t.Fatalf("inert fixture observed unexpected execution: %+v", recs[0])
	}

	// 2. Missing or mismatched executable bytes / SHA / argv / env at the runner
	// boundary MUST be rejected BEFORE Controller.Launch (0 launches, 0 execs).
	validPayload := func() *outbound.VerifiedToolPayload {
		return &outbound.VerifiedToolPayload{
			ToolKey:        "inert-boundary",
			ToolVersion:    "1.0.0",
			ExecutablePath: binPath,
			ExecutableSHA:  binSHA,
			Executable:     append([]byte(nil), inertScript...),
			Argv:           append([]string(nil), wantArgv...),
			RedactedArgv:   append([]string(nil), wantArgv...),
			Env:            []string{"HOME=" + jobDir, "PATH=/usr/bin:/bin"},
		}
	}

	badCases := []struct {
		name   string
		mutate func(*outbound.LaunchSpec)
	}{
		{"missing_payload", func(s *outbound.LaunchSpec) { s.Payload = nil }},
		{"empty_executable_bytes", func(s *outbound.LaunchSpec) { s.Payload.Executable = nil }},
		{"mutated_executable_byte", func(s *outbound.LaunchSpec) { s.Payload.Executable[0] ^= 0xff }},
		{"wrong_sha256", func(s *outbound.LaunchSpec) { s.Payload.ExecutableSHA = strings.Repeat("0", 64) }},
		{"relative_executable_path", func(s *outbound.LaunchSpec) { s.Payload.ExecutablePath = "relative/bin"; s.Payload.Argv[0] = "relative/bin" }},
		{"empty_argv", func(s *outbound.LaunchSpec) { s.Payload.Argv = nil }},
		{"argv0_mismatch", func(s *outbound.LaunchSpec) { s.Payload.Argv[0] = "/tmp/other-bin" }},
		{"argv_nul_byte", func(s *outbound.LaunchSpec) { s.Payload.Argv = append(s.Payload.Argv, "bad\x00arg") }},
		{"empty_env", func(s *outbound.LaunchSpec) { s.Payload.Env = nil }},
		{"malformed_env_no_equals", func(s *outbound.LaunchSpec) { s.Payload.Env = []string{"NO_EQUALS_ENTRY"} }},
		{"env_newline", func(s *outbound.LaunchSpec) { s.Payload.Env = []string{"HOME=/tmp\nEVIL=1"} }},
	}

	for _, tc := range badCases {
		t.Run("runner_refuses_"+tc.name, func(t *testing.T) {
			c := &inertBoundaryController{stageDir: t.TempDir(), policy: inertHardenedPolicy()}
			r, err := sandboxrunner.New(sandboxrunner.Config{
				Backend:                outbound.BackendIdentity{ID: "inert-boundary-backend", Generation: 1},
				Policy:                 inertHardenedPolicy(),
				Probe:                  inertBoundaryProbe{},
				Controller:             c,
				Now:                    func() time.Time { return now },
				RequireVerifiedPayload: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			spec := baseSpec
			spec.Payload = validPayload()
			tc.mutate(&spec)

			if err := r.Preflight(context.Background(), spec); !errors.Is(err, sandboxrunner.ErrInvalidToolPayload) {
				t.Fatalf("Preflight(%s) = %v, want ErrInvalidToolPayload", tc.name, err)
			}
			if _, err := r.Start(context.Background(), spec); !errors.Is(err, sandboxrunner.ErrInvalidToolPayload) {
				t.Fatalf("Start(%s) = %v, want ErrInvalidToolPayload", tc.name, err)
			}
			if c.launchCalls.Load() != 0 || c.execCalls.Load() != 0 || c.receiveCalls.Load() != 0 {
				t.Fatalf("%s reached controller: receive=%d launch=%d exec=%d, want 0/0/0",
					tc.name, c.receiveCalls.Load(), c.launchCalls.Load(), c.execCalls.Load())
			}
		})
	}

	// 3. Receiver refusal before Controller.Launch also stops execution fail-closed.
	t.Run("receiver_refusal_stops_before_launch", func(t *testing.T) {
		c := &inertBoundaryController{stageDir: t.TempDir(), policy: inertHardenedPolicy(), receiveErr: errors.New("staging rejected")}
		r, err := sandboxrunner.New(sandboxrunner.Config{
			Backend:                outbound.BackendIdentity{ID: "inert-boundary-backend", Generation: 1},
			Policy:                 inertHardenedPolicy(),
			Probe:                  inertBoundaryProbe{},
			Controller:             c,
			Now:                    func() time.Time { return now },
			RequireVerifiedPayload: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		spec := baseSpec
		spec.Payload = validPayload()
		if _, err := r.Start(context.Background(), spec); !errors.Is(err, sandboxrunner.ErrInvalidToolPayload) {
			t.Fatalf("Start(receiver refusal) = %v, want ErrInvalidToolPayload", err)
		}
		if c.receiveCalls.Load() != 1 || c.launchCalls.Load() != 0 || c.execCalls.Load() != 0 {
			t.Fatalf("receiver refusal counts: receive=%d launch=%d exec=%d, want 1/0/0",
				c.receiveCalls.Load(), c.launchCalls.Load(), c.execCalls.Load())
		}
	})

	// 4. Controller without ToolPayloadReceiver MUST be rejected before
	// Controller.Launch both when payload is required and when payload is supplied.
	t.Run("controller_without_payload_receiver_rejected_before_launch", func(t *testing.T) {
		cases := []struct {
			name    string
			require bool
			payload *outbound.VerifiedToolPayload
		}{
			{"required_with_payload", true, validPayload()},
			{"required_without_payload", true, nil},
			{"optional_with_payload_supplied", false, validPayload()},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				bare := &noPayloadReceiverController{}
				r, err := sandboxrunner.New(sandboxrunner.Config{
					Backend:                outbound.BackendIdentity{ID: "bare-controller-backend", Generation: 1},
					Policy:                 inertHardenedPolicy(),
					Probe:                  inertBoundaryProbe{},
					Controller:             bare,
					Now:                    func() time.Time { return now },
					RequireVerifiedPayload: tc.require,
				})
				if err != nil {
					t.Fatal(err)
				}
				spec := baseSpec
				spec.Payload = tc.payload
				if err := r.Preflight(context.Background(), spec); !errors.Is(err, sandboxrunner.ErrInvalidToolPayload) {
					t.Fatalf("Preflight(%s) = %v, want ErrInvalidToolPayload", tc.name, err)
				}
				if _, err := r.Start(context.Background(), spec); !errors.Is(err, sandboxrunner.ErrInvalidToolPayload) {
					t.Fatalf("Start(%s) = %v, want ErrInvalidToolPayload", tc.name, err)
				}
				if bare.launchCalls.Load() != 0 {
					t.Fatalf("%s reached Controller.Launch %d times, want 0", tc.name, bare.launchCalls.Load())
				}
			})
		}
	})
}

// noPayloadReceiverController intentionally implements ONLY sandboxrunner.Controller
// and NOT sandboxrunner.ToolPayloadReceiver.
type noPayloadReceiverController struct {
	launchCalls atomic.Int32
}

var _ sandboxrunner.Controller = (*noPayloadReceiverController)(nil)

func (c *noPayloadReceiverController) Launch(context.Context, sandboxrunner.AttemptIdentity, sandboxrunner.HardenedPolicy, time.Time) (sandboxrunner.LaunchResult, error) {
	c.launchCalls.Add(1)
	return sandboxrunner.LaunchResult{Kind: sandboxrunner.OutcomeDenied}, errors.New("must never be called")
}
func (c *noPayloadReceiverController) WaitAndCleanup(context.Context, sandboxrunner.AttemptIdentity, string, time.Time, time.Duration) (sandboxrunner.WaitOutcome, error) {
	return sandboxrunner.WaitOutcome{Kind: sandboxrunner.OutcomeUnknown}, errors.New("unused")
}
func (c *noPayloadReceiverController) StopAndCleanup(context.Context, sandboxrunner.AttemptIdentity, string) (sandboxrunner.CleanupOutcome, error) {
	return sandboxrunner.CleanupOutcome{Kind: sandboxrunner.OutcomeUnknown}, errors.New("unused")
}
func (c *noPayloadReceiverController) LookupOwned(context.Context, sandboxrunner.AttemptIdentity, string) (outbound.AttemptOwnedInstance, error) {
	return outbound.AttemptOwnedInstance{}, errors.New("unused")
}
func (c *noPayloadReceiverController) ReconcileAndCleanup(context.Context, sandboxrunner.AttemptIdentity, string) (sandboxrunner.CleanupOutcome, error) {
	return sandboxrunner.CleanupOutcome{Kind: sandboxrunner.OutcomeUnknown}, errors.New("unused")
}
