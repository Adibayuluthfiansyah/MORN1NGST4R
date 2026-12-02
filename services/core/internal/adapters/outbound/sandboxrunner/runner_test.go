package sandboxrunner_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/sandboxrunner"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func validPolicy() sandboxrunner.HardenedPolicy {
	return sandboxrunner.HardenedPolicy{
		ImageDigest:     "sha256:" + strings.Repeat("a", 64),
		Platform:        "linux/amd64",
		UID:             10001,
		GID:             10001,
		ReadOnlyRootFS:  true,
		Mounts:          []sandboxrunner.MountSpec{{Type: "tmpfs", Target: "/tmp", SizeBytes: 64 << 20, NoExec: true, NoSuid: true, NoDev: true}},
		CapDropAll:      true,
		NoNewPrivileges: true,
		Privileged:      false,
		SeccompProfile:  "morn1ngst4r-default-v1",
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

func observedOf(p sandboxrunner.HardenedPolicy, digest [32]byte) sandboxrunner.ObservedPolicy {
	return sandboxrunner.ObservedPolicy{
		Enforced:         true,
		OperationDigest:  hex.EncodeToString(digest[:]),
		ImageDigest:      p.ImageDigest,
		Platform:         p.Platform,
		UID:              p.UID,
		GID:              p.GID,
		ReadOnlyRootFS:   p.ReadOnlyRootFS,
		Mounts:           append([]sandboxrunner.MountSpec(nil), p.Mounts...),
		CapDropAll:       p.CapDropAll,
		CapAdd:           append([]string(nil), p.CapAdd...),
		NoNewPrivileges:  p.NoNewPrivileges,
		Privileged:       p.Privileged,
		SeccompProfile:   p.SeccompProfile,
		SeccompEnforcing: p.SeccompEnforcing,
		Namespaces:       p.Namespaces,
		NetworkMode:      p.NetworkMode,
		PublishedPorts:   append([]string(nil), p.PublishedPorts...),
		HostBinds:        append([]string(nil), p.HostBinds...),
		HostSockets:      append([]string(nil), p.HostSockets...),
		Devices:          append([]string(nil), p.Devices...),
		RestartPolicy:    p.RestartPolicy,
		Limits:           p.Limits,
	}
}

func fullCaps() sandboxrunner.RuntimeCapabilities {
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
		Detail:              "synthetic-ok",
	}
}

type fakeProbe struct {
	caps sandboxrunner.RuntimeCapabilities
	err  error
}

func (p fakeProbe) Probe(context.Context, sandboxrunner.HardenedPolicy) (sandboxrunner.RuntimeCapabilities, error) {
	return p.caps, p.err
}

type fakeController struct {
	mu           sync.Mutex
	launchRes    sandboxrunner.LaunchResult
	launchErr    error
	waitRes      sandboxrunner.WaitOutcome
	waitErr      error
	waitBlock    chan struct{}
	stopRes      sandboxrunner.CleanupOutcome
	stopErr      error
	stopCalls    int
	lookupRes    outbound.AttemptOwnedInstance
	lookupErr    error
	reconcileRes sandboxrunner.CleanupOutcome
	reconcileErr error
}

func (c *fakeController) Launch(context.Context, sandboxrunner.AttemptIdentity, sandboxrunner.HardenedPolicy, time.Time) (sandboxrunner.LaunchResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.launchRes, c.launchErr
}

func (c *fakeController) WaitAndCleanup(ctx context.Context, _ sandboxrunner.AttemptIdentity, _ string, _ time.Time, _ time.Duration) (sandboxrunner.WaitOutcome, error) {
	c.mu.Lock()
	blk := c.waitBlock
	c.mu.Unlock()
	if blk != nil {
		select {
		case <-blk:
		case <-ctx.Done():
			return sandboxrunner.WaitOutcome{}, ctx.Err()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waitRes, c.waitErr
}

func (c *fakeController) StopAndCleanup(context.Context, sandboxrunner.AttemptIdentity, string) (sandboxrunner.CleanupOutcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopCalls++
	return c.stopRes, c.stopErr
}

func (c *fakeController) LookupOwned(context.Context, sandboxrunner.AttemptIdentity, string) (outbound.AttemptOwnedInstance, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lookupRes, c.lookupErr
}

func (c *fakeController) ReconcileAndCleanup(context.Context, sandboxrunner.AttemptIdentity, string) (sandboxrunner.CleanupOutcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reconcileRes, c.reconcileErr
}

func makeLaunchSpec(t *testing.T, now time.Time) outbound.LaunchSpec {
	t.Helper()
	op, err := operation.New(operation.Spec{
		AssessmentID: "assess-1", ToolKey: "httpx", Kind: "probe", Category: operation.CategoryPassiveRecon,
		Target: "app.example.com", Port: 443, Params: map[string]string{"depth": "1"},
		Destinations: []string{"app.example.com:443"},
		Limits:       operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
		ManifestDigest: [32]byte{7},
	})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := scope.NewRule(scope.KindDomain, false, "app.example.com", "", scope.DefaultPrefixMin())
	if err != nil {
		t.Fatal(err)
	}
	dec := scope.Decide(scope.DecisionInput{
		Point: scope.PointE3, DecisionID: "dec-1", Now: now, Operation: op, Rules: scope.RuleSet{rule},
		Policy: scope.PolicyState{ScopeVersionID: "sv-1", PolicySnapshot: sha256.Sum256([]byte("p"))},
		Validation: scope.ValidationState{ID: "val-1", Current: true},
		Job: approval.JobID("job-1"), PreviousTreeConfirmed: true,
	})
	if dec.Outcome != scope.OutcomeAllow || dec.Authorized.IsZero() {
		t.Fatalf("scope.Decide = %+v", dec)
	}
	return outbound.LaunchSpec{
		AttemptID: "att-1", JobID: "job-1", OperationID: "op-1", Epoch: 1, Worker: "w-1",
		RecoveryGeneration: 1, OperationDigest: op.Hash(), MaxDuration: time.Minute,
		Operation: op, Authorized: dec.Authorized,
	}
}

func TestSelfTestAndPreflightRefuseEverySimulatedMissingLayer(t *testing.T) {
	now := time.Now()
	spec := makeLaunchSpec(t, now)
	ctrl := &fakeController{}

	layerMutators := map[string]func(*sandboxrunner.RuntimeCapabilities){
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
	for layer, mutate := range layerMutators {
		t.Run("runtime_missing_"+layer, func(t *testing.T) {
			caps := fullCaps()
			mutate(&caps)
			r, err := sandboxrunner.New(sandboxrunner.Config{
				Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
				Policy:  validPolicy(), Probe: fakeProbe{caps: caps}, Controller: ctrl, Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			res, serr := r.SelfTest(t.Context())
			if res.Passed || !errors.Is(serr, outbound.ErrSandboxUnavailable) || !strings.Contains(serr.Error(), layer) {
				t.Fatalf("SelfTest = (%+v, %v), want ErrSandboxUnavailable naming %q", res, serr, layer)
			}
			if perr := r.Preflight(t.Context(), spec); !errors.Is(perr, outbound.ErrSandboxUnavailable) || !strings.Contains(perr.Error(), layer) {
				t.Fatalf("Preflight = %v, want ErrSandboxUnavailable naming %q", perr, layer)
			}
		})
	}

	// Policy-level missing layers are rejected at construction time (fail-closed).
	policyMutators := map[string]func(*sandboxrunner.HardenedPolicy){
		"pinned_image_digest":   func(p *sandboxrunner.HardenedPolicy) { p.ImageDigest = "alpine:latest" },
		"non_root_uid_gid":      func(p *sandboxrunner.HardenedPolicy) { p.UID = 0 },
		"read_only_rootfs":      func(p *sandboxrunner.HardenedPolicy) { p.ReadOnlyRootFS = false },
		"cap_drop_all":          func(p *sandboxrunner.HardenedPolicy) { p.CapAdd = []string{"NET_RAW"} },
		"no_new_privileges":     func(p *sandboxrunner.HardenedPolicy) { p.NoNewPrivileges = false },
		"seccomp":               func(p *sandboxrunner.HardenedPolicy) { p.SeccompProfile = "unconfined" },
		"private_namespaces":    func(p *sandboxrunner.HardenedPolicy) { p.Namespaces.NetPrivate = false },
		"network_none":          func(p *sandboxrunner.HardenedPolicy) { p.NetworkMode = "bridge" },
		"no_host_mounts":        func(p *sandboxrunner.HardenedPolicy) { p.HostSockets = []string{"/var/run/docker.sock"} },
		"restart_policy_no":     func(p *sandboxrunner.HardenedPolicy) { p.RestartPolicy = "always" },
		"resource_limits":       func(p *sandboxrunner.HardenedPolicy) { p.Limits.SwapDisabled = false },
		"bounded_tmpfs_scratch": func(p *sandboxrunner.HardenedPolicy) { p.Mounts[0].NoExec = false },
	}
	for layer, mutate := range policyMutators {
		t.Run("policy_missing_"+layer, func(t *testing.T) {
			p := validPolicy()
			mutate(&p)
			_, err := sandboxrunner.New(sandboxrunner.Config{
				Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
				Policy:  p, Probe: fakeProbe{caps: fullCaps()}, Controller: ctrl, Now: func() time.Time { return now },
			})
			if !errors.Is(err, sandboxrunner.ErrPolicyViolation) || !strings.Contains(err.Error(), layer) {
				t.Fatalf("New = %v, want ErrPolicyViolation naming %q", err, layer)
			}
		})
	}
}

func TestStartEnforcesAuthEffectivePolicyAndUnknownFailClosed(t *testing.T) {
	now := time.Now()
	spec := makeLaunchSpec(t, now)
	p := validPolicy()

	t.Run("zero AuthorizedOperation refuses WITHOUT fabricating NoLaunchProof (A4-01)", func(t *testing.T) {
		badSpec := spec
		badSpec.Authorized = scope.AuthorizedOperation{}
		r, err := sandboxrunner.New(sandboxrunner.Config{
			Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
			Policy:  p, Probe: fakeProbe{caps: fullCaps()}, Controller: &fakeController{}, Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		proc, serr := r.Start(t.Context(), badSpec)
		if proc != nil || serr == nil {
			t.Fatalf("Start = (%v, %v), want nil proc and error", proc, serr)
		}
		var nl outbound.NoLaunchProver
		if errors.As(serr, &nl) {
			t.Fatalf("local auth denial must NOT fabricate attempt-wide NoLaunchProver: %v", serr)
		}
	})

	t.Run("operation digest mismatch refused before dispatch without NoLaunchProof (A4-02)", func(t *testing.T) {
		badSpec := spec
		badSpec.OperationDigest[0] ^= 0xff
		r, err := sandboxrunner.New(sandboxrunner.Config{
			Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
			Policy:  p, Probe: fakeProbe{caps: fullCaps()}, Controller: &fakeController{}, Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		if perr := r.Preflight(t.Context(), badSpec); !errors.Is(perr, sandboxrunner.ErrOwnershipMismatch) {
			t.Fatalf("Preflight digest mismatch = %v, want ErrOwnershipMismatch", perr)
		}
		proc, serr := r.Start(t.Context(), badSpec)
		if proc != nil || !errors.Is(serr, sandboxrunner.ErrOwnershipMismatch) {
			t.Fatalf("Start digest mismatch = (%v, %v), want ErrOwnershipMismatch", proc, serr)
		}
		var nl outbound.NoLaunchProver
		if errors.As(serr, &nl) {
			t.Fatal("digest mismatch must NOT fabricate NoLaunchProver")
		}
	})

	t.Run("valid journal-backed OutcomeNoLaunch emits NoLaunchProver (A4-01)", func(t *testing.T) {
		ctrl := &fakeController{
			launchRes: sandboxrunner.LaunchResult{
				Kind:                sandboxrunner.OutcomeNoLaunch,
				OperationID:         "op-nl-1",
				NoLaunchProofRef:    "nl-rcpt-1",
				NoEarlierSideEffect: true,
			},
			launchErr: outbound.ErrSandboxUnavailable,
		}
		r, err := sandboxrunner.New(sandboxrunner.Config{
			Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
			Policy:  p, Probe: fakeProbe{caps: fullCaps()}, Controller: ctrl, Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		proc, serr := r.Start(t.Context(), spec)
		if proc != nil || serr == nil {
			t.Fatalf("Start = (%v, %v), want nil proc and error", proc, serr)
		}
		var nl outbound.NoLaunchProver
		if !errors.As(serr, &nl) {
			t.Fatalf("expected NoLaunchProver for valid journal-backed no-launch, got %v", serr)
		}
		proof, ok := nl.NoLaunchProof()
		if !ok || !proof.NoEarlierSideEffect || proof.ProofRef != "nl-rcpt-1" {
			t.Fatalf("unexpected no-launch proof: %+v, ok=%v", proof, ok)
		}
	})

	t.Run("contradictory OutcomeNoLaunch with InstanceID fails closed as UNKNOWN (A4-01)", func(t *testing.T) {
		ctrl := &fakeController{
			launchRes: sandboxrunner.LaunchResult{
				Kind:                sandboxrunner.OutcomeNoLaunch,
				InstanceID:          "ctr-contradictory",
				OperationID:         "op-nl-bad",
				NoLaunchProofRef:    "nl-rcpt-bad",
				NoEarlierSideEffect: true,
			},
		}
		r, err := sandboxrunner.New(sandboxrunner.Config{
			Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
			Policy:  p, Probe: fakeProbe{caps: fullCaps()}, Controller: ctrl, Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		proc, serr := r.Start(t.Context(), spec)
		if proc != nil || !errors.Is(serr, sandboxrunner.ErrAttemptUnknown) {
			t.Fatalf("Start = (%v, %v), want ErrAttemptUnknown", proc, serr)
		}
		var nl outbound.NoLaunchProver
		if errors.As(serr, &nl) {
			t.Fatal("contradictory OutcomeNoLaunch with InstanceID must NOT emit NoLaunchProver")
		}
	})

	t.Run("effective policy drift triggers protective cleanup and returns bare error (no NoLaunchProof)", func(t *testing.T) {
		drifted := observedOf(p, spec.OperationDigest)
		drifted.ReadOnlyRootFS = false
		ctrl := &fakeController{
			launchRes: sandboxrunner.LaunchResult{
				Kind: sandboxrunner.OutcomeRunning, InstanceID: "ctr-drift", InstanceBindingRef: "bind-drift",
				ObservedPolicy: drifted,
			},
		}
		r, err := sandboxrunner.New(sandboxrunner.Config{
			Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
			Policy:  p, Probe: fakeProbe{caps: fullCaps()}, Controller: ctrl, Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		proc, serr := r.Start(t.Context(), spec)
		if proc != nil || !errors.Is(serr, sandboxrunner.ErrEffectivePolicyMismatch) {
			t.Fatalf("Start = (%v, %v), want ErrEffectivePolicyMismatch", proc, serr)
		}
		var nl outbound.NoLaunchProver
		if errors.As(serr, &nl) {
			t.Fatal("policy drift after launch must NOT emit NoLaunchProof")
		}
		if ctrl.stopCalls != 1 {
			t.Fatalf("protective StopAndCleanup calls = %d, want 1", ctrl.stopCalls)
		}
	})

	t.Run("lost backend response stays UNKNOWN without NoLaunchProof", func(t *testing.T) {
		ctrl := &fakeController{
			launchRes: sandboxrunner.LaunchResult{Kind: sandboxrunner.OutcomeUnknown},
			launchErr: errors.New("connection reset by peer"),
		}
		r, err := sandboxrunner.New(sandboxrunner.Config{
			Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
			Policy:  p, Probe: fakeProbe{caps: fullCaps()}, Controller: ctrl, Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		proc, serr := r.Start(t.Context(), spec)
		if proc != nil || !errors.Is(serr, sandboxrunner.ErrAttemptUnknown) {
			t.Fatalf("Start = (%v, %v), want ErrAttemptUnknown", proc, serr)
		}
		var nl outbound.NoLaunchProver
		if errors.As(serr, &nl) {
			t.Fatal("lost backend response must NOT emit NoLaunchProof")
		}
	})
}

func TestNormalExitStopAndRecoveryEnforcement(t *testing.T) {
	now := time.Now()
	spec := makeLaunchSpec(t, now)
	p := validPolicy()
	p.Limits.WallDeadline = spec.MaxDuration
	exit0 := 0
	ctrl := &fakeController{
		launchRes: sandboxrunner.LaunchResult{
			Kind: sandboxrunner.OutcomeRunning, InstanceID: "ctr-1", InstanceBindingRef: "bind-1",
			ObservedPolicy: observedOf(p, spec.OperationDigest),
		},
		waitRes: sandboxrunner.WaitOutcome{
			Kind: sandboxrunner.OutcomeRemoved, InstanceID: "ctr-1", InstanceBindingRef: "bind-1",
			OperationID: "op-wait", ExitCode: &exit0, TerminationConfirmed: true, CleanupVerified: true,
			EvidenceRef: "ev-1", ReceiptRef: "rcpt-1",
		},
		stopRes: sandboxrunner.CleanupOutcome{
			Kind: sandboxrunner.OutcomeRemoved, InstanceID: "ctr-1", InstanceBindingRef: "bind-1",
			OperationID: "op-stop", ExitCode: &exit0, TerminationConfirmed: true, CleanupVerified: true,
			EvidenceRef: "ev-stop", ReceiptRef: "rcpt-stop",
		},
		reconcileRes: sandboxrunner.CleanupOutcome{
			// A4-01: OutcomeUnknown with NoLaunch/TerminationConfirmed metadata set MUST NOT promote to a receipt.
			Kind:                 sandboxrunner.OutcomeUnknown,
			NoLaunch:             true,
			NoEarlierSideEffect:  true,
			OperationID:          "op-spoof",
			TerminationConfirmed: true,
			CleanupVerified:      true,
			ReceiptRef:           "rcpt-spoof",
		},
	}
	r, err := sandboxrunner.New(sandboxrunner.Config{
		Backend: outbound.BackendIdentity{ID: "sb-1", Generation: 1},
		Policy:  p, Probe: fakeProbe{caps: fullCaps()}, Controller: ctrl, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	proc, err := r.Start(t.Context(), spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ex := <-proc.Done()
	if ex.Err != nil || ex.Code != 0 || ex.Receipt == nil || ex.Receipt.ReceiptRef != "rcpt-1" {
		t.Fatalf("ProcessExit = %+v", ex)
	}
	if ok, terr := r.Terminate(t.Context(), spec.AttemptID, "ctr-1"); ok || terr == nil {
		t.Fatalf("legacy Terminate = (%v, %v), want fail-closed", ok, terr)
	}
	// A4-01: Recovery returning OutcomeUnknown (even with proof-shaped booleans) must fail closed.
	_, rerr := r.ReconcileAttempt(t.Context(), outbound.AttemptRecoveryRequest{
		JobID: spec.JobID, AttemptID: spec.AttemptID, ClaimEpoch: spec.Epoch, Worker: spec.Worker,
		RecoveryGeneration: spec.RecoveryGeneration, OperationID: spec.OperationID,
		OperationDigest: spec.OperationDigest, BackendID: "sb-1", BackendGeneration: 1, ProcessRef: "",
	})
	if !errors.Is(rerr, sandboxrunner.ErrAttemptUnknown) {
		t.Fatalf("ReconcileAttempt with OutcomeUnknown+NoLaunch = %v, want ErrAttemptUnknown", rerr)
	}
}

// A4-03: Policy validator parity with frozen Stage 1 containerexecutor/policy.go.
func TestPolicyLimitAndMountOverflowParityWithStage1(t *testing.T) {
	t.Run("MaxFileSizeBytes exceeding MaxScratchBytes is refused", func(t *testing.T) {
		p := validPolicy()
		p.Limits.MaxScratchBytes = 32 << 20
		p.Limits.MaxFileSizeBytes = 64 << 20
		if err := sandboxrunner.ValidatePolicy(p); !errors.Is(err, sandboxrunner.ErrPolicyViolation) {
			t.Fatalf("ValidatePolicy = %v, want ErrPolicyViolation", err)
		}
	})

	t.Run("individually oversized tmpfs mount is refused", func(t *testing.T) {
		p := validPolicy()
		p.Limits.MaxScratchBytes = 32 << 20
		p.Limits.MaxFileSizeBytes = 16 << 20
		p.Mounts = []sandboxrunner.MountSpec{
			{Type: "tmpfs", Target: "/tmp", SizeBytes: 64 << 20, NoExec: true, NoSuid: true, NoDev: true},
		}
		if err := sandboxrunner.ValidatePolicy(p); !errors.Is(err, sandboxrunner.ErrPolicyViolation) {
			t.Fatalf("ValidatePolicy = %v, want ErrPolicyViolation", err)
		}
	})

	t.Run("signed int64 aggregate tmpfs overflow is refused", func(t *testing.T) {
		p := validPolicy()
		p.Limits.MaxScratchBytes = math.MaxInt64 - 1
		p.Limits.MaxFileSizeBytes = 1 << 20
		halfPlus := int64(math.MaxInt64/2) + 100
		p.Mounts = []sandboxrunner.MountSpec{
			{Type: "tmpfs", Target: "/tmp", SizeBytes: halfPlus, NoExec: true, NoSuid: true, NoDev: true},
			{Type: "tmpfs", Target: "/work", SizeBytes: halfPlus, NoExec: true, NoSuid: true, NoDev: true},
		}
		if err := sandboxrunner.ValidatePolicy(p); !errors.Is(err, sandboxrunner.ErrPolicyViolation) {
			t.Fatalf("ValidatePolicy with int64 overflow = %v, want ErrPolicyViolation", err)
		}
	})
}

type stubLifecycleCoord struct {
	inspected   []sandboxrunner.InspectedInstance
	record      sandboxrunner.CoordinatorRecord
	recordFound bool
	recordErr   error
	waitFn      func(ctx context.Context) error
	stopOut     sandboxrunner.CoordinatorOutcome
	stopErr     error
}

func (s *stubLifecycleCoord) Launch(context.Context, sandboxrunner.CoordinatorOwnership, sandboxrunner.HardenedPolicy, time.Time) (sandboxrunner.CoordinatorOutcome, error) {
	return sandboxrunner.CoordinatorOutcome{Kind: sandboxrunner.OutcomeUnknown}, errors.New("unused")
}
func (s *stubLifecycleCoord) Reconcile(context.Context, sandboxrunner.CoordinatorOwnership) (sandboxrunner.CoordinatorOutcome, error) {
	return sandboxrunner.CoordinatorOutcome{Kind: sandboxrunner.OutcomeUnknown}, errors.New("unused")
}
func (s *stubLifecycleCoord) StopAndCleanup(_ context.Context, _ string, _ sandboxrunner.CoordinatorOwnership, _ string, timeoutDeadline time.Time) (sandboxrunner.CoordinatorOutcome, error) {
	if s.stopOut.Kind != "" || s.stopErr != nil {
		out := s.stopOut
		out.Record.TimedOut = !timeoutDeadline.IsZero() && timeoutDeadline.Equal(out.Record.Deadline)
		return out, s.stopErr
	}
	return sandboxrunner.CoordinatorOutcome{Kind: sandboxrunner.OutcomeUnknown}, errors.New("unused")
}
func (s *stubLifecycleCoord) Inspect(context.Context, sandboxrunner.CoordinatorOwnership, string) ([]sandboxrunner.InspectedInstance, error) {
	return s.inspected, nil
}
func (s *stubLifecycleCoord) LookupRecord(context.Context, sandboxrunner.CoordinatorOwnership) (sandboxrunner.CoordinatorRecord, bool, error) {
	return s.record, s.recordFound, s.recordErr
}
func (s *stubLifecycleCoord) RecoverProtective(_ context.Context, _ string, _ sandboxrunner.CoordinatorOwnership, _ string) (sandboxrunner.CoordinatorOutcome, error) {
	return sandboxrunner.CoordinatorOutcome{Kind: sandboxrunner.OutcomeUnknown}, sandboxrunner.ErrAttemptUnknown
}

func (s *stubLifecycleCoord) WaitForExit(ctx context.Context, _ sandboxrunner.CoordinatorOwnership, _ string) error {
	if s.waitFn != nil {
		return s.waitFn(ctx)
	}
	return nil
}

// A4-02: CoordinatorAdapter.LookupOwned must independently verify inspected ownership.
func TestCoordinatorAdapterLookupOwnedRejectsUnprovedOrMismatchedInstance(t *testing.T) {
	digest := sha256.Sum256([]byte("op"))
	id := sandboxrunner.AttemptIdentity{
		JobID: "job-1", AttemptID: "att-1", ClaimEpoch: 1, Worker: "w-1",
		RecoveryGeneration: 1, OperationID: "op-1", OperationDigest: digest,
		BackendID: "sb-1", BackendGeneration: 1,
	}
	goodOwn := sandboxrunner.CoordinatorOwnership{
		JobID: "job-1", AttemptID: "att-1", Epoch: 1,
		OperationDigest: hex.EncodeToString(digest[:]), BackendID: "sb-1", BackendGeneration: 1,
	}

	cases := map[string][]sandboxrunner.InspectedInstance{
		"unproved ownership": {{InstanceID: "ctr-1", Ownership: goodOwn, OwnershipProved: false}},
		"wrong job id":       {{InstanceID: "ctr-1", Ownership: sandboxrunner.CoordinatorOwnership{JobID: "job-other", AttemptID: "att-1", Epoch: 1, OperationDigest: goodOwn.OperationDigest, BackendID: "sb-1", BackendGeneration: 1}, OwnershipProved: true}},
		"wrong epoch":        {{InstanceID: "ctr-1", Ownership: sandboxrunner.CoordinatorOwnership{JobID: "job-1", AttemptID: "att-1", Epoch: 2, OperationDigest: goodOwn.OperationDigest, BackendID: "sb-1", BackendGeneration: 1}, OwnershipProved: true}},
		"duplicate identity": {{InstanceID: "ctr-1", Ownership: goodOwn, OwnershipProved: true}, {InstanceID: "ctr-2", Ownership: goodOwn, OwnershipProved: true}},
	}
	for name, list := range cases {
		t.Run(name, func(t *testing.T) {
			ad, err := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{inspected: list})
			if err != nil {
				t.Fatal(err)
			}
			if _, lerr := ad.LookupOwned(t.Context(), id, ""); !errors.Is(lerr, sandboxrunner.ErrOwnershipMismatch) {
				t.Fatalf("LookupOwned (%s) = %v, want ErrOwnershipMismatch", name, lerr)
			}
		})
	}
}

// A4-R2-01: CoordinatorAdapter.WaitAndCleanup must distinguish normal exit,
// verified wall-clock timeout (exit 0 or nonzero), backend I/O timeout before
// wall deadline, and caller cancellation.
func TestCoordinatorAdapterWaitAndCleanupTimeoutSemantics(t *testing.T) {
	digest := sha256.Sum256([]byte("op-timeout"))
	id := sandboxrunner.AttemptIdentity{
		JobID: "job-1", AttemptID: "att-1", ClaimEpoch: 1, Worker: "w-1",
		RecoveryGeneration: 1, OperationID: "op-1", OperationDigest: digest,
		BackendID: "sb-1", BackendGeneration: 1,
	}
	own := sandboxrunner.CoordinatorOwnership{
		JobID: "job-1", AttemptID: "att-1", Epoch: 1,
		OperationDigest: hex.EncodeToString(digest[:]), BackendID: "sb-1", BackendGeneration: 1,
	}
	settled := func(code int, deadline time.Time) sandboxrunner.CoordinatorOutcome {
		c := code
		return sandboxrunner.CoordinatorOutcome{
			Kind: sandboxrunner.OutcomeRemoved,
			Record: sandboxrunner.CoordinatorRecord{
				State:            sandboxrunner.OutcomeRemoved,
				Ownership:        own,
				InstanceID:       "ctr-1",
				LastOperationID:  "op-stop-1",
				ExitCode:         &c,
				Deadline:         deadline,
				EvidenceProofRef: "ev-1",
				CleanupVerified:  true,
				CleanupReceipt:   "rcpt-1",
				TerminalProof:    true,
			},
		}
	}

	t.Run("normal exit before wall deadline sets TimedOut false", func(t *testing.T) {
		wall := time.Now().Add(time.Minute)
		ad, err := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			waitFn:  func(context.Context) error { return nil },
			stopOut: settled(0, wall),
		})
		if err != nil {
			t.Fatal(err)
		}
		out, werr := ad.WaitAndCleanup(t.Context(), id, "ctr-1", wall, time.Second)
		if werr != nil || out.TimedOut || out.ExitCode == nil || *out.ExitCode != 0 {
			t.Fatalf("WaitAndCleanup = (%+v, %v), want TimedOut=false ExitCode=0", out, werr)
		}
	})

	t.Run("verified wall deadline with exit 0 during shutdown sets TimedOut true", func(t *testing.T) {
		wall := time.Now().Add(20 * time.Millisecond)
		ad, err := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			waitFn: func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
			stopOut: settled(0, wall),
		})
		if err != nil {
			t.Fatal(err)
		}
		out, werr := ad.WaitAndCleanup(t.Context(), id, "ctr-1", wall, time.Second)
		if werr != nil || !out.TimedOut || out.ExitCode == nil || *out.ExitCode != 0 {
			t.Fatalf("WaitAndCleanup = (%+v, %v), want TimedOut=true ExitCode=0", out, werr)
		}
	})

	t.Run("a nil wait response after the wall deadline cannot report normal exit", func(t *testing.T) {
		wall := time.Now().Add(-time.Second)
		ad, err := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			waitFn: func(ctx context.Context) error {
				<-ctx.Done()
				return nil
			},
			stopOut: settled(0, wall),
		})
		if err != nil {
			t.Fatal(err)
		}
		out, werr := ad.WaitAndCleanup(t.Context(), id, "ctr-1", wall, time.Second)
		if werr != nil || !out.TimedOut || !out.CleanupVerified || out.ExitCode == nil || *out.ExitCode != 0 {
			t.Fatalf("WaitAndCleanup = (%+v, %v), want verified cleanup with TimedOut=true and ExitCode=0", out, werr)
		}
	})

	t.Run("verified wall deadline with nonzero exit sets TimedOut true", func(t *testing.T) {
		wall := time.Now().Add(20 * time.Millisecond)
		ad, err := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			waitFn: func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
			stopOut: settled(143, wall),
		})
		if err != nil {
			t.Fatal(err)
		}
		out, werr := ad.WaitAndCleanup(t.Context(), id, "ctr-1", wall, time.Second)
		if werr != nil || !out.TimedOut || out.ExitCode == nil || *out.ExitCode != 143 {
			t.Fatalf("WaitAndCleanup = (%+v, %v), want TimedOut=true ExitCode=143", out, werr)
		}
	})

	t.Run("backend I/O DeadlineExceeded before wall deadline stays fail-closed UNKNOWN", func(t *testing.T) {
		wall := time.Now().Add(time.Minute)
		ad, err := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			waitFn:  func(context.Context) error { return context.DeadlineExceeded },
			stopOut: settled(0, wall),
		})
		if err != nil {
			t.Fatal(err)
		}
		out, werr := ad.WaitAndCleanup(t.Context(), id, "ctr-1", wall, time.Second)
		if !errors.Is(werr, sandboxrunner.ErrAttemptUnknown) || out.Kind != sandboxrunner.OutcomeUnknown || out.TimedOut {
			t.Fatalf("WaitAndCleanup = (%+v, %v), want ErrAttemptUnknown with OutcomeUnknown", out, werr)
		}
	})

	t.Run("caller cancellation is distinct from wall timeout and stays fail-closed", func(t *testing.T) {
		wall := time.Now().Add(time.Minute)
		cctx, cancel := context.WithCancel(t.Context())
		ad, err := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			waitFn: func(ctx context.Context) error {
				cancel()
				<-ctx.Done()
				return ctx.Err()
			},
			stopOut: settled(0, wall),
		})
		if err != nil {
			t.Fatal(err)
		}
		out, werr := ad.WaitAndCleanup(cctx, id, "ctr-1", wall, time.Second)
		if !errors.Is(werr, sandboxrunner.ErrAttemptUnknown) || out.Kind != sandboxrunner.OutcomeUnknown || out.TimedOut {
			t.Fatalf("WaitAndCleanup = (%+v, %v), want ErrAttemptUnknown on caller cancel", out, werr)
		}
	})

	t.Run("a nil wait response cannot hide caller cancellation", func(t *testing.T) {
		wall := time.Now().Add(time.Minute)
		cctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ad, err := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			waitFn: func(context.Context) error {
				cancel()
				return nil
			},
			stopOut: settled(0, wall),
		})
		if err != nil {
			t.Fatal(err)
		}
		out, werr := ad.WaitAndCleanup(cctx, id, "ctr-1", wall, time.Second)
		if !errors.Is(werr, sandboxrunner.ErrAttemptUnknown) || out.Kind != sandboxrunner.OutcomeUnknown || out.CleanupVerified {
			t.Fatalf("WaitAndCleanup = (%+v, %v), want UNKNOWN without a cleanup receipt", out, werr)
		}
	})
}

// A4-R2-02: CoordinatorAdapter.LookupOwned supports read-only journal lookup
// for valid terminal NO_LAUNCH/REMOVED records while keeping absence without
// proof, corrupt records, and contradictions fail-closed.
func TestCoordinatorAdapterLookupOwnedTerminalJournalAndFailClosed(t *testing.T) {
	digest := sha256.Sum256([]byte("op-lookup"))
	id := sandboxrunner.AttemptIdentity{
		JobID: "job-1", AttemptID: "att-1", ClaimEpoch: 1, Worker: "w-1",
		RecoveryGeneration: 1, OperationID: "op-1", OperationDigest: digest,
		BackendID: "sb-1", BackendGeneration: 1,
	}
	own := sandboxrunner.CoordinatorOwnership{
		JobID: "job-1", AttemptID: "att-1", Epoch: 1,
		OperationDigest: hex.EncodeToString(digest[:]), BackendID: "sb-1", BackendGeneration: 1,
	}

	t.Run("valid terminal NO_LAUNCH journal succeeds with zero instances", func(t *testing.T) {
		ad, _ := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			recordFound: true,
			record: sandboxrunner.CoordinatorRecord{
				State: sandboxrunner.OutcomeNoLaunch, Ownership: own,
				LastOperationID: "op-nl", NoLaunchProof: true, NoLaunchReceipt: "nl-rcpt",
			},
		})
		owned, err := ad.LookupOwned(t.Context(), id, "")
		if err != nil || !owned.NoLaunch || !owned.NoEarlierSideEffect || owned.InstanceID != "" {
			t.Fatalf("LookupOwned = (%+v, %v), want NoLaunch=true", owned, err)
		}
	})

	t.Run("valid terminal REMOVED journal succeeds with zero instances", func(t *testing.T) {
		ad, _ := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			recordFound: true,
			record: sandboxrunner.CoordinatorRecord{
				State: sandboxrunner.OutcomeRemoved, Ownership: own, InstanceID: "ctr-1",
				LastOperationID: "op-rm", TerminalProof: true, CleanupVerified: true,
				CleanupReceipt: "rm-rcpt", EvidenceProofRef: "ev-1",
			},
		})
		owned, err := ad.LookupOwned(t.Context(), id, "")
		if err != nil || owned.NoLaunch || owned.InstanceID != "ctr-1" || owned.InstanceBindingRef != "ce-bind-ctr-1" {
			t.Fatalf("LookupOwned = (%+v, %v), want InstanceID=ctr-1", owned, err)
		}
	})

	t.Run("absence without terminal journal proof stays fail-closed", func(t *testing.T) {
		ad, _ := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			recordFound: true,
			record: sandboxrunner.CoordinatorRecord{
				State: sandboxrunner.OutcomeRunning, Ownership: own, InstanceID: "ctr-1",
			},
		})
		if _, err := ad.LookupOwned(t.Context(), id, ""); !errors.Is(err, sandboxrunner.ErrOwnershipMismatch) {
			t.Fatalf("LookupOwned = %v, want ErrOwnershipMismatch", err)
		}
	})

	t.Run("live instance contradicting terminal REMOVED journal stays fail-closed", func(t *testing.T) {
		ad, _ := sandboxrunner.NewCoordinatorAdapter(&stubLifecycleCoord{
			inspected:   []sandboxrunner.InspectedInstance{{InstanceID: "ctr-1", Ownership: own, OwnershipProved: true}},
			recordFound: true,
			record: sandboxrunner.CoordinatorRecord{
				State: sandboxrunner.OutcomeRemoved, Ownership: own, InstanceID: "ctr-1",
				LastOperationID: "op-rm", TerminalProof: true, CleanupVerified: true,
				CleanupReceipt: "rm-rcpt", EvidenceProofRef: "ev-1",
			},
		})
		if _, err := ad.LookupOwned(t.Context(), id, ""); !errors.Is(err, sandboxrunner.ErrOwnershipMismatch) {
			t.Fatalf("LookupOwned = %v, want ErrOwnershipMismatch", err)
		}
	})
}
