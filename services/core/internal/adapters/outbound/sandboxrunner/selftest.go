package sandboxrunner

import (
	"context"
	"fmt"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// RequiredRuntimeLayers enumerates the isolation layers verified by the startup
// self-test and per-launch preflight (M8 G-sandbox).
var RequiredRuntimeLayers = []string{
	"runtime_available",
	"rootless_userns",
	"seccomp",
	"read_only_rootfs",
	"cap_drop_all",
	"no_new_privileges",
	"private_namespaces",
	"network_none",
	"resource_limits",
	"bounded_tmpfs_scratch",
}

// RuntimeCapabilities reports which isolation layers the underlying container
// runtime actually proved at self-test / preflight time.
type RuntimeCapabilities struct {
	RuntimeAvailable    bool
	RootlessUserNS      bool
	Seccomp             bool
	ReadOnlyRootFS      bool
	CapDropAll          bool
	NoNewPrivileges     bool
	PrivateNamespaces   bool
	NetworkNone         bool
	ResourceLimits      bool
	BoundedTmpfsScratch bool
	Detail              string
}

// Missing returns the names of every required runtime layer that is false.
func (c RuntimeCapabilities) Missing() []string {
	checks := []struct {
		name string
		ok   bool
	}{
		{"runtime_available", c.RuntimeAvailable},
		{"rootless_userns", c.RootlessUserNS},
		{"seccomp", c.Seccomp},
		{"read_only_rootfs", c.ReadOnlyRootFS},
		{"cap_drop_all", c.CapDropAll},
		{"no_new_privileges", c.NoNewPrivileges},
		{"private_namespaces", c.PrivateNamespaces},
		{"network_none", c.NetworkNone},
		{"resource_limits", c.ResourceLimits},
		{"bounded_tmpfs_scratch", c.BoundedTmpfsScratch},
	}
	var missing []string
	for _, ch := range checks {
		if !ch.ok {
			missing = append(missing, ch.name)
		}
	}
	return missing
}

// LayerProbe probes the configured container runtime for required isolation layers.
type LayerProbe interface {
	Probe(ctx context.Context, policy HardenedPolicy) (RuntimeCapabilities, error)
}

// SelfTestResult records the outcome of a startup self-test or preflight check.
type SelfTestResult struct {
	Passed        bool
	MissingLayers []string
	Detail        string
}

// SelfTest runs the M8 startup self-test against the configured baseline policy
// and runtime probe. Any missing policy or runtime layer fails closed with
// outbound.ErrSandboxUnavailable naming every missing layer.
func (r *Runner) SelfTest(ctx context.Context) (SelfTestResult, error) {
	if r == nil || ctx == nil {
		return SelfTestResult{}, fmt.Errorf("%w: %w", outbound.ErrSandboxUnavailable, ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return SelfTestResult{}, fmt.Errorf("%w: %v", outbound.ErrSandboxUnavailable, err)
	}
	policyMissing := MissingLayers(r.policy)
	if len(policyMissing) > 0 {
		res := SelfTestResult{Passed: false, MissingLayers: policyMissing, Detail: "policy_missing_layers"}
		return res, fmt.Errorf("%w: missing layers: %s", outbound.ErrSandboxUnavailable, strings.Join(policyMissing, ", "))
	}
	caps, err := r.probe.Probe(ctx, clonePolicy(r.policy))
	if err != nil {
		res := SelfTestResult{Passed: false, MissingLayers: []string{"runtime_available"}, Detail: "probe_failed"}
		return res, fmt.Errorf("%w: missing layers: runtime_available (%v)", outbound.ErrSandboxUnavailable, err)
	}
	runtimeMissing := caps.Missing()
	if len(runtimeMissing) > 0 {
		res := SelfTestResult{Passed: false, MissingLayers: runtimeMissing, Detail: caps.Detail}
		return res, fmt.Errorf("%w: missing layers: %s", outbound.ErrSandboxUnavailable, strings.Join(runtimeMissing, ", "))
	}
	return SelfTestResult{Passed: true, Detail: caps.Detail}, nil
}
