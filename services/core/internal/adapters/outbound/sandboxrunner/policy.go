// Package sandboxrunner adapts a fail-closed hardened container lifecycle
// controller to the worker's outbound.AttemptRunner, outbound.ProofAttemptRunner,
// and outbound.BackendIdentityProvider ports (M8 Stage 3).
//
// Under A4-1 this package is source-only and uses no os/exec, syscall, or
// net/http transport; real OCI/Docker daemon wiring stays gated behind A5.
package sandboxrunner

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

var (
	// ErrInvalidConfig indicates a missing required collaborator or invalid config.
	ErrInvalidConfig = errors.New("sandboxrunner: invalid configuration")
	// ErrPolicyViolation indicates a desired policy fails closed validation.
	ErrPolicyViolation = errors.New("sandboxrunner: hardened policy violation")
	// ErrEffectivePolicyMismatch indicates observed container isolation drifted
	// from the desired hardened policy or approved operation digest.
	ErrEffectivePolicyMismatch = errors.New("sandboxrunner: effective policy mismatch")
	// ErrOwnershipMismatch indicates an attempt, job, epoch, worker, recovery
	// generation, operation digest, or backend identity/generation mismatch.
	ErrOwnershipMismatch = errors.New("sandboxrunner: ownership mismatch")
	// ErrAttemptUnknown indicates an ambiguous or lost backend outcome; retry
	// must remain blocked until authoritative reconciliation settles it.
	ErrAttemptUnknown = errors.New("sandboxrunner: attempt outcome unknown")
	// ErrCleanupUnverified indicates termination, evidence retention, or
	// post-remove absence verification could not be proved.
	ErrCleanupUnverified = errors.New("sandboxrunner: cleanup unverified")
	// ErrInvalidToolPayload indicates missing, malformed, or digest-mismatched
	// executable bytes, argv, or environment at the runner boundary (S1.4, S11).
	ErrInvalidToolPayload = errors.New("sandboxrunner: invalid or unverified tool payload")
)

// MountSpec describes one task-private tmpfs mount.
type MountSpec struct {
	Type      string // must be "tmpfs"
	Target    string
	HostPath  string // must be empty
	SizeBytes int64
	ReadOnly  bool
	NoExec    bool
	NoSuid    bool
	NoDev     bool
}

// NamespacePolicy requires all seven Linux container namespaces to be private.
type NamespacePolicy struct {
	PIDPrivate    bool
	IPCPrivate    bool
	UTSPrivate    bool
	MountPrivate  bool
	NetPrivate    bool
	UserPrivate   bool
	CgroupPrivate bool
}

// ResourceLimits bounds CPU, memory, PIDs, scratch, output, and wall time.
type ResourceLimits struct {
	CPUQuotaNanos    int64
	CPUTimeLimit     time.Duration
	MemoryBytes      int64
	SwapDisabled     bool
	SwapBytes        int64
	PIDsLimit        int64
	MaxScratchBytes  int64
	MaxFileSizeBytes int64
	MaxOutputBytes   int64
	WallDeadline     time.Duration
}

// HardenedPolicy is the immutable desired isolation policy for an attempt.
type HardenedPolicy struct {
	ImageDigest      string
	Platform         string
	UID              uint32
	GID              uint32
	ReadOnlyRootFS   bool
	Mounts           []MountSpec
	CapDropAll       bool
	CapAdd           []string
	NoNewPrivileges  bool
	Privileged       bool
	SeccompProfile   string
	SeccompEnforcing bool
	Namespaces       NamespacePolicy
	NetworkMode      string
	PublishedPorts   []string
	HostBinds        []string
	HostSockets      []string
	Devices          []string
	RestartPolicy    string
	Limits           ResourceLimits
}

// ObservedPolicy is the effective isolation state reported by inspection.
type ObservedPolicy struct {
	Enforced         bool
	OperationDigest  string
	ImageDigest      string
	Platform         string
	UID              uint32
	GID              uint32
	ReadOnlyRootFS   bool
	Mounts           []MountSpec
	CapDropAll       bool
	CapAdd           []string
	NoNewPrivileges  bool
	Privileged       bool
	SeccompProfile   string
	SeccompEnforcing bool
	Namespaces       NamespacePolicy
	NetworkMode      string
	PublishedPorts   []string
	HostBinds        []string
	HostSockets      []string
	Devices          []string
	RestartPolicy    string
	Limits           ResourceLimits
}

// MissingLayers returns the names of every required isolation layer violated by p.
// Empty slice means p satisfies the hardened baseline.
func MissingLayers(p HardenedPolicy) []string {
	var missing []string
	if !isSHA256Digest(p.ImageDigest) {
		missing = append(missing, "pinned_image_digest")
	}
	if !isNonEmptyToken(p.Platform) {
		missing = append(missing, "platform")
	}
	if p.UID == 0 || p.GID == 0 {
		missing = append(missing, "non_root_uid_gid")
	}
	if !p.ReadOnlyRootFS {
		missing = append(missing, "read_only_rootfs")
	}
	if !p.CapDropAll || len(p.CapAdd) != 0 {
		missing = append(missing, "cap_drop_all")
	}
	if !p.NoNewPrivileges || p.Privileged {
		missing = append(missing, "no_new_privileges")
	}
	if !p.SeccompEnforcing || !isAllowedSeccompProfile(p.SeccompProfile) {
		missing = append(missing, "seccomp")
	}
	if !p.Namespaces.PIDPrivate || !p.Namespaces.IPCPrivate || !p.Namespaces.UTSPrivate ||
		!p.Namespaces.MountPrivate || !p.Namespaces.NetPrivate || !p.Namespaces.UserPrivate || !p.Namespaces.CgroupPrivate {
		missing = append(missing, "private_namespaces")
	}
	if p.NetworkMode != "none" || len(p.PublishedPorts) != 0 {
		missing = append(missing, "network_none")
	}
	if len(p.HostBinds) != 0 || len(p.HostSockets) != 0 || len(p.Devices) != 0 {
		missing = append(missing, "no_host_mounts")
	}
	if p.RestartPolicy != "no" {
		missing = append(missing, "restart_policy_no")
	}
	if !validLimits(p.Limits) {
		missing = append(missing, "resource_limits")
	}
	if !validMounts(p.Mounts, p.Limits.MaxScratchBytes) {
		missing = append(missing, "bounded_tmpfs_scratch")
	}
	return missing
}

// ValidatePolicy fails closed if any isolation layer in p is missing or invalid.
func ValidatePolicy(p HardenedPolicy) error {
	missing := MissingLayers(p)
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing layers: %s", ErrPolicyViolation, strings.Join(missing, ", "))
	}
	return nil
}

// VerifyEffectivePolicy verifies that an observed container policy matches and
// enforces the desired HardenedPolicy and expected operation digest.
func VerifyEffectivePolicy(desired HardenedPolicy, expectedDigest string, observed ObservedPolicy) error {
	if err := ValidatePolicy(desired); err != nil {
		return err
	}
	if !isNonEmptyToken(expectedDigest) {
		return fmt.Errorf("%w: empty expected operation digest", ErrEffectivePolicyMismatch)
	}
	if !observed.Enforced {
		return fmt.Errorf("%w: effective enforcement not proved", ErrEffectivePolicyMismatch)
	}
	if observed.OperationDigest != expectedDigest {
		return fmt.Errorf("%w: operation digest mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.ImageDigest != desired.ImageDigest || observed.Platform != desired.Platform {
		return fmt.Errorf("%w: image or platform mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.UID != desired.UID || observed.GID != desired.GID {
		return fmt.Errorf("%w: uid/gid mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.ReadOnlyRootFS != desired.ReadOnlyRootFS || !slices.Equal(observed.Mounts, desired.Mounts) {
		return fmt.Errorf("%w: rootfs or mounts mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.CapDropAll != desired.CapDropAll || !slices.Equal(observed.CapAdd, desired.CapAdd) ||
		observed.NoNewPrivileges != desired.NoNewPrivileges || observed.Privileged != desired.Privileged {
		return fmt.Errorf("%w: privilege controls mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.SeccompEnforcing != desired.SeccompEnforcing || observed.SeccompProfile != desired.SeccompProfile {
		return fmt.Errorf("%w: seccomp mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.Namespaces != desired.Namespaces || observed.NetworkMode != desired.NetworkMode ||
		!slices.Equal(observed.PublishedPorts, desired.PublishedPorts) ||
		!slices.Equal(observed.HostBinds, desired.HostBinds) ||
		!slices.Equal(observed.HostSockets, desired.HostSockets) ||
		!slices.Equal(observed.Devices, desired.Devices) ||
		observed.RestartPolicy != desired.RestartPolicy {
		return fmt.Errorf("%w: isolation or network mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.Limits != desired.Limits {
		return fmt.Errorf("%w: resource limits mismatch", ErrEffectivePolicyMismatch)
	}
	return nil
}

func validLimits(l ResourceLimits) bool {
	return l.CPUQuotaNanos > 0 &&
		l.CPUTimeLimit > 0 &&
		l.MemoryBytes > 0 &&
		l.SwapDisabled &&
		l.SwapBytes == 0 &&
		l.PIDsLimit > 0 &&
		l.MaxScratchBytes > 0 &&
		l.MaxFileSizeBytes > 0 &&
		l.MaxFileSizeBytes <= l.MaxScratchBytes &&
		l.MaxOutputBytes > 0 &&
		l.WallDeadline > 0
}

func validMounts(mounts []MountSpec, maxScratch int64) bool {
	if len(mounts) == 0 || maxScratch <= 0 {
		return false
	}
	var total int64
	seen := make(map[string]struct{}, len(mounts))
	for _, m := range mounts {
		if m.Type != "tmpfs" || m.HostPath != "" || !m.NoExec || !m.NoSuid || !m.NoDev {
			return false
		}
		if m.SizeBytes <= 0 || m.SizeBytes > maxScratch || !strings.HasPrefix(m.Target, "/") || path.Clean(m.Target) != m.Target || m.Target == "/" {
			return false
		}
		if _, dup := seen[m.Target]; dup {
			return false
		}
		seen[m.Target] = struct{}{}
		if total > maxScratch-m.SizeBytes {
			return false
		}
		total += m.SizeBytes
	}
	return true
}

func isNonEmptyToken(s string) bool {
	return s != "" && strings.TrimSpace(s) == s
}

func isSHA256Digest(s string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	h := s[len(prefix):]
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAllowedSeccompProfile(profile string) bool {
	if !isNonEmptyToken(profile) {
		return false
	}
	lower := strings.ToLower(profile)
	return lower != "unconfined" && lower != "none" && lower != "disabled"
}

func clonePolicy(p HardenedPolicy) HardenedPolicy {
	out := p
	if len(p.Mounts) > 0 {
		out.Mounts = append([]MountSpec(nil), p.Mounts...)
	}
	if len(p.CapAdd) > 0 {
		out.CapAdd = append([]string(nil), p.CapAdd...)
	}
	if len(p.PublishedPorts) > 0 {
		out.PublishedPorts = append([]string(nil), p.PublishedPorts...)
	}
	if len(p.HostBinds) > 0 {
		out.HostBinds = append([]string(nil), p.HostBinds...)
	}
	if len(p.HostSockets) > 0 {
		out.HostSockets = append([]string(nil), p.HostSockets...)
	}
	if len(p.Devices) > 0 {
		out.Devices = append([]string(nil), p.Devices...)
	}
	return out
}
