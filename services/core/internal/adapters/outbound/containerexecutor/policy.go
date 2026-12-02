package containerexecutor

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// ValidateOwnership validates that an OwnershipBinding is complete and positive.
func ValidateOwnership(b OwnershipBinding) error {
	if !isNonEmptyToken(b.JobID) {
		return fmt.Errorf("%w: empty job id", ErrIdentityMismatch)
	}
	if !isNonEmptyToken(b.AttemptID) {
		return fmt.Errorf("%w: empty attempt id", ErrIdentityMismatch)
	}
	if b.Epoch <= 0 {
		return fmt.Errorf("%w: non-positive epoch %d", ErrIdentityMismatch, b.Epoch)
	}
	if !isNonEmptyToken(b.OperationDigest) {
		return fmt.Errorf("%w: empty operation digest", ErrIdentityMismatch)
	}
	if !isNonEmptyToken(b.BackendID) {
		return fmt.Errorf("%w: empty backend id", ErrIdentityMismatch)
	}
	if b.BackendGeneration == 0 {
		return fmt.Errorf("%w: zero backend generation", ErrIdentityMismatch)
	}
	return nil
}

// ValidatePolicy validates a desired HardenedPolicy fail-closed.
func ValidatePolicy(p HardenedPolicy) error {
	if !isSHA256Digest(p.ImageDigest) {
		return fmt.Errorf("%w: image digest must be a pinned lowercase sha256 digest", ErrPolicyViolation)
	}
	if !isNonEmptyToken(p.Platform) {
		return fmt.Errorf("%w: platform is required", ErrPolicyViolation)
	}
	if p.UID == 0 || p.GID == 0 {
		return fmt.Errorf("%w: nonzero numeric uid and gid are required", ErrPolicyViolation)
	}
	if !p.ReadOnlyRootFS {
		return fmt.Errorf("%w: read-only rootfs is required", ErrPolicyViolation)
	}
	if !p.CapDropAll {
		return fmt.Errorf("%w: cap_drop ALL is required", ErrPolicyViolation)
	}
	if len(p.CapAdd) != 0 {
		return fmt.Errorf("%w: added capabilities are forbidden", ErrPolicyViolation)
	}
	if !p.NoNewPrivileges {
		return fmt.Errorf("%w: no-new-privileges is required", ErrPolicyViolation)
	}
	if p.Privileged {
		return fmt.Errorf("%w: privileged mode is forbidden", ErrPolicyViolation)
	}
	if !p.SeccompEnforcing || !isAllowedSeccompProfile(p.SeccompProfile) {
		return fmt.Errorf("%w: enforcing seccomp profile is required", ErrPolicyViolation)
	}
	if !p.Namespaces.PIDPrivate ||
		!p.Namespaces.IPCPrivate ||
		!p.Namespaces.UTSPrivate ||
		!p.Namespaces.MountPrivate ||
		!p.Namespaces.NetPrivate ||
		!p.Namespaces.UserPrivate ||
		!p.Namespaces.CgroupPrivate {
		return fmt.Errorf("%w: all container namespaces must be private", ErrPolicyViolation)
	}
	if p.NetworkMode != "none" {
		return fmt.Errorf("%w: network mode must be none", ErrPolicyViolation)
	}
	if len(p.PublishedPorts) != 0 {
		return fmt.Errorf("%w: published ports are forbidden", ErrPolicyViolation)
	}
	if len(p.HostBinds) != 0 {
		return fmt.Errorf("%w: host binds are forbidden", ErrPolicyViolation)
	}
	if len(p.HostSockets) != 0 {
		return fmt.Errorf("%w: host sockets are forbidden", ErrPolicyViolation)
	}
	if len(p.Devices) != 0 {
		return fmt.Errorf("%w: device passthrough is forbidden", ErrPolicyViolation)
	}
	if p.RestartPolicy != "no" {
		return fmt.Errorf("%w: restart policy must be no", ErrPolicyViolation)
	}
	if err := validateLimits(p.Limits); err != nil {
		return err
	}
	if err := validateMounts(p.Mounts, p.Limits.MaxScratchBytes); err != nil {
		return err
	}
	return nil
}

// VerifyEffectivePolicy checks that an inspected ObservedPolicy enforces and
// matches the desired HardenedPolicy and approved operation digest.
func VerifyEffectivePolicy(desired HardenedPolicy, expectedDigest string, observed ObservedPolicy) error {
	if err := ValidatePolicy(desired); err != nil {
		return err
	}
	if !isNonEmptyToken(expectedDigest) {
		return fmt.Errorf("%w: empty expected operation digest", ErrEffectivePolicyMismatch)
	}
	if !observed.Enforced {
		return fmt.Errorf("%w: effective enforcement is not proved", ErrEffectivePolicyMismatch)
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
	if observed.CapDropAll != desired.CapDropAll || len(observed.CapAdd) != 0 ||
		observed.NoNewPrivileges != desired.NoNewPrivileges || observed.Privileged != desired.Privileged {
		return fmt.Errorf("%w: privilege or capability mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.SeccompProfile != desired.SeccompProfile || observed.SeccompEnforcing != desired.SeccompEnforcing {
		return fmt.Errorf("%w: seccomp mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.Namespaces != desired.Namespaces {
		return fmt.Errorf("%w: namespace isolation mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.NetworkMode != desired.NetworkMode ||
		len(observed.PublishedPorts) != 0 ||
		len(observed.HostBinds) != 0 ||
		len(observed.HostSockets) != 0 ||
		len(observed.Devices) != 0 ||
		observed.RestartPolicy != desired.RestartPolicy {
		return fmt.Errorf("%w: network, host surface, device, or restart mismatch", ErrEffectivePolicyMismatch)
	}
	if observed.Limits != desired.Limits {
		return fmt.Errorf("%w: resource limits mismatch", ErrEffectivePolicyMismatch)
	}
	return nil
}

func validateLimits(l ResourceLimits) error {
	if l.CPUQuotaNanos <= 0 {
		return fmt.Errorf("%w: cpu quota must be positive", ErrPolicyViolation)
	}
	if l.CPUTimeLimit <= 0 {
		return fmt.Errorf("%w: cpu time limit must be positive", ErrPolicyViolation)
	}
	if l.MemoryBytes <= 0 {
		return fmt.Errorf("%w: memory limit must be positive", ErrPolicyViolation)
	}
	if !l.SwapDisabled || l.SwapBytes != 0 {
		return fmt.Errorf("%w: swap must be explicitly disabled with zero swap bytes", ErrPolicyViolation)
	}
	if l.PIDsLimit <= 0 {
		return fmt.Errorf("%w: pids limit must be positive", ErrPolicyViolation)
	}
	if l.MaxScratchBytes <= 0 {
		return fmt.Errorf("%w: max scratch bytes must be positive", ErrPolicyViolation)
	}
	if l.MaxFileSizeBytes <= 0 || l.MaxFileSizeBytes > l.MaxScratchBytes {
		return fmt.Errorf("%w: max file size must be positive and within max scratch bytes", ErrPolicyViolation)
	}
	if l.MaxOutputBytes <= 0 {
		return fmt.Errorf("%w: max output bytes must be positive", ErrPolicyViolation)
	}
	if l.WallDeadline <= 0 {
		return fmt.Errorf("%w: wall deadline must be positive", ErrPolicyViolation)
	}
	return nil
}

func validateMounts(mounts []MountSpec, maxScratch int64) error {
	if len(mounts) == 0 {
		return fmt.Errorf("%w: at least one bounded task-private tmpfs mount is required", ErrPolicyViolation)
	}
	seen := make(map[string]struct{}, len(mounts))
	var total int64
	for _, m := range mounts {
		if m.Type != MountTypeTmpfs {
			return fmt.Errorf("%w: unsupported mount type %q", ErrPolicyViolation, m.Type)
		}
		if m.HostPath != "" {
			return fmt.Errorf("%w: host mount source is forbidden", ErrPolicyViolation)
		}
		if !strings.HasPrefix(m.Target, "/") || m.Target == "/" || path.Clean(m.Target) != m.Target {
			return fmt.Errorf("%w: invalid mount target %q", ErrPolicyViolation, m.Target)
		}
		if _, dup := seen[m.Target]; dup {
			return fmt.Errorf("%w: duplicate mount target %q", ErrPolicyViolation, m.Target)
		}
		seen[m.Target] = struct{}{}
		if m.SizeBytes <= 0 || m.SizeBytes > maxScratch {
			return fmt.Errorf("%w: mount size must be positive and within scratch ceiling", ErrPolicyViolation)
		}
		if total > maxScratch-m.SizeBytes {
			return fmt.Errorf("%w: combined tmpfs size exceeds scratch ceiling", ErrPolicyViolation)
		}
		total += m.SizeBytes
		if !m.NoExec || !m.NoSuid || !m.NoDev {
			return fmt.Errorf("%w: tmpfs mount must enforce noexec, nosuid, and nodev", ErrPolicyViolation)
		}
	}
	return nil
}

func isNonEmptyToken(s string) bool {
	return s != "" && strings.TrimSpace(s) == s
}

func isAllowedSeccompProfile(profile string) bool {
	if !isNonEmptyToken(profile) {
		return false
	}
	switch strings.ToLower(profile) {
	case "unconfined", "none", "disabled":
		return false
	default:
		return true
	}
}

func isSHA256Digest(s string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) || len(s) != len(prefix)+64 {
		return false
	}
	for i := len(prefix); i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func clonePolicy(p HardenedPolicy) HardenedPolicy {
	cp := p
	cp.Mounts = append([]MountSpec(nil), p.Mounts...)
	cp.CapAdd = append([]string(nil), p.CapAdd...)
	cp.PublishedPorts = append([]string(nil), p.PublishedPorts...)
	cp.HostBinds = append([]string(nil), p.HostBinds...)
	cp.HostSockets = append([]string(nil), p.HostSockets...)
	cp.Devices = append([]string(nil), p.Devices...)
	return cp
}
