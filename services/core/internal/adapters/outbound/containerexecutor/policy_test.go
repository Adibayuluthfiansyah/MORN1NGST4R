package containerexecutor_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	ce "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
)

const (
	validImageDigest     = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validOperationDigest = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func validOwnership() ce.OwnershipBinding {
	return ce.OwnershipBinding{
		JobID:             "job-1",
		AttemptID:         "att-1",
		Epoch:             3,
		OperationDigest:   validOperationDigest,
		BackendID:         "engine-fixture-1",
		BackendGeneration: 7,
	}
}

func validPolicy() ce.HardenedPolicy {
	return ce.HardenedPolicy{
		ImageDigest:    validImageDigest,
		Platform:       "linux/amd64",
		UID:            10001,
		GID:            10001,
		ReadOnlyRootFS: true,
		Mounts: []ce.MountSpec{
			{
				Type:      ce.MountTypeTmpfs,
				Target:    "/tmp/task",
				SizeBytes: 16 << 20,
				NoExec:    true,
				NoSuid:    true,
				NoDev:     true,
			},
		},
		CapDropAll:       true,
		NoNewPrivileges:  true,
		Privileged:       false,
		SeccompProfile:   "morn-inert-v1",
		SeccompEnforcing: true,
		Namespaces: ce.NamespacePolicy{
			PIDPrivate:    true,
			IPCPrivate:    true,
			UTSPrivate:    true,
			MountPrivate:  true,
			NetPrivate:    true,
			UserPrivate:   true,
			CgroupPrivate: true,
		},
		NetworkMode:   "none",
		RestartPolicy: "no",
		Limits: ce.ResourceLimits{
			CPUQuotaNanos:    500_000_000,
			CPUTimeLimit:     10 * time.Second,
			MemoryBytes:      128 << 20,
			SwapDisabled:     true,
			SwapBytes:        0,
			PIDsLimit:        32,
			MaxScratchBytes:  32 << 20,
			MaxFileSizeBytes: 4 << 20,
			MaxOutputBytes:   64 << 10,
			WallDeadline:     30 * time.Second,
		},
	}
}

func observedFromPolicy(p ce.HardenedPolicy, opDigest string) ce.ObservedPolicy {
	mounts := append([]ce.MountSpec(nil), p.Mounts...)
	return ce.ObservedPolicy{
		Enforced:         true,
		OperationDigest:  opDigest,
		ImageDigest:      p.ImageDigest,
		Platform:         p.Platform,
		UID:              p.UID,
		GID:              p.GID,
		ReadOnlyRootFS:   p.ReadOnlyRootFS,
		Mounts:           mounts,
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

func TestValidateOwnershipAcceptsValidAndRejectsInvalid(t *testing.T) {
	if err := ce.ValidateOwnership(validOwnership()); err != nil {
		t.Fatalf("valid ownership rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*ce.OwnershipBinding)
	}{
		{"empty job id", func(b *ce.OwnershipBinding) { b.JobID = "" }},
		{"whitespace job id", func(b *ce.OwnershipBinding) { b.JobID = "   " }},
		{"empty attempt id", func(b *ce.OwnershipBinding) { b.AttemptID = "" }},
		{"zero epoch", func(b *ce.OwnershipBinding) { b.Epoch = 0 }},
		{"negative epoch", func(b *ce.OwnershipBinding) { b.Epoch = -1 }},
		{"empty operation digest", func(b *ce.OwnershipBinding) { b.OperationDigest = "" }},
		{"empty backend id", func(b *ce.OwnershipBinding) { b.BackendID = "" }},
		{"zero backend generation", func(b *ce.OwnershipBinding) { b.BackendGeneration = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := validOwnership()
			tc.mutate(&b)
			err := ce.ValidateOwnership(b)
			if !errors.Is(err, ce.ErrIdentityMismatch) {
				t.Fatalf("got err=%v, want ErrIdentityMismatch", err)
			}
		})
	}
}

func TestValidatePolicyAcceptsValidHardenedProfile(t *testing.T) {
	if err := ce.ValidatePolicy(validPolicy()); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}
}

func TestValidatePolicyRejectsEveryMissingFalseZeroOrUnsupportedField(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ce.HardenedPolicy)
	}{
		{"empty image digest", func(p *ce.HardenedPolicy) { p.ImageDigest = "" }},
		{"mutable image tag", func(p *ce.HardenedPolicy) { p.ImageDigest = "alpine:latest" }},
		{"short sha256 digest", func(p *ce.HardenedPolicy) { p.ImageDigest = "sha256:abcd" }},
		{"uppercase sha256 digest", func(p *ce.HardenedPolicy) { p.ImageDigest = "sha256:" + strings.Repeat("A", 64) }},
		{"empty platform", func(p *ce.HardenedPolicy) { p.Platform = "" }},
		{"root uid zero", func(p *ce.HardenedPolicy) { p.UID = 0 }},
		{"root gid zero", func(p *ce.HardenedPolicy) { p.GID = 0 }},
		{"writable rootfs", func(p *ce.HardenedPolicy) { p.ReadOnlyRootFS = false }},
		{"no mounts", func(p *ce.HardenedPolicy) { p.Mounts = nil }},
		{"non-tmpfs mount", func(p *ce.HardenedPolicy) { p.Mounts[0].Type = "bind" }},
		{"mount with host path", func(p *ce.HardenedPolicy) { p.Mounts[0].HostPath = "/var/run/docker.sock" }},
		{"mount relative target", func(p *ce.HardenedPolicy) { p.Mounts[0].Target = "tmp/task" }},
		{"mount traversal target", func(p *ce.HardenedPolicy) { p.Mounts[0].Target = "/tmp/../etc" }},
		{"mount zero size", func(p *ce.HardenedPolicy) { p.Mounts[0].SizeBytes = 0 }},
		{"mount exceeds scratch limit", func(p *ce.HardenedPolicy) { p.Mounts[0].SizeBytes = p.Limits.MaxScratchBytes + 1 }},
		{"mount missing noexec", func(p *ce.HardenedPolicy) { p.Mounts[0].NoExec = false }},
		{"mount missing nosuid", func(p *ce.HardenedPolicy) { p.Mounts[0].NoSuid = false }},
		{"mount missing nodev", func(p *ce.HardenedPolicy) { p.Mounts[0].NoDev = false }},
		{"duplicate mount targets", func(p *ce.HardenedPolicy) { p.Mounts = append(p.Mounts, p.Mounts[0]) }},
		{"total tmpfs exceeds scratch limit", func(p *ce.HardenedPolicy) {
			m2 := p.Mounts[0]
			m2.Target = "/tmp/task2"
			m2.SizeBytes = 20 << 20
			p.Mounts = append(p.Mounts, m2)
		}},
		{"cap drop all false", func(p *ce.HardenedPolicy) { p.CapDropAll = false }},
		{"added capability", func(p *ce.HardenedPolicy) { p.CapAdd = []string{"NET_RAW"} }},
		{"no-new-privileges false", func(p *ce.HardenedPolicy) { p.NoNewPrivileges = false }},
		{"privileged true", func(p *ce.HardenedPolicy) { p.Privileged = true }},
		{"empty seccomp profile", func(p *ce.HardenedPolicy) { p.SeccompProfile = "" }},
		{"unconfined seccomp profile", func(p *ce.HardenedPolicy) { p.SeccompProfile = "unconfined" }},
		{"none seccomp profile", func(p *ce.HardenedPolicy) { p.SeccompProfile = "none" }},
		{"seccomp not enforcing", func(p *ce.HardenedPolicy) { p.SeccompEnforcing = false }},
		{"pid namespace not private", func(p *ce.HardenedPolicy) { p.Namespaces.PIDPrivate = false }},
		{"ipc namespace not private", func(p *ce.HardenedPolicy) { p.Namespaces.IPCPrivate = false }},
		{"uts namespace not private", func(p *ce.HardenedPolicy) { p.Namespaces.UTSPrivate = false }},
		{"mount namespace not private", func(p *ce.HardenedPolicy) { p.Namespaces.MountPrivate = false }},
		{"net namespace not private", func(p *ce.HardenedPolicy) { p.Namespaces.NetPrivate = false }},
		{"user namespace not private", func(p *ce.HardenedPolicy) { p.Namespaces.UserPrivate = false }},
		{"cgroup namespace not private", func(p *ce.HardenedPolicy) { p.Namespaces.CgroupPrivate = false }},
		{"network mode empty", func(p *ce.HardenedPolicy) { p.NetworkMode = "" }},
		{"network mode bridge", func(p *ce.HardenedPolicy) { p.NetworkMode = "bridge" }},
		{"network mode host", func(p *ce.HardenedPolicy) { p.NetworkMode = "host" }},
		{"published ports present", func(p *ce.HardenedPolicy) { p.PublishedPorts = []string{"127.0.0.1:8080:80"} }},
		{"host binds present", func(p *ce.HardenedPolicy) { p.HostBinds = []string{"/etc:/etc:ro"} }},
		{"host sockets present", func(p *ce.HardenedPolicy) { p.HostSockets = []string{"/var/run/docker.sock"} }},
		{"devices present", func(p *ce.HardenedPolicy) { p.Devices = []string{"/dev/kvm"} }},
		{"restart policy empty", func(p *ce.HardenedPolicy) { p.RestartPolicy = "" }},
		{"restart policy always", func(p *ce.HardenedPolicy) { p.RestartPolicy = "always" }},
		{"cpu quota zero", func(p *ce.HardenedPolicy) { p.Limits.CPUQuotaNanos = 0 }},
		{"cpu time limit zero", func(p *ce.HardenedPolicy) { p.Limits.CPUTimeLimit = 0 }},
		{"memory bytes zero", func(p *ce.HardenedPolicy) { p.Limits.MemoryBytes = 0 }},
		{"swap not disabled", func(p *ce.HardenedPolicy) { p.Limits.SwapDisabled = false }},
		{"contradictory swap bytes nonzero", func(p *ce.HardenedPolicy) { p.Limits.SwapBytes = 1024 }},
		{"pids limit zero", func(p *ce.HardenedPolicy) { p.Limits.PIDsLimit = 0 }},
		{"scratch limit zero", func(p *ce.HardenedPolicy) { p.Limits.MaxScratchBytes = 0 }},
		{"file size limit zero", func(p *ce.HardenedPolicy) { p.Limits.MaxFileSizeBytes = 0 }},
		{"file size exceeds scratch limit", func(p *ce.HardenedPolicy) { p.Limits.MaxFileSizeBytes = p.Limits.MaxScratchBytes + 1 }},
		{"output limit zero", func(p *ce.HardenedPolicy) { p.Limits.MaxOutputBytes = 0 }},
		{"wall deadline zero", func(p *ce.HardenedPolicy) { p.Limits.WallDeadline = 0 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validPolicy()
			tc.mutate(&p)
			err := ce.ValidatePolicy(p)
			if !errors.Is(err, ce.ErrPolicyViolation) {
				t.Fatalf("got err=%v, want ErrPolicyViolation", err)
			}
		})
	}
}

func TestVerifyEffectivePolicyMatchesAndRejectsContradictions(t *testing.T) {
	desired := validPolicy()
	obs := observedFromPolicy(desired, validOperationDigest)
	if err := ce.VerifyEffectivePolicy(desired, validOperationDigest, obs); err != nil {
		t.Fatalf("matching effective policy rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*ce.ObservedPolicy)
	}{
		{"enforced false", func(o *ce.ObservedPolicy) { o.Enforced = false }},
		{"operation digest mismatch", func(o *ce.ObservedPolicy) { o.OperationDigest = "sha256:" + strings.Repeat("0", 64) }},
		{"image digest mismatch", func(o *ce.ObservedPolicy) { o.ImageDigest = "sha256:" + strings.Repeat("1", 64) }},
		{"platform mismatch", func(o *ce.ObservedPolicy) { o.Platform = "linux/arm64" }},
		{"uid drifted to root", func(o *ce.ObservedPolicy) { o.UID = 0 }},
		{"gid drifted", func(o *ce.ObservedPolicy) { o.GID = 10002 }},
		{"rootfs writable", func(o *ce.ObservedPolicy) { o.ReadOnlyRootFS = false }},
		{"extra mount injected", func(o *ce.ObservedPolicy) {
			o.Mounts = append(o.Mounts, ce.MountSpec{Type: ce.MountTypeTmpfs, Target: "/extra", SizeBytes: 1024, NoExec: true, NoSuid: true, NoDev: true})
		}},
		{"cap drop weakened", func(o *ce.ObservedPolicy) { o.CapDropAll = false }},
		{"cap added", func(o *ce.ObservedPolicy) { o.CapAdd = []string{"CAP_CHOWN"} }},
		{"nnp disabled", func(o *ce.ObservedPolicy) { o.NoNewPrivileges = false }},
		{"privileged enabled", func(o *ce.ObservedPolicy) { o.Privileged = true }},
		{"seccomp profile changed", func(o *ce.ObservedPolicy) { o.SeccompProfile = "unconfined" }},
		{"seccomp not enforcing", func(o *ce.ObservedPolicy) { o.SeccompEnforcing = false }},
		{"namespace shared", func(o *ce.ObservedPolicy) { o.Namespaces.NetPrivate = false }},
		{"network mode changed", func(o *ce.ObservedPolicy) { o.NetworkMode = "bridge" }},
		{"port published", func(o *ce.ObservedPolicy) { o.PublishedPorts = []string{"8080:80"} }},
		{"host bind present", func(o *ce.ObservedPolicy) { o.HostBinds = []string{"/:/host"} }},
		{"host socket present", func(o *ce.ObservedPolicy) { o.HostSockets = []string{"/run/docker.sock"} }},
		{"device present", func(o *ce.ObservedPolicy) { o.Devices = []string{"/dev/fuse"} }},
		{"restart policy changed", func(o *ce.ObservedPolicy) { o.RestartPolicy = "unless-stopped" }},
		{"limits widened", func(o *ce.ObservedPolicy) { o.Limits.MemoryBytes = desired.Limits.MemoryBytes * 2 }},
		{"swap enabled", func(o *ce.ObservedPolicy) { o.Limits.SwapDisabled = false }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := observedFromPolicy(desired, validOperationDigest)
			tc.mutate(&o)
			err := ce.VerifyEffectivePolicy(desired, validOperationDigest, o)
			if !errors.Is(err, ce.ErrEffectivePolicyMismatch) {
				t.Fatalf("got err=%v, want ErrEffectivePolicyMismatch", err)
			}
		})
	}
}
