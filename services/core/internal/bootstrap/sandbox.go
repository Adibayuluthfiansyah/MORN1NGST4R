package bootstrap

import (
	"context"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/sandboxrunner"
)

// NewSandboxController connects the runner to a coordinator and the same
// backend and journal it uses. Construction does not contact the backend.
func NewSandboxController(cfg containerexecutor.CoordinatorConfig) (*sandboxrunner.CoordinatorAdapter, error) {
	coord, err := containerexecutor.NewCoordinator(cfg)
	if err != nil {
		return nil, err
	}
	return sandboxrunner.NewCoordinatorAdapterWithClock(&sandboxLifecycle{
		coord: coord,
		exec:  cfg.Executor,
		store: cfg.Store,
	}, cfg.Now)
}

type sandboxLifecycle struct {
	coord *containerexecutor.Coordinator
	exec  containerexecutor.ContainerExecutor
	store containerexecutor.AttemptStore
}

func toCEOwn(o sandboxrunner.CoordinatorOwnership) containerexecutor.OwnershipBinding {
	return containerexecutor.OwnershipBinding{
		JobID: o.JobID, AttemptID: o.AttemptID, Epoch: o.Epoch,
		OperationDigest: o.OperationDigest, BackendID: o.BackendID, BackendGeneration: o.BackendGeneration,
	}
}

func fromCEOwn(o containerexecutor.OwnershipBinding) sandboxrunner.CoordinatorOwnership {
	return sandboxrunner.CoordinatorOwnership{
		JobID: o.JobID, AttemptID: o.AttemptID, Epoch: o.Epoch,
		OperationDigest: o.OperationDigest, BackendID: o.BackendID, BackendGeneration: o.BackendGeneration,
	}
}

func fromCERecord(r containerexecutor.AttemptRecord) sandboxrunner.CoordinatorRecord {
	var exitCopy *int
	if r.ExitCode != nil {
		c := *r.ExitCode
		exitCopy = &c
	}
	return sandboxrunner.CoordinatorRecord{
		State:            sandboxrunner.OutcomeKind(r.State),
		Ownership:        fromCEOwn(r.Ownership),
		InstanceID:       r.InstanceID,
		LastOperationID:  r.LastOperationID,
		ExitCode:         exitCopy,
		TimedOut:         r.TimedOut,
		RetryBlockReason: r.RetryBlockReason,
		Deadline:         r.Deadline,
		NoLaunchProof:    r.NoLaunchProof,
		NoLaunchReceipt:  r.NoLaunchReceipt,
		EvidenceProofRef: r.EvidenceProofRef,
		CleanupVerified:  r.CleanupVerified,
		CleanupReceipt:   r.CleanupReceipt,
		TerminalProof:    r.TerminalProof,
	}
}

func fromCEOutcome(out containerexecutor.Outcome) sandboxrunner.CoordinatorOutcome {
	return sandboxrunner.CoordinatorOutcome{
		Kind:   sandboxrunner.OutcomeKind(out.Kind),
		Record: fromCERecord(out.Record),
	}
}

func (s *sandboxLifecycle) Launch(ctx context.Context, own sandboxrunner.CoordinatorOwnership, policy sandboxrunner.HardenedPolicy, deadline time.Time) (sandboxrunner.CoordinatorOutcome, error) {
	out, err := s.coord.Launch(ctx, containerexecutor.LaunchRequest{Ownership: toCEOwn(own), Policy: SandboxExecutorPolicy(policy), Deadline: deadline})
	return fromCEOutcome(out), err
}

func (s *sandboxLifecycle) Reconcile(ctx context.Context, own sandboxrunner.CoordinatorOwnership) (sandboxrunner.CoordinatorOutcome, error) {
	out, err := s.coord.Reconcile(ctx, containerexecutor.ReconcileRequest{Ownership: toCEOwn(own), CloseEgress: true})
	return fromCEOutcome(out), err
}

func (s *sandboxLifecycle) StopAndCleanup(ctx context.Context, opID string, own sandboxrunner.CoordinatorOwnership, instanceID string, timeoutDeadline time.Time) (sandboxrunner.CoordinatorOutcome, error) {
	out, err := s.coord.StopAndCleanup(ctx, containerexecutor.StopRequest{
		OperationID: opID, Ownership: toCEOwn(own), InstanceID: instanceID, TimeoutDeadline: timeoutDeadline,
	})
	return fromCEOutcome(out), err
}

func (s *sandboxLifecycle) RecoverProtective(ctx context.Context, opID string, own sandboxrunner.CoordinatorOwnership, instanceID string) (sandboxrunner.CoordinatorOutcome, error) {
	out, err := s.coord.RecoverProtective(ctx, containerexecutor.StopRequest{
		OperationID: opID, Ownership: toCEOwn(own), InstanceID: instanceID,
	})
	return fromCEOutcome(out), err
}

func (s *sandboxLifecycle) Inspect(ctx context.Context, own sandboxrunner.CoordinatorOwnership, instanceID string) ([]sandboxrunner.InspectedInstance, error) {
	res, err := s.exec.Inspect(ctx, containerexecutor.InspectRequest{Ownership: toCEOwn(own), InstanceID: instanceID})
	if err != nil {
		return nil, err
	}
	out := make([]sandboxrunner.InspectedInstance, 0, len(res.Instances))
	for _, inst := range res.Instances {
		out = append(out, sandboxrunner.InspectedInstance{
			InstanceID:      inst.InstanceID,
			Ownership:       fromCEOwn(inst.Ownership),
			OwnershipProved: inst.OwnershipProved,
			Policy:          toObservedSR(inst.Policy),
		})
	}
	return out, nil
}

func (s *sandboxLifecycle) LookupRecord(ctx context.Context, own sandboxrunner.CoordinatorOwnership) (sandboxrunner.CoordinatorRecord, bool, error) {
	rec, found, err := s.store.Get(ctx, own.AttemptID)
	if err != nil || !found {
		return sandboxrunner.CoordinatorRecord{}, found, err
	}
	if rec.Ownership != toCEOwn(own) {
		return sandboxrunner.CoordinatorRecord{}, false, containerexecutor.ErrIdentityMismatch
	}
	return fromCERecord(rec), true, nil
}

func (s *sandboxLifecycle) WaitForExit(ctx context.Context, own sandboxrunner.CoordinatorOwnership, instanceID string) error {
	// The coordinator collects evidence during cleanup. This wait only
	// observes exit, so it needs no usable output.
	out, err := s.exec.Wait(ctx, containerexecutor.WaitRequest{Ownership: toCEOwn(own), InstanceID: instanceID, MaxOutputBytes: 1})
	if err != nil {
		return err
	}
	if out.InstanceID != instanceID {
		return containerexecutor.ErrIdentityMismatch
	}
	return nil
}

// SandboxExecutorPolicy converts a runner policy to the executor's policy.
func SandboxExecutorPolicy(p sandboxrunner.HardenedPolicy) containerexecutor.HardenedPolicy {
	mounts := make([]containerexecutor.MountSpec, 0, len(p.Mounts))
	for _, m := range p.Mounts {
		mounts = append(mounts, containerexecutor.MountSpec{
			Type: containerexecutor.MountType(m.Type), Target: m.Target, HostPath: m.HostPath,
			SizeBytes: m.SizeBytes, ReadOnly: m.ReadOnly, NoExec: m.NoExec, NoSuid: m.NoSuid, NoDev: m.NoDev,
		})
	}
	return containerexecutor.HardenedPolicy{
		ImageDigest: p.ImageDigest, Platform: p.Platform, UID: p.UID, GID: p.GID,
		ReadOnlyRootFS: p.ReadOnlyRootFS, Mounts: mounts, CapDropAll: p.CapDropAll,
		CapAdd: append([]string(nil), p.CapAdd...), NoNewPrivileges: p.NoNewPrivileges,
		Privileged: p.Privileged, SeccompProfile: p.SeccompProfile, SeccompEnforcing: p.SeccompEnforcing,
		Namespaces: containerexecutor.NamespacePolicy{
			PIDPrivate: p.Namespaces.PIDPrivate, IPCPrivate: p.Namespaces.IPCPrivate,
			UTSPrivate: p.Namespaces.UTSPrivate, MountPrivate: p.Namespaces.MountPrivate,
			NetPrivate: p.Namespaces.NetPrivate, UserPrivate: p.Namespaces.UserPrivate,
			CgroupPrivate: p.Namespaces.CgroupPrivate,
		},
		NetworkMode: p.NetworkMode, PublishedPorts: append([]string(nil), p.PublishedPorts...),
		HostBinds: append([]string(nil), p.HostBinds...), HostSockets: append([]string(nil), p.HostSockets...),
		Devices: append([]string(nil), p.Devices...), RestartPolicy: p.RestartPolicy,
		Limits: containerexecutor.ResourceLimits{
			CPUQuotaNanos: p.Limits.CPUQuotaNanos, CPUTimeLimit: p.Limits.CPUTimeLimit,
			MemoryBytes: p.Limits.MemoryBytes, SwapDisabled: p.Limits.SwapDisabled,
			SwapBytes: p.Limits.SwapBytes, PIDsLimit: p.Limits.PIDsLimit,
			MaxScratchBytes: p.Limits.MaxScratchBytes, MaxFileSizeBytes: p.Limits.MaxFileSizeBytes,
			MaxOutputBytes: p.Limits.MaxOutputBytes, WallDeadline: p.Limits.WallDeadline,
		},
	}
}

func toObservedSR(o containerexecutor.ObservedPolicy) sandboxrunner.ObservedPolicy {
	mounts := make([]sandboxrunner.MountSpec, 0, len(o.Mounts))
	for _, m := range o.Mounts {
		mounts = append(mounts, sandboxrunner.MountSpec{
			Type: string(m.Type), Target: m.Target, HostPath: m.HostPath,
			SizeBytes: m.SizeBytes, ReadOnly: m.ReadOnly, NoExec: m.NoExec, NoSuid: m.NoSuid, NoDev: m.NoDev,
		})
	}
	return sandboxrunner.ObservedPolicy{
		Enforced: o.Enforced, OperationDigest: o.OperationDigest, ImageDigest: o.ImageDigest, Platform: o.Platform,
		UID: o.UID, GID: o.GID, ReadOnlyRootFS: o.ReadOnlyRootFS, Mounts: mounts,
		CapDropAll: o.CapDropAll, CapAdd: append([]string(nil), o.CapAdd...), NoNewPrivileges: o.NoNewPrivileges,
		Privileged: o.Privileged, SeccompProfile: o.SeccompProfile, SeccompEnforcing: o.SeccompEnforcing,
		Namespaces: sandboxrunner.NamespacePolicy{
			PIDPrivate: o.Namespaces.PIDPrivate, IPCPrivate: o.Namespaces.IPCPrivate,
			UTSPrivate: o.Namespaces.UTSPrivate, MountPrivate: o.Namespaces.MountPrivate,
			NetPrivate: o.Namespaces.NetPrivate, UserPrivate: o.Namespaces.UserPrivate,
			CgroupPrivate: o.Namespaces.CgroupPrivate,
		},
		NetworkMode: o.NetworkMode, PublishedPorts: append([]string(nil), o.PublishedPorts...),
		HostBinds: append([]string(nil), o.HostBinds...), HostSockets: append([]string(nil), o.HostSockets...),
		Devices: append([]string(nil), o.Devices...), RestartPolicy: o.RestartPolicy,
		Limits: sandboxrunner.ResourceLimits{
			CPUQuotaNanos: o.Limits.CPUQuotaNanos, CPUTimeLimit: o.Limits.CPUTimeLimit,
			MemoryBytes: o.Limits.MemoryBytes, SwapDisabled: o.Limits.SwapDisabled,
			SwapBytes: o.Limits.SwapBytes, PIDsLimit: o.Limits.PIDsLimit,
			MaxScratchBytes: o.Limits.MaxScratchBytes, MaxFileSizeBytes: o.Limits.MaxFileSizeBytes,
			MaxOutputBytes: o.Limits.MaxOutputBytes, WallDeadline: o.Limits.WallDeadline,
		},
	}
}
