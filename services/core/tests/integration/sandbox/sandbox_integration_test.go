// Package sandbox_test verifies M8 Stage 3 (A4-1) strictly offline and
// daemon-free (zero PostgreSQL, zero Chromium, zero Docker/OCI) by driving the
// real application job.Worker, production-source sandboxrunner.Runner, and
// sandboxrunner.CoordinatorAdapter over the frozen Stage 1
// containerexecutor.Coordinator with synthetic in-memory fakes.
//
// Controller/process restart recovery over durable CAS and durable evidence
// storage, as well as real OCI/Docker G-sandbox and G-revoke qualification,
// remain explicitly gated pending A5 owner approval.
package sandbox_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/sandboxrunner"
	appjob "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/bootstrap"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type memAttemptStore struct {
	mu      sync.Mutex
	recs    map[string]containerexecutor.AttemptRecord
	onCAS   func()
}

func newMemAttemptStore() *memAttemptStore {
	return &memAttemptStore{recs: map[string]containerexecutor.AttemptRecord{}}
}

func (s *memAttemptStore) Get(_ context.Context, attemptID string) (containerexecutor.AttemptRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[attemptID]
	return r, ok, nil
}

func (s *memAttemptStore) CompareAndSwap(_ context.Context, expectedVersion uint64, next containerexecutor.AttemptRecord) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.recs[next.Ownership.AttemptID]
	if expectedVersion == 0 {
		if ok {
			return false, nil
		}
		s.recs[next.Ownership.AttemptID] = next
		cb := s.onCAS
		if cb != nil {
			s.onCAS = nil
			cb()
		}
		return true, nil
	}
	if !ok || cur.Version != expectedVersion {
		return false, nil
	}
	s.recs[next.Ownership.AttemptID] = next
	return true, nil
}

func (s *memAttemptStore) put(rec containerexecutor.AttemptRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[rec.Ownership.AttemptID] = rec
}

type secretRedactor struct{}

func (secretRedactor) Redact(_ context.Context, raw []byte, _ bool) ([]byte, bool, error) {
	s := string(raw)
	redacted := false
	for _, tok := range []string{"ms_secret_token_9f8e7d6c", "eyJ_synthetic_secret"} {
		if strings.Contains(s, tok) {
			s = strings.ReplaceAll(s, tok, "[REDACTED]")
			redacted = true
		}
	}
	return []byte(s), redacted, nil
}

type memEvidenceSink struct {
	mu    sync.Mutex
	items map[string]containerexecutor.BoundedEvidence
}

func newMemEvidenceSink() *memEvidenceSink {
	return &memEvidenceSink{items: map[string]containerexecutor.BoundedEvidence{}}
}

func (s *memEvidenceSink) Retain(_ context.Context, ev containerexecutor.BoundedEvidence) (containerexecutor.EvidenceReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.items[ev.EvidenceID]; ok {
		if prev.ContentDigest == ev.ContentDigest && prev.Ownership == ev.Ownership && prev.InstanceID == ev.InstanceID {
			return containerexecutor.EvidenceReceipt{
				EvidenceID: ev.EvidenceID, ContentDigest: ev.ContentDigest,
				ProofRef: "ev-proof-" + ev.EvidenceID, Durable: true, Replayed: true,
			}, nil
		}
		return containerexecutor.EvidenceReceipt{}, containerexecutor.ErrEvidenceConflict
	}
	s.items[ev.EvidenceID] = ev
	return containerexecutor.EvidenceReceipt{
		EvidenceID: ev.EvidenceID, ContentDigest: ev.ContentDigest,
		ProofRef: "ev-proof-" + ev.EvidenceID, Durable: true,
	}, nil
}

type syntheticContainer struct {
	id        string
	ownership containerexecutor.OwnershipBinding
	policy    containerexecutor.ObservedPolicy
	state     containerexecutor.AttemptState
	exitCode  int
	output    []byte
	done      chan struct{}
	removed   bool
}

type fakeContainerExec struct {
	mu             sync.Mutex
	seq            int
	containers     map[string]*syntheticContainer
	dropCreate     bool
	driftNetwork   bool
	autoExit       bool
	exitOutput     []byte
	exitCode       int
	stopExitCode   *int
	waitErr        error
	failStop       bool
	createCalls    int
	startCalls     int
	stopCalls      int
	removeCalls    int
}

func newFakeContainerExec() *fakeContainerExec {
	return &fakeContainerExec{containers: map[string]*syntheticContainer{}, autoExit: true}
}

func (f *fakeContainerExec) mutationCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.createCalls + f.startCalls + f.stopCalls + f.removeCalls
}

func (f *fakeContainerExec) Create(_ context.Context, req containerexecutor.CreateRequest) (containerexecutor.CreateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createCalls++
	f.seq++
	id := "ctr-" + strconv.Itoa(f.seq)
	obs := toObservedCE(req.Policy, req.Ownership.OperationDigest)
	if f.driftNetwork {
		obs.NetworkMode = "bridge"
	}
	c := &syntheticContainer{
		id: id, ownership: req.Ownership, policy: obs,
		state: containerexecutor.StateCreated, exitCode: f.exitCode,
		output: append([]byte(nil), f.exitOutput...), done: make(chan struct{}),
	}
	f.containers[id] = c
	if f.dropCreate {
		return containerexecutor.CreateResult{}, context.DeadlineExceeded
	}
	return containerexecutor.CreateResult{InstanceID: id, Ownership: req.Ownership}, nil
}

func (f *fakeContainerExec) Start(_ context.Context, req containerexecutor.StartRequest) (containerexecutor.StartResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls++
	c, ok := f.containers[req.InstanceID]
	if !ok || c.removed {
		return containerexecutor.StartResult{}, errors.New("container not found")
	}
	c.state = containerexecutor.StateRunning
	if f.autoExit {
		go func(sc *syntheticContainer) {
			time.Sleep(10 * time.Millisecond)
			f.mu.Lock()
			if !sc.removed && sc.state == containerexecutor.StateRunning {
				sc.state = containerexecutor.StateExited
				select {
				case <-sc.done:
				default:
					close(sc.done)
				}
			}
			f.mu.Unlock()
		}(c)
	}
	return containerexecutor.StartResult{InstanceID: req.InstanceID}, nil
}

func (f *fakeContainerExec) Inspect(_ context.Context, req containerexecutor.InspectRequest) (containerexecutor.InspectResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found []containerexecutor.ObservedInstance
	for _, c := range f.containers {
		if c.removed {
			continue
		}
		if req.InstanceID != "" && c.id != req.InstanceID {
			continue
		}
		if c.ownership != req.Ownership {
			continue
		}
		found = append(found, containerexecutor.ObservedInstance{
			InstanceID: c.id, Ownership: c.ownership, OwnershipProved: true,
			State: c.state, ExitCode: c.exitCode, Policy: c.policy,
		})
	}
	if len(found) == 0 && req.InstanceID != "" {
		return containerexecutor.InspectResult{
			Absence: &containerexecutor.AbsenceProof{
				Confirmed: true, OperationID: req.OperationID, InstanceID: req.InstanceID, Ownership: req.Ownership,
			},
		}, nil
	}
	return containerexecutor.InspectResult{Instances: found}, nil
}

func (f *fakeContainerExec) Stop(_ context.Context, req containerexecutor.StopRequest) (containerexecutor.StopResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	if f.failStop {
		return containerexecutor.StopResult{}, context.DeadlineExceeded
	}
	c, ok := f.containers[req.InstanceID]
	if !ok || c.removed {
		return containerexecutor.StopResult{}, errors.New("container not found")
	}
	if c.state != containerexecutor.StateExited {
		c.state = containerexecutor.StateExited
		if f.stopExitCode != nil {
			c.exitCode = *f.stopExitCode
		} else {
			c.exitCode = 143
		}
	}
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	return containerexecutor.StopResult{InstanceID: req.InstanceID}, nil
}

func (f *fakeContainerExec) Wait(ctx context.Context, req containerexecutor.WaitRequest) (containerexecutor.WaitResult, error) {
	f.mu.Lock()
	c, ok := f.containers[req.InstanceID]
	werr := f.waitErr
	if ok && c.state == containerexecutor.StateExited {
		werr = nil
	}
	f.mu.Unlock()
	if !ok {
		return containerexecutor.WaitResult{}, errors.New("container not found")
	}
	if werr != nil {
		return containerexecutor.WaitResult{}, werr
	}
	select {
	case <-c.done:
	case <-ctx.Done():
		return containerexecutor.WaitResult{}, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := c.output
	if req.MaxOutputBytes > 0 && int64(len(out)) > req.MaxOutputBytes {
		out = out[:req.MaxOutputBytes]
	}
	return containerexecutor.WaitResult{
		InstanceID: c.id, ExitCode: c.exitCode, Output: append([]byte(nil), out...), OutputBytes: int64(len(out)),
	}, nil
}

func (f *fakeContainerExec) Remove(_ context.Context, req containerexecutor.RemoveRequest) (containerexecutor.RemoveResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeCalls++
	c, ok := f.containers[req.InstanceID]
	if !ok {
		return containerexecutor.RemoveResult{}, errors.New("container not found")
	}
	c.removed = true
	c.state = containerexecutor.StateRemoved
	return containerexecutor.RemoveResult{InstanceID: req.InstanceID}, nil
}

func (f *fakeContainerExec) liveCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.containers {
		if !c.removed {
			n++
		}
	}
	return n
}

func toObservedCE(p containerexecutor.HardenedPolicy, digest string) containerexecutor.ObservedPolicy {
	return containerexecutor.ObservedPolicy{
		Enforced: true, OperationDigest: digest, ImageDigest: p.ImageDigest, Platform: p.Platform,
		UID: p.UID, GID: p.GID, ReadOnlyRootFS: p.ReadOnlyRootFS, Mounts: append([]containerexecutor.MountSpec(nil), p.Mounts...),
		CapDropAll: p.CapDropAll, CapAdd: append([]string(nil), p.CapAdd...), NoNewPrivileges: p.NoNewPrivileges,
		Privileged: p.Privileged, SeccompProfile: p.SeccompProfile, SeccompEnforcing: p.SeccompEnforcing,
		Namespaces: p.Namespaces, NetworkMode: p.NetworkMode, PublishedPorts: append([]string(nil), p.PublishedPorts...),
		HostBinds: append([]string(nil), p.HostBinds...), HostSockets: append([]string(nil), p.HostSockets...),
		Devices: append([]string(nil), p.Devices...), RestartPolicy: p.RestartPolicy, Limits: p.Limits,
	}
}

type probeStub struct{ caps sandboxrunner.RuntimeCapabilities }

func (p probeStub) Probe(context.Context, sandboxrunner.HardenedPolicy) (sandboxrunner.RuntimeCapabilities, error) {
	return p.caps, nil
}

func defaultHardenedPolicy() sandboxrunner.HardenedPolicy {
	return sandboxrunner.HardenedPolicy{
		ImageDigest:      "sha256:" + strings.Repeat("b", 64),
		Platform:         "linux/amd64",
		UID:              10001,
		GID:              10001,
		ReadOnlyRootFS:   true,
		Mounts:           []sandboxrunner.MountSpec{{Type: "tmpfs", Target: "/tmp", SizeBytes: 64 << 20, NoExec: true, NoSuid: true, NoDev: true}},
		CapDropAll:       true,
		NoNewPrivileges:  true,
		SeccompProfile:   "morn1ngst4r-default-v1",
		SeccompEnforcing: true,
		Namespaces: sandboxrunner.NamespacePolicy{
			PIDPrivate: true, IPCPrivate: true, UTSPrivate: true,
			MountPrivate: true, NetPrivate: true, UserPrivate: true, CgroupPrivate: true,
		},
		NetworkMode:   "none",
		RestartPolicy: "no",
		Limits: sandboxrunner.ResourceLimits{
			CPUQuotaNanos: 500_000_000, CPUTimeLimit: 30 * time.Second, MemoryBytes: 256 << 20,
			SwapDisabled: true, PIDsLimit: 64, MaxScratchBytes: 64 << 20, MaxFileSizeBytes: 16 << 20,
			MaxOutputBytes: 1 << 20, WallDeadline: time.Minute,
		},
	}
}

func fullRuntimeCaps() sandboxrunner.RuntimeCapabilities {
	return sandboxrunner.RuntimeCapabilities{
		RuntimeAvailable: true, RootlessUserNS: true, Seccomp: true, ReadOnlyRootFS: true,
		CapDropAll: true, NoNewPrivileges: true, PrivateNamespaces: true, NetworkNone: true,
		ResourceLimits: true, BoundedTmpfsScratch: true, Detail: "synthetic-ok",
	}
}

// --- In-memory daemon-free appjob.Worker harness ---

type memJobStore struct {
	mu             sync.Mutex
	jobs           map[string]outbound.JobRecord
	ops            map[string]operation.Operation
	attempts       map[string][]outbound.Attempt
	authorities    map[string]outbound.AttemptAuthorityRecord
	proofs         map[string]outbound.TerminalCleanupReceipt
	failureClasses map[string]string
}

func newMemJobStore() *memJobStore {
	return &memJobStore{
		jobs:           map[string]outbound.JobRecord{},
		ops:            map[string]operation.Operation{},
		attempts:       map[string][]outbound.Attempt{},
		authorities:    map[string]outbound.AttemptAuthorityRecord{},
		proofs:         map[string]outbound.TerminalCleanupReceipt{},
		failureClasses: map[string]string{},
	}
}

func (s *memJobStore) InTx(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (s *memJobStore) LockNextQueued(_ context.Context, now time.Time) (outbound.JobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.State == job.Queued && j.Control == job.ControlNone && !j.AvailableAt.After(now) {
			return j, nil
		}
	}
	return outbound.JobRecord{}, errors.New("not found")
}

func (s *memJobStore) Lock(_ context.Context, id string) (outbound.JobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return outbound.JobRecord{}, errors.New("not found")
	}
	return j, nil
}

func (s *memJobStore) Claim(_ context.Context, c outbound.ClaimJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[c.JobID]
	if !ok || j.State != job.Queued {
		return outbound.ErrStaleClaim
	}
	j.State = job.Running
	j.ClaimEpoch = c.Epoch
	j.LeaseOwner = c.Worker
	j.LeaseExpiresAt = c.LeaseUntil
	s.jobs[c.JobID] = j
	return nil
}

func (s *memJobStore) Move(_ context.Context, m outbound.MoveJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[m.JobID]
	if !ok || j.State != m.From || j.ClaimEpoch != m.Epoch || j.LeaseOwner != m.Worker {
		return outbound.ErrStaleClaim
	}
	j.State = m.To
	if m.Control != "" {
		j.Control = m.Control
	}
	if m.FailureClass != "" {
		s.failureClasses[m.JobID] = m.FailureClass
	}
	if !m.AvailableAt.IsZero() {
		j.AvailableAt = m.AvailableAt
	}
	if m.To != job.Running {
		j.LeaseOwner = ""
		j.LeaseExpiresAt = time.Time{}
	}
	s.jobs[m.JobID] = j
	return nil
}

func (s *memJobStore) Cancel(_ context.Context, c outbound.CancelJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[c.JobID]
	if !ok || j.State != c.From {
		return outbound.ErrStaleClaim
	}
	j.State = job.Cancelled
	j.Control = c.Control
	s.jobs[c.JobID] = j
	return nil
}

func (s *memJobStore) Heartbeat(_ context.Context, f outbound.Fence, until time.Time) (job.Control, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[f.JobID]
	if !ok || j.State != job.Running || j.ClaimEpoch != f.Epoch || j.LeaseOwner != f.Worker {
		return "", outbound.ErrStaleClaim
	}
	j.LeaseExpiresAt = until
	s.jobs[f.JobID] = j
	return j.Control, nil
}

func (s *memJobStore) Control(_ context.Context, f outbound.Fence) (job.Control, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[f.JobID]
	if !ok || j.State != job.Running || j.ClaimEpoch != f.Epoch || j.LeaseOwner != f.Worker {
		return "", outbound.ErrStaleClaim
	}
	return j.Control, nil
}

func (s *memJobStore) SetControl(_ context.Context, f outbound.Fence, c job.Control) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[f.JobID]
	if !ok || j.State != job.Running || j.ClaimEpoch != f.Epoch || j.LeaseOwner != f.Worker {
		return outbound.ErrStaleClaim
	}
	j.Control = c
	s.jobs[f.JobID] = j
	return nil
}

func (s *memJobStore) RequestStop(_ context.Context, jobID, reason string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok || j.State != job.Running {
		return false, nil
	}
	j.Control = job.ControlStopRequested
	j.ControlReason = reason
	s.jobs[jobID] = j
	return true, nil
}

func (s *memJobStore) ExpiredLeases(_ context.Context, now time.Time, _ int) ([]outbound.JobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []outbound.JobRecord
	for _, j := range s.jobs {
		if j.State == job.Running && !j.LeaseExpiresAt.IsZero() && j.LeaseExpiresAt.Before(now) {
			out = append(out, j)
		}
	}
	return out, nil
}

func (s *memJobStore) StopRequestedWaiting(_ context.Context, _ int) ([]outbound.JobRecord, error) {
	return nil, nil
}

func (s *memJobStore) RunningCount(_ context.Context, _ string) (int, error) { return 0, nil }

func (s *memJobStore) AddAttempt(_ context.Context, a outbound.NewAttempt) (outbound.Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[a.Fence.JobID]
	if !ok || j.State != job.Running || j.ClaimEpoch != a.Fence.Epoch || j.LeaseOwner != a.Fence.Worker {
		return outbound.Attempt{}, outbound.ErrStaleClaim
	}
	j.Attempts++
	s.jobs[a.Fence.JobID] = j
	att := outbound.Attempt{
		ID: a.ID, JobID: a.Fence.JobID, Worker: a.Fence.Worker,
		No: j.Attempts, ClaimEpoch: a.Fence.Epoch, State: job.AttemptLaunching, StartedAt: time.Now(),
	}
	s.attempts[a.Fence.JobID] = append(s.attempts[a.Fence.JobID], att)
	return att, nil
}

func (s *memJobStore) UpdateAttempt(_ context.Context, u outbound.AttemptUpdate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.attempts[u.JobID]
	for i := range list {
		if list[i].ID == u.ID {
			if u.State != "" {
				list[i].State = u.State
			}
			if u.ProcessRef != "" {
				list[i].ProcessRef = u.ProcessRef
			}
			if u.ConfirmTermination {
				list[i].TerminationConfirmed = true
			}
			s.attempts[u.JobID] = list
			return nil
		}
	}
	return errors.New("not found")
}

func (s *memJobStore) Attempts(_ context.Context, jobID string) ([]outbound.Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.attempts[jobID]), nil
}

func (s *memJobStore) RecordAttemptAuthority(_ context.Context, rec outbound.AttemptAuthorityRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authorities[rec.AttemptID] = rec
	return nil
}

func (s *memJobStore) AttemptAuthority(_ context.Context, attemptID string) (outbound.AttemptAuthorityRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.authorities[attemptID]
	return rec, ok, nil
}

func (s *memJobStore) RecordAttemptProof(_ context.Context, rcpt outbound.TerminalCleanupReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proofs[rcpt.AttemptID] = rcpt
	return nil
}

func (s *memJobStore) AttemptProof(_ context.Context, attemptID string) (outbound.TerminalCleanupReceipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rcpt, ok := s.proofs[attemptID]
	return rcpt, ok, nil
}

type stubAlerts struct{}

func (stubAlerts) Raise(context.Context, string, map[string]any) error { return nil }

type stubAudit struct{}

func (stubAudit) Require(context.Context, audit.Event) error { return nil }
func (stubAudit) Record(context.Context, audit.Event) error  { return nil }
func (stubAudit) Gate(context.Context) error                 { return nil }

type stubRecovery struct{ gen uint64 }

func (r stubRecovery) ClaimsAllowed() error           { return nil }
func (r stubRecovery) AdvanceWatermark(context.Context) error { return nil }
func (r stubRecovery) Generation() (uint64, bool)     { return r.gen, true }

type allowEvaluator struct {
	now   func() time.Time
	store *memJobStore
}

func (e allowEvaluator) Evaluate(_ context.Context, r inbound.ScopeRequest) (inbound.ScopeResult, error) {
	rule, err := scope.NewRule(scope.KindDomain, false, "app.example.com", "", scope.DefaultPrefixMin())
	if err != nil {
		return inbound.ScopeResult{}, err
	}
	e.store.mu.Lock()
	op := e.store.ops[r.Job.ID]
	e.store.mu.Unlock()
	decID := "00000000-0000-4000-8000-000000000009"
	v := scope.Decide(scope.DecisionInput{
		Point: r.Point, DecisionID: decID, Now: e.now(), Operation: op,
		Rules: scope.RuleSet{rule}, Policy: scope.PolicyState{ScopeVersionID: "sv-1", PolicySnapshot: sha256.Sum256([]byte("p"))},
		Validation: scope.ValidationState{ID: "val-1", Current: true}, Job: approval.JobID(r.Job.ID),
		PreviousTreeConfirmed: r.PreviousTreeConfirmed,
	})
	return inbound.ScopeResult{
		DecisionID: decID,
		Verdict:    v,
		Input:      outbound.ScopeInput{Operation: op},
	}, nil
}

func (allowEvaluator) AuditDenial(context.Context, audit.Actor, inbound.ScopeRequest, inbound.ScopeResult, string) {
}

type mockFixture struct {
	exec     *fakeContainerExec
	coord    *containerexecutor.Coordinator
	store    *memAttemptStore
	evidence *memEvidenceSink
	probe    *probeStub
	runner   *sandboxrunner.Runner
	jobStore *memJobStore
	worker   *appjob.Worker
	now      func() time.Time
}

func newMockFixture(t *testing.T, wallDeadline time.Duration) *mockFixture {
	t.Helper()
	nowFn := time.Now
	exec := newFakeContainerExec()
	attStore := newMemAttemptStore()
	evSink := newMemEvidenceSink()
	coordCfg := containerexecutor.CoordinatorConfig{
		Executor: exec, Store: attStore, Evidence: evSink,
		Redactor: secretRedactor{}, Now: nowFn, OpTimeout: 2 * time.Second,
	}
	coord, err := containerexecutor.NewCoordinator(coordCfg)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := bootstrap.NewSandboxController(coordCfg)
	if err != nil {
		t.Fatal(err)
	}
	probe := &probeStub{caps: fullRuntimeCaps()}
	pol := defaultHardenedPolicy()
	if wallDeadline > 0 {
		pol.Limits.WallDeadline = wallDeadline
	}
	runner, err := sandboxrunner.New(sandboxrunner.Config{
		Backend:        outbound.BackendIdentity{ID: "stage3-mock-backend", Generation: 1},
		Policy:         pol,
		Probe:          probe,
		Controller:     adapter,
		Now:            nowFn,
		CleanupTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	jStore := newMemJobStore()
	var idSeq atomic.Int64
	w, err := appjob.New(appjob.Deps{
		Store: jStore, Tx: jStore, Evaluator: allowEvaluator{now: nowFn, store: jStore}, Runner: runner,
		Alerts: stubAlerts{}, Audit: stubAudit{}, Recovery: stubRecovery{gen: 1},
		Timing: job.DefaultTiming(), WorkerID: "w-1", Now: nowFn,
		NewID: func() string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", idSeq.Add(1)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &mockFixture{
		exec: exec, coord: coord, store: attStore, evidence: evSink, probe: probe,
		runner: runner, jobStore: jStore, worker: w, now: nowFn,
	}
}

func makeOp(t *testing.T, maxDur time.Duration) operation.Operation {
	t.Helper()
	op, err := operation.New(operation.Spec{
		AssessmentID: "assess-1", ToolKey: "subfinder", Kind: "synth",
		Category: operation.CategoryPassiveRecon, Target: "app.example.com", Port: 443,
		Params: map[string]string{"mode": "synthetic"}, Destinations: []string{"app.example.com:443"},
		Limits: operation.Limits{MaxConcurrency: 1, MaxDuration: maxDur, RequestsPerMinute: 10}, ManifestDigest: [32]byte{9},
	})
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func makeSpec(t *testing.T, now time.Time, attemptID string) outbound.LaunchSpec {
	t.Helper()
	op := makeOp(t, time.Minute)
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
	if dec.Outcome != scope.OutcomeAllow {
		t.Fatalf("scope.Decide = %+v", dec)
	}
	return outbound.LaunchSpec{
		AttemptID: attemptID, JobID: "job-1", OperationID: "op-1", Epoch: 1, Worker: "w-1",
		RecoveryGeneration: 1, OperationDigest: op.Hash(), MaxDuration: time.Minute,
		Operation: op, Authorized: dec.Authorized,
	}
}

func seedRetryableJob(s *memJobStore, id string, op operation.Operation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs[id] = outbound.JobRecord{
		ID: id, ProgramID: "00000000-0000-4000-8000-000000000001", AssessmentID: "00000000-0000-4000-8000-000000000002",
		OperationID: "00000000-0000-4000-8000-000000000003",
		State: job.Queued, Control: job.ControlNone, Risk: job.Passive,
		RetryPolicy: job.RetryBounded, MaxAttempts: 3,
	}
	s.ops[id] = op
}

func TestStage3MockEffectiveIsolationNormalExitAndRedaction(t *testing.T) {
	f := newMockFixture(t, time.Minute)
	secret := "ms_secret_token_9f8e7d6c"
	f.exec.exitOutput = []byte("synthetic output token=" + secret + "\n")
	spec := makeSpec(t, f.now(), "att-normal")

	if err := f.runner.Preflight(t.Context(), spec); err != nil {
		t.Fatalf("Preflight: %v", err)
	}
	proc, err := f.runner.Start(t.Context(), spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ex := <-proc.Done()
	if ex.Err != nil || ex.Code != 0 || ex.TimedOut || ex.Receipt == nil || !ex.Receipt.TerminationConfirmed || !ex.Receipt.CleanupVerified {
		t.Fatalf("ProcessExit = %+v", ex)
	}
	if f.exec.liveCount() != 0 {
		t.Fatalf("live containers = %d, want 0", f.exec.liveCount())
	}
	if len(f.evidence.items) != 1 {
		t.Fatalf("retained evidence items = %d, want 1", len(f.evidence.items))
	}
	for _, ev := range f.evidence.items {
		if !ev.Redacted || bytes.Contains(ev.Payload, []byte(secret)) {
			t.Fatalf("evidence not properly redacted: redacted=%v payload=%q", ev.Redacted, string(ev.Payload))
		}
	}
}

func TestStage3MockPolicyDriftAndLostResponseStayFailClosed(t *testing.T) {
	t.Run("effective policy drift refuses without NoLaunchProof", func(t *testing.T) {
		f := newMockFixture(t, time.Minute)
		f.exec.driftNetwork = true
		spec := makeSpec(t, f.now(), "att-drift")
		proc, err := f.runner.Start(t.Context(), spec)
		if proc != nil || err == nil {
			t.Fatalf("Start = (%v, %v), want error", proc, err)
		}
		var nl outbound.NoLaunchProver
		if errors.As(err, &nl) {
			t.Fatal("policy drift must NOT emit NoLaunchProver")
		}
	})

	t.Run("lost backend Create response stays UNKNOWN without NoLaunchProof", func(t *testing.T) {
		f := newMockFixture(t, time.Minute)
		f.exec.dropCreate = true
		spec := makeSpec(t, f.now(), "att-lost")
		proc, err := f.runner.Start(t.Context(), spec)
		if proc != nil || !errors.Is(err, sandboxrunner.ErrAttemptUnknown) {
			t.Fatalf("Start = (%v, %v), want ErrAttemptUnknown", proc, err)
		}
		var nl outbound.NoLaunchProver
		if errors.As(err, &nl) {
			t.Fatal("lost backend response must NOT emit NoLaunchProver")
		}
	})
}

func TestStage3MockInProcessReconcileAndStopReceipt(t *testing.T) {
	f := newMockFixture(t, time.Minute)
	f.exec.autoExit = false
	spec := makeSpec(t, f.now(), "att-reconcile")

	req := outbound.AttemptRecoveryRequest{
		JobID: spec.JobID, AttemptID: spec.AttemptID, ClaimEpoch: spec.Epoch, Worker: spec.Worker,
		RecoveryGeneration: spec.RecoveryGeneration, OperationID: spec.OperationID,
		OperationDigest: spec.OperationDigest, BackendID: "stage3-mock-backend", BackendGeneration: 1,
	}
	// Seed the running instance without a live worker watcher. This test
	// verifies the recovery path when the original worker is gone.
	launched, err := f.coord.Launch(t.Context(), containerexecutor.LaunchRequest{
		Ownership: containerexecutor.OwnershipBinding{
			JobID: req.JobID, AttemptID: req.AttemptID, Epoch: req.ClaimEpoch,
			OperationDigest: hex.EncodeToString(req.OperationDigest[:]),
			BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
		},
		Policy: bootstrap.SandboxExecutorPolicy(defaultHardenedPolicy()),
	})
	if err != nil || launched.Kind != containerexecutor.OutcomeRunning {
		t.Fatalf("seed owned running instance: %q, %v", launched.Kind, err)
	}
	instanceID := launched.Record.InstanceID
	owned, err := f.runner.LookupOwnedInstance(t.Context(), req)
	if err != nil || owned.InstanceID != instanceID {
		t.Fatalf("LookupOwnedInstance = (%+v, %v), want instance %q", owned, err, instanceID)
	}
	rcpt, err := f.runner.ReconcileAttempt(t.Context(), req)
	if err != nil || !rcpt.TerminationConfirmed || !rcpt.CleanupVerified || rcpt.InstanceID != instanceID {
		t.Fatalf("ReconcileAttempt = (%+v, %v)", rcpt, err)
	}
	if f.exec.liveCount() != 0 {
		t.Fatalf("live containers after reconcile = %d, want 0", f.exec.liveCount())
	}
}

// A4-R2-01: End-to-end in-process worker + adapter + Stage 1 Coordinator tests
// proving normal exit succeeds, wall-deadline timeout with exit 0 or nonzero
// is terminal timeout without retry (D-80), and ambiguous backend timeout stays
// fail-closed without success or retry.
func TestStage3WorkerTimeoutSemanticsAndNoRetry(t *testing.T) {
	t.Run("normal exit before wall deadline succeeds", func(t *testing.T) {
		f := newMockFixture(t, time.Second)
		jobID := "00000000-0000-4000-8000-000000000101"
		seedRetryableJob(f.jobStore, jobID, makeOp(t, time.Second))
		claim, err := f.worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatalf("ClaimNext: %v", err)
		}
		active, err := f.worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatalf("Launch: %v", err)
		}
		if err := f.worker.Supervise(t.Context(), active); err != nil {
			t.Fatalf("Supervise: %v", err)
		}
		j := f.jobStore.jobs[jobID]
		if j.State != job.Succeeded || j.Attempts != 1 {
			t.Fatalf("job = %+v, want Succeeded with Attempts=1", j)
		}
	})

	t.Run("wall deadline with exit 0 during shutdown is terminal timeout without retry", func(t *testing.T) {
		f := newMockFixture(t, 40*time.Millisecond)
		f.exec.autoExit = false
		exit0 := 0
		f.exec.stopExitCode = &exit0
		jobID := "00000000-0000-4000-8000-000000000102"
		seedRetryableJob(f.jobStore, jobID, makeOp(t, 40*time.Millisecond))
		claim, err := f.worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatalf("ClaimNext: %v", err)
		}
		active, err := f.worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatalf("Launch: %v", err)
		}
		if err := f.worker.Supervise(t.Context(), active); err != nil {
			t.Fatalf("Supervise: %v", err)
		}
		j := f.jobStore.jobs[jobID]
		fc := f.jobStore.failureClasses[jobID]
		if j.State != job.Failed || fc != job.FailureTimedOut || j.Attempts != 1 {
			t.Fatalf("job = %+v failureClass=%q, want Failed/timed_out without retry", j, fc)
		}
		atts := f.jobStore.attempts[jobID]
		if len(atts) != 1 || atts[0].State != job.AttemptTimedOut || !atts[0].TerminationConfirmed {
			t.Fatalf("attempts = %+v, want 1 AttemptTimedOut confirmed", atts)
		}
		if f.exec.liveCount() != 0 {
			t.Fatalf("live containers = %d, want 0", f.exec.liveCount())
		}
	})

	t.Run("wall deadline with exit nonzero during shutdown is terminal timeout without retry", func(t *testing.T) {
		f := newMockFixture(t, 40*time.Millisecond)
		f.exec.autoExit = false
		exit143 := 143
		f.exec.stopExitCode = &exit143
		jobID := "00000000-0000-4000-8000-000000000103"
		seedRetryableJob(f.jobStore, jobID, makeOp(t, 40*time.Millisecond))
		claim, err := f.worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatalf("ClaimNext: %v", err)
		}
		active, err := f.worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatalf("Launch: %v", err)
		}
		if err := f.worker.Supervise(t.Context(), active); err != nil {
			t.Fatalf("Supervise: %v", err)
		}
		j := f.jobStore.jobs[jobID]
		fc := f.jobStore.failureClasses[jobID]
		if j.State != job.Failed || fc != job.FailureTimedOut || j.Attempts != 1 {
			t.Fatalf("job = %+v failureClass=%q, want Failed/timed_out without retry", j, fc)
		}
	})

	t.Run("ambiguous backend timeout stays fail-closed without success or retry", func(t *testing.T) {
		f := newMockFixture(t, time.Second)
		f.exec.autoExit = false
		f.exec.waitErr = context.DeadlineExceeded
		f.exec.failStop = true
		jobID := "00000000-0000-4000-8000-000000000104"
		seedRetryableJob(f.jobStore, jobID, makeOp(t, time.Second))
		claim, err := f.worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatalf("ClaimNext: %v", err)
		}
		active, err := f.worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatalf("Launch: %v", err)
		}
		if err := f.worker.Supervise(t.Context(), active); err == nil {
			t.Fatal("Supervise = nil, want fail-closed error on ambiguous backend timeout")
		}
		j := f.jobStore.jobs[jobID]
		if j.State != job.Running || j.Control != job.ControlStopFailed {
			t.Fatalf("job = %+v, want Running + ControlStopFailed (no success, no retry)", j)
		}
	})

	t.Run("ambiguous wait with confirmed cleanup fails without retry", func(t *testing.T) {
		f := newMockFixture(t, time.Second)
		f.exec.autoExit = false
		f.exec.waitErr = context.DeadlineExceeded
		jobID := "00000000-0000-4000-8000-000000000105"
		seedRetryableJob(f.jobStore, jobID, makeOp(t, time.Second))
		claim, err := f.worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		active, err := f.worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.worker.Supervise(t.Context(), active); err != nil {
			t.Fatal(err)
		}
		j := f.jobStore.jobs[jobID]
		if j.State != job.Failed || j.Attempts != 1 || !f.jobStore.attempts[jobID][0].TerminationConfirmed {
			t.Fatalf("job state = %s, attempts = %d, want failed after one confirmed attempt", j.State, j.Attempts)
		}
	})

	t.Run("reaper preserves timeout from Stage 1 before worker publication", func(t *testing.T) {
		f := newMockFixture(t, 40*time.Millisecond)
		f.exec.autoExit = false
		jobID := "00000000-0000-4000-8000-000000000106"
		seedRetryableJob(f.jobStore, jobID, makeOp(t, 40*time.Millisecond))
		claim, err := f.worker.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		active, err := f.worker.Launch(t.Context(), claim)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case exit := <-active.Process.Done():
			if exit.Err != nil || !exit.TimedOut {
				t.Fatalf("exit = %+v, want verified timeout before worker publication", exit)
			}
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
		record, found, err := f.store.Get(t.Context(), active.Attempt.ID)
		if err != nil || !found || !record.TimedOut || containerexecutor.CanAdmitRetry(record) == nil {
			t.Fatalf("journal record = %+v, found = %v, err = %v, want a durable timeout that blocks retry", record, found, err)
		}
		for _, tamper := range []func(*containerexecutor.AttemptRecord){
			func(r *containerexecutor.AttemptRecord) { r.TimedOut = false },
			func(r *containerexecutor.AttemptRecord) { r.Deadline = r.Deadline.Add(time.Second) },
		} {
			bad := record
			tamper(&bad)
			f.store.recs[active.Attempt.ID] = bad
			out, err := f.coord.Reconcile(t.Context(), containerexecutor.ReconcileRequest{Ownership: record.Ownership})
			if out.Kind != containerexecutor.OutcomeUnknown || !errors.Is(err, containerexecutor.ErrCleanupUnverified) {
				t.Fatalf("replay = (%+v, %v), want refusal after changing receipt-bound timeout metadata", out, err)
			}
		}
		f.store.recs[active.Attempt.ID] = record
		j := f.jobStore.jobs[jobID]
		j.LeaseExpiresAt = f.now().Add(-time.Second)
		f.jobStore.jobs[jobID] = j
		before := f.exec.mutationCount()
		if err := f.worker.Reap(t.Context()); err != nil {
			t.Fatal(err)
		}
		j = f.jobStore.jobs[jobID]
		if j.State != job.Failed || f.jobStore.failureClasses[jobID] != job.FailureTimedOut ||
			!f.jobStore.proofs[active.Attempt.ID].TimedOut || f.exec.mutationCount() != before {
			t.Fatalf("state = %s, failure = %s, want timeout from journal without repeated mutations", j.State, f.jobStore.failureClasses[jobID])
		}
	})
}

// A4-R2-02: End-to-end worker.Reap + adapter + Stage 1 Coordinator recovery
// when worker has empty ProcessRef and missing worker receipt.
func TestStage3WorkerEmptyRefRecoveryFromStage1TerminalJournal(t *testing.T) {
	seedExpiredEmptyRef := func(f *mockFixture, jobID, attID string, op operation.Operation) containerexecutor.OwnershipBinding {
		now := f.now()
		f.jobStore.mu.Lock()
		f.jobStore.jobs[jobID] = outbound.JobRecord{
			ID: jobID, ProgramID: "prog-1", AssessmentID: "assess-1", OperationID: "op-" + jobID,
			State: job.Running, Control: job.ControlNone, Risk: job.Passive,
			RetryPolicy: job.RetryBounded, MaxAttempts: 3, Attempts: 1,
			ClaimEpoch: 1, LeaseOwner: "w-1", LeaseExpiresAt: now.Add(-time.Minute),
		}
		f.jobStore.ops[jobID] = op
		f.jobStore.attempts[jobID] = []outbound.Attempt{{
			ID: attID, JobID: jobID, Worker: "w-1", No: 1, ClaimEpoch: 1,
			State: job.AttemptLaunching, ProcessRef: "", StartedAt: now.Add(-2 * time.Minute),
		}}
		f.jobStore.authorities[attID] = outbound.AttemptAuthorityRecord{
			JobID: jobID, AttemptID: attID, ClaimEpoch: 1, Worker: "w-1",
			RecoveryGeneration: 1, OperationDigest: op.Hash(),
			BackendID: "stage3-mock-backend", BackendGeneration: 1, InstanceID: "",
		}
		f.jobStore.mu.Unlock()
		h := op.Hash()
		return containerexecutor.OwnershipBinding{
			JobID: jobID, AttemptID: attID, Epoch: 1,
			OperationDigest: hex.EncodeToString(h[:]),
			BackendID: "stage3-mock-backend", BackendGeneration: 1,
		}
	}

	t.Run("valid Stage 1 NO_LAUNCH closes attempt with zero backend mutations", func(t *testing.T) {
		f := newMockFixture(t, time.Minute)
		op := makeOp(t, time.Minute)
		own := seedExpiredEmptyRef(f, "job-nl", "att-nl", op)
		// Produce a real Stage 1 StateNoLaunch journal record by cancelling the
		// launch context immediately after initial CAS, before Create dispatch.
		lctx, lcancel := context.WithCancel(t.Context())
		f.store.onCAS = lcancel
		out, _ := f.coord.Launch(lctx, containerexecutor.LaunchRequest{
			Ownership: own, Policy: bootstrap.SandboxExecutorPolicy(defaultHardenedPolicy()),
		})
		if out.Kind != containerexecutor.OutcomeNoLaunch || !out.Record.NoLaunchProof {
			t.Fatalf("Stage 1 Launch setup = %+v, want OutcomeNoLaunch with NoLaunchProof", out)
		}
		beforeMut := f.exec.mutationCount()
		if err := f.worker.Reap(t.Context()); err != nil {
			t.Fatalf("Reap: %v", err)
		}
		if f.exec.mutationCount() != beforeMut {
			t.Fatalf("backend mutations = %d, want 0", f.exec.mutationCount()-beforeMut)
		}
		j := f.jobStore.jobs["job-nl"]
		if j.State != job.Queued {
			t.Fatalf("job state = %q, want Queued after verified NO_LAUNCH recovery", j.State)
		}
		if !f.jobStore.attempts["job-nl"][0].TerminationConfirmed {
			t.Fatal("attempt TerminationConfirmed = false, want true")
		}
		if rcpt, ok := f.jobStore.proofs["att-nl"]; !ok || !rcpt.NoLaunch {
			t.Fatalf("persisted worker proof = (%+v, %v), want NoLaunch receipt", rcpt, ok)
		}
	})

	t.Run("valid Stage 1 REMOVED on unbound worker attempt closes with zero backend mutations", func(t *testing.T) {
		f := newMockFixture(t, time.Minute)
		f.exec.autoExit = false
		op := makeOp(t, time.Minute)
		own := seedExpiredEmptyRef(f, "job-rm", "att-rm", op)
		// Produce a real Stage 1 StateRemoved journal record while leaving the
		// worker DB without ProcessRef or worker receipt.
		launchOut, lerr := f.coord.Launch(t.Context(), containerexecutor.LaunchRequest{
			Ownership: own, Policy: bootstrap.SandboxExecutorPolicy(defaultHardenedPolicy()),
		})
		if lerr != nil || launchOut.Kind != containerexecutor.OutcomeRunning {
			t.Fatalf("Stage 1 Launch setup = (%+v, %v)", launchOut, lerr)
		}
		instID := launchOut.Record.InstanceID
		stopOut, serr := f.coord.StopAndCleanup(t.Context(), containerexecutor.StopRequest{
			OperationID: "op-stop-setup", Ownership: own, InstanceID: instID,
		})
		if serr != nil || stopOut.Kind != containerexecutor.OutcomeRemoved {
			t.Fatalf("Stage 1 StopAndCleanup setup = (%+v, %v)", stopOut, serr)
		}
		beforeMut := f.exec.mutationCount()
		if err := f.worker.Reap(t.Context()); err != nil {
			t.Fatalf("Reap: %v", err)
		}
		if f.exec.mutationCount() != beforeMut {
			t.Fatalf("backend mutations = %d, want 0", f.exec.mutationCount()-beforeMut)
		}
		j := f.jobStore.jobs["job-rm"]
		if j.State != job.Queued {
			t.Fatalf("job state = %q, want Queued after verified REMOVED recovery", j.State)
		}
		if !f.jobStore.attempts["job-rm"][0].TerminationConfirmed {
			t.Fatal("attempt TerminationConfirmed = false, want true")
		}
		if auth := f.jobStore.authorities["att-rm"]; auth.InstanceID != instID {
			t.Fatalf("authority InstanceID = %q, want %q", auth.InstanceID, instID)
		}
		if rcpt, ok := f.jobStore.proofs["att-rm"]; !ok || rcpt.InstanceID != instID {
			t.Fatalf("persisted worker proof = (%+v, %v), want REMOVED receipt for %q", rcpt, ok, instID)
		}
	})

	t.Run("missing journal stays unresolved", func(t *testing.T) {
		f := newMockFixture(t, time.Minute)
		seedExpiredEmptyRef(f, "job-missing", "att-missing", makeOp(t, time.Minute))
		_ = f.worker.Reap(t.Context())
		j := f.jobStore.jobs["job-missing"]
		if j.State != job.Running || j.Control != job.ControlStopFailed {
			t.Fatalf("job = %+v, want Running + ControlStopFailed", j)
		}
	})

	t.Run("corrupt or mismatched terminal receipt stays unresolved", func(t *testing.T) {
		f := newMockFixture(t, time.Minute)
		own := seedExpiredEmptyRef(f, "job-corrupt", "att-corrupt", makeOp(t, time.Minute))
		f.store.put(containerexecutor.AttemptRecord{
			Version: 6, Ownership: own, InstanceID: "ctr-bad",
			State: containerexecutor.StateRemoved, LastOperationID: "op-bad",
			TerminalProof: true, CleanupVerified: true, CleanupReceipt: "", // missing receipt
		})
		_ = f.worker.Reap(t.Context())
		j := f.jobStore.jobs["job-corrupt"]
		if j.State != job.Running || j.Control != job.ControlStopFailed {
			t.Fatalf("job = %+v, want Running + ControlStopFailed", j)
		}
	})

	t.Run("duplicate ownership stays unresolved", func(t *testing.T) {
		f := newMockFixture(t, time.Minute)
		own := seedExpiredEmptyRef(f, "job-dup", "att-dup", makeOp(t, time.Minute))
		f.exec.containers["ctr-a"] = &syntheticContainer{id: "ctr-a", ownership: own, state: containerexecutor.StateRunning, done: make(chan struct{})}
		f.exec.containers["ctr-b"] = &syntheticContainer{id: "ctr-b", ownership: own, state: containerexecutor.StateRunning, done: make(chan struct{})}
		_ = f.worker.Reap(t.Context())
		j := f.jobStore.jobs["job-dup"]
		if j.State != job.Running || j.Control != job.ControlStopFailed {
			t.Fatalf("job = %+v, want Running + ControlStopFailed", j)
		}
	})

	t.Run("absence without terminal proof stays unresolved", func(t *testing.T) {
		f := newMockFixture(t, time.Minute)
		own := seedExpiredEmptyRef(f, "job-absent", "att-absent", makeOp(t, time.Minute))
		f.store.put(containerexecutor.AttemptRecord{
			Version: 3, Ownership: own, InstanceID: "ctr-gone",
			State: containerexecutor.StateRunning, LastOperationID: "op-run",
		})
		_ = f.worker.Reap(t.Context())
		j := f.jobStore.jobs["job-absent"]
		if j.State != job.Running || j.Control != job.ControlStopFailed {
			t.Fatalf("job = %+v, want Running + ControlStopFailed", j)
		}
	})
}
