package job

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
	domscope "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// --- Inert in-process fake environment ---

type fakeClock struct {
	mu    sync.Mutex
	now   time.Time
	onNow func()
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	hook := c.onNow
	now := c.now
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	return now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fakeTxKey struct{}

type storeSnapshot struct {
	jobs        map[string]outbound.JobRecord
	attempts    map[string][]outbound.Attempt
	moves       []outbound.MoveJob
	updates     []outbound.AttemptUpdate
	authorities map[string]outbound.AttemptAuthorityRecord
	proofs      map[string]outbound.TerminalCleanupReceipt
}

type fakeJobStore struct {
	mu          sync.Mutex
	txMu        sync.Mutex
	jobs        map[string]outbound.JobRecord
	attempts    map[string][]outbound.Attempt
	moves       []outbound.MoveJob
	updates     []outbound.AttemptUpdate
	authorities map[string]outbound.AttemptAuthorityRecord
	proofs      map[string]outbound.TerminalCleanupReceipt

	// Fault injection hooks.
	failUpdateRef            bool
	failAuthorityWrite       bool
	failInstanceBindingWrite bool
	failProofWrite           bool
	failCommitAckOnce        bool
	updateErr                error
	onLock                   func(jobID string)
	onAddAttempt             func()
}

func newFakeJobStore() *fakeJobStore {
	return &fakeJobStore{
		jobs:     map[string]outbound.JobRecord{},
		attempts: map[string][]outbound.Attempt{},
	}
}

func (s *fakeJobStore) seed(j outbound.JobRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs[j.ID] = j
}

func (s *fakeJobStore) job(id string) outbound.JobRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jobs[id]
}

func (s *fakeJobStore) attemptList(jobID string) []outbound.Attempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.attempts[jobID])
}

func (s *fakeJobStore) moveLog() []outbound.MoveJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.moves)
}

func (s *fakeJobStore) snapshotLocked() storeSnapshot {
	jobsCopy := make(map[string]outbound.JobRecord, len(s.jobs))
	for k, v := range s.jobs {
		jobsCopy[k] = v
	}
	attemptsCopy := make(map[string][]outbound.Attempt, len(s.attempts))
	for k, v := range s.attempts {
		attemptsCopy[k] = slices.Clone(v)
	}
	authCopy := make(map[string]outbound.AttemptAuthorityRecord, len(s.authorities))
	for k, v := range s.authorities {
		authCopy[k] = v
	}
	proofCopy := make(map[string]outbound.TerminalCleanupReceipt, len(s.proofs))
	for k, v := range s.proofs {
		proofCopy[k] = v
	}
	return storeSnapshot{
		jobs:        jobsCopy,
		attempts:    attemptsCopy,
		moves:       slices.Clone(s.moves),
		updates:     slices.Clone(s.updates),
		authorities: authCopy,
		proofs:      proofCopy,
	}
}

func (s *fakeJobStore) restoreLocked(snap storeSnapshot) {
	s.jobs = snap.jobs
	s.attempts = snap.attempts
	s.moves = snap.moves
	s.updates = snap.updates
	s.authorities = snap.authorities
	s.proofs = snap.proofs
}

func (s *fakeJobStore) InTx(ctx context.Context, fn func(context.Context) error) error {
	if ctx.Value(fakeTxKey{}) != nil {
		return fn(ctx)
	}
	s.txMu.Lock()
	defer s.txMu.Unlock()

	s.mu.Lock()
	snap := s.snapshotLocked()
	s.mu.Unlock()

	err := fn(context.WithValue(ctx, fakeTxKey{}, true))
	if err != nil {
		s.mu.Lock()
		s.restoreLocked(snap)
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	loseAck := s.failCommitAckOnce
	if loseAck {
		s.failCommitAckOnce = false
	}
	s.mu.Unlock()
	if loseAck {
		// Commit applied in store, but acknowledgement was lost before reaching caller.
		return errors.New("injected lost commit acknowledgement")
	}
	return nil
}

func (s *fakeJobStore) LockNextQueued(_ context.Context, now time.Time) (outbound.JobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.State == job.Queued && j.Control == job.ControlNone && !j.AvailableAt.After(now) {
			return j, nil
		}
	}
	return outbound.JobRecord{}, outbound.ErrNoJob
}

func (s *fakeJobStore) Lock(_ context.Context, id string) (outbound.JobRecord, error) {
	s.mu.Lock()
	hook := s.onLock
	s.mu.Unlock()
	if hook != nil {
		hook(id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return outbound.JobRecord{}, outbound.ErrJobNotFound
	}
	return j, nil
}

func (s *fakeJobStore) Claim(_ context.Context, c outbound.ClaimJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[c.JobID]
	if !ok {
		return outbound.ErrJobNotFound
	}
	if j.State != job.Queued || j.Control != job.ControlNone || j.ClaimEpoch+1 != c.Epoch {
		return outbound.ErrStaleClaim
	}
	j.State = job.Running
	j.ClaimEpoch = c.Epoch
	j.LeaseOwner = c.Worker
	j.LeaseExpiresAt = c.LeaseUntil
	if c.UseID != "" {
		j.ApprovalUseID = c.UseID
	}
	s.jobs[j.ID] = j
	return nil
}

func (s *fakeJobStore) Move(_ context.Context, m outbound.MoveJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[m.JobID]
	if !ok {
		return outbound.ErrJobNotFound
	}
	if !job.CanMove(m.From, m.To) || j.State != m.From {
		return outbound.ErrStaleClaim
	}
	if m.Epoch > 0 && j.ClaimEpoch != m.Epoch {
		return outbound.ErrStaleClaim
	}
	if m.Worker != "" && j.LeaseOwner != m.Worker {
		return outbound.ErrStaleClaim
	}
	j.State = m.To
	if m.Control != "" {
		j.Control = m.Control
		if m.Control == job.ControlNone {
			j.ControlReason = ""
		} else if j.ControlReason == "" {
			j.ControlReason = m.Reason
		}
	}
	if m.To != job.Running {
		j.LeaseOwner = ""
		j.LeaseExpiresAt = time.Time{}
	}
	if !m.AvailableAt.IsZero() {
		j.AvailableAt = m.AvailableAt
	}
	s.jobs[j.ID] = j
	s.moves = append(s.moves, m)
	return nil
}

func (s *fakeJobStore) Cancel(_ context.Context, c outbound.CancelJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[c.JobID]
	if !ok || j.State != c.From || c.From == job.Running {
		return outbound.ErrStaleClaim
	}
	j.State = job.Cancelled
	j.Control = c.Control
	j.ControlReason = c.Reason
	s.jobs[j.ID] = j
	return nil
}

func (s *fakeJobStore) Heartbeat(_ context.Context, f outbound.Fence, until time.Time) (job.Control, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[f.JobID]
	if !ok || j.State != job.Running || j.ClaimEpoch != f.Epoch || j.LeaseOwner != f.Worker {
		return "", outbound.ErrStaleClaim
	}
	j.LeaseExpiresAt = until
	s.jobs[j.ID] = j
	return j.Control, nil
}

func (s *fakeJobStore) Control(_ context.Context, f outbound.Fence) (job.Control, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[f.JobID]
	if !ok || j.State != job.Running || j.ClaimEpoch != f.Epoch || j.LeaseOwner != f.Worker {
		return "", outbound.ErrStaleClaim
	}
	return j.Control, nil
}

func (s *fakeJobStore) SetControl(_ context.Context, f outbound.Fence, c job.Control) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[f.JobID]
	if !ok || j.State != job.Running || j.ClaimEpoch != f.Epoch || j.LeaseOwner != f.Worker {
		return outbound.ErrStaleClaim
	}
	j.Control = c
	s.jobs[j.ID] = j
	return nil
}

func (s *fakeJobStore) RequestStop(_ context.Context, jobID, reason string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok {
		return false, outbound.ErrJobNotFound
	}
	if j.State != job.Running && j.State != job.Queued && j.State != job.AwaitingApproval {
		return false, nil
	}
	if j.Control != job.ControlNone && !(j.Control == job.ControlStopFailed && j.ControlReason == "") {
		return false, nil
	}
	j.Control = job.ControlStopRequested
	j.ControlReason = reason
	s.jobs[j.ID] = j
	return true, nil
}

func (s *fakeJobStore) ExpiredLeases(_ context.Context, now time.Time, limit int) ([]outbound.JobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []outbound.JobRecord
	for _, j := range s.jobs {
		if j.State == job.Running && !j.LeaseExpiresAt.IsZero() && j.LeaseExpiresAt.Before(now) {
			out = append(out, j)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *fakeJobStore) StopRequestedWaiting(_ context.Context, limit int) ([]outbound.JobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []outbound.JobRecord
	for _, j := range s.jobs {
		if (j.State == job.Queued || j.State == job.AwaitingApproval) && j.Control == job.ControlStopRequested {
			out = append(out, j)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *fakeJobStore) RunningCount(_ context.Context, approvalID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, j := range s.jobs {
		if j.ApprovalID == approvalID && j.State == job.Running {
			n++
		}
	}
	return n, nil
}

func (s *fakeJobStore) AddAttempt(_ context.Context, a outbound.NewAttempt) (outbound.Attempt, error) {
	s.mu.Lock()
	j, ok := s.jobs[a.Fence.JobID]
	if !ok || j.State != job.Running || j.ClaimEpoch != a.Fence.Epoch || j.LeaseOwner != a.Fence.Worker || j.Control != job.ControlNone {
		s.mu.Unlock()
		return outbound.Attempt{}, outbound.ErrStaleClaim
	}
	if j.Attempts >= j.MaxAttempts {
		s.mu.Unlock()
		return outbound.Attempt{}, outbound.ErrAttemptsExhausted
	}
	j.Attempts++
	s.jobs[j.ID] = j
	att := outbound.Attempt{
		ID:         a.ID,
		JobID:      j.ID,
		Worker:     a.Fence.Worker,
		No:         j.Attempts,
		ClaimEpoch: a.Fence.Epoch,
		State:      job.AttemptLaunching,
	}
	s.attempts[j.ID] = append(s.attempts[j.ID], att)
	hook := s.onAddAttempt
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return att, nil
}

func (s *fakeJobStore) UpdateAttempt(_ context.Context, u outbound.AttemptUpdate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.updateErr != nil {
		return s.updateErr
	}
	if s.failUpdateRef && u.ProcessRef != "" {
		return errors.New("injected process_ref write failure")
	}
	for jobID, list := range s.attempts {
		for i := range list {
			if list[i].ID != u.ID {
				continue
			}
			cur := list[i]
			nextState := cur.State
			if u.State != "" {
				nextState = u.State
			}
			nextConfirmed := cur.TerminationConfirmed || u.ConfirmTermination
			// Enforce PostgreSQL schema constraint job_attempts_ck_c4:
			// state IN ('launching', 'running', 'lost') OR termination_confirmed_at IS NOT NULL
			if nextState != job.AttemptLaunching && nextState != job.AttemptRunning && nextState != job.AttemptLost && !nextConfirmed {
				return fmt.Errorf("schema violation job_attempts_ck_c4: terminal state %s without termination_confirmed", nextState)
			}
			if u.State == "" && u.ProcessRef == "" && u.ErrorClass == "" && u.ExitCode == nil && !u.End && u.ConfirmTermination {
				if cur.TerminationConfirmed {
					return outbound.ErrStaleClaim
				}
				cur.TerminationConfirmed = true
			} else {
				if !cur.State.Live() {
					return outbound.ErrStaleClaim
				}
				cur.State = nextState
				if u.ProcessRef != "" {
					cur.ProcessRef = u.ProcessRef
				}
				cur.TerminationConfirmed = nextConfirmed
			}
			list[i] = cur
			s.attempts[jobID] = list
			s.updates = append(s.updates, u)
			return nil
		}
	}
	return outbound.ErrStaleClaim
}

func (s *fakeJobStore) Attempts(_ context.Context, jobID string) ([]outbound.Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.attempts[jobID]), nil
}

type fakeRecovery struct {
	mu      sync.Mutex
	gen     uint64
	hasGen  bool
	deny    error
	markErr error
}

func newFakeRecovery(gen uint64) *fakeRecovery {
	return &fakeRecovery{gen: gen, hasGen: true}
}

func (r *fakeRecovery) ClaimsAllowed() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.deny
}

func (r *fakeRecovery) AdvanceWatermark(context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.markErr
}

func (r *fakeRecovery) Generation() (uint64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gen, r.hasGen
}

func (r *fakeRecovery) SetGeneration(gen uint64, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen, r.hasGen = gen, ok
}

type fakeAuditSink struct {
	mu        sync.Mutex
	gateErr   error
	reqErr    error
	recErr    error
	events    []audit.Event
	gateCalls int
}

func (a *fakeAuditSink) Require(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reqErr != nil {
		return a.reqErr
	}
	a.events = append(a.events, e)
	return nil
}

func (a *fakeAuditSink) Record(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recErr != nil {
		return a.recErr
	}
	a.events = append(a.events, e)
	return nil
}

func (a *fakeAuditSink) Gate(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gateCalls++
	return a.gateErr
}

func (a *fakeAuditSink) count(action string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, e := range a.events {
		if string(e.Action()) == action {
			n++
		}
	}
	return n
}

func (a *fakeAuditSink) last(action string) (audit.Event, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := len(a.events) - 1; i >= 0; i-- {
		if string(a.events[i].Action()) == action {
			return a.events[i], true
		}
	}
	return audit.Event{}, false
}

type fakeAlert struct {
	kind   string
	detail map[string]any
}

type fakeAlerts struct {
	mu     sync.Mutex
	alerts []fakeAlert
}

func (a *fakeAlerts) Raise(_ context.Context, kind string, detail map[string]any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.alerts = append(a.alerts, fakeAlert{kind: kind, detail: detail})
	return nil
}

func (a *fakeAlerts) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.alerts)
}

type fakeUses struct {
	mu       sync.Mutex
	claims   int
	checkErr error
}

func (u *fakeUses) Claim(_ context.Context, c outbound.ApprovalClaim) (outbound.ClaimResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.claims++
	return outbound.ClaimResult{Outcome: outbound.ClaimConsumed, UseID: c.UseID}, nil
}

func (u *fakeUses) CheckLaunch(context.Context, outbound.LaunchCheck) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.checkErr
}

type fakeEvaluator struct {
	mu  sync.Mutex
	op  operation.Operation
	err error
}

func newFakeEvaluator(t *testing.T) *fakeEvaluator {
	t.Helper()
	op, err := operation.New(operation.Spec{
		AssessmentID: "assess-1", ToolKey: "httpx", Kind: "probe", Category: operation.CategoryPassiveRecon,
		Target: "example.com", Port: 443, Params: map[string]string{"depth": "1"},
		Destinations:   []string{"example.com:443"},
		Limits:         operation.Limits{MaxConcurrency: 1, MaxDuration: time.Minute, RequestsPerMinute: 10},
		ManifestDigest: [32]byte{7},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &fakeEvaluator{op: op}
}

func (e *fakeEvaluator) Evaluate(_ context.Context, req inbound.ScopeRequest) (inbound.ScopeResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.err != nil {
		return inbound.ScopeResult{}, e.err
	}
	rule, err := domscope.NewRule(domscope.KindDomain, false, "example.com", "", domscope.DefaultPrefixMin())
	if err != nil {
		return inbound.ScopeResult{}, err
	}
	verdict := domscope.Decide(domscope.DecisionInput{
		Point: req.Point, DecisionID: testUUID(9006), Now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
		Job: approval.JobID(req.Job.ID), Operation: e.op, Rules: domscope.RuleSet{rule},
		Policy:                domscope.PolicyState{ScopeVersionID: testUUID(9004), PolicySnapshot: [32]byte{9}, IntrusiveEnabled: true},
		Validation:            domscope.ValidationState{ID: testUUID(9005), Current: true},
		PreviousTreeConfirmed: req.PreviousTreeConfirmed,
	})
	return inbound.ScopeResult{
		DecisionID: testUUID(9006),
		Verdict:    verdict,
		Input: outbound.ScopeInput{
			Operation:  e.op,
			Rules:      domscope.RuleSet{rule},
			Policy:     domscope.PolicyState{ScopeVersionID: testUUID(9004), PolicySnapshot: [32]byte{9}, IntrusiveEnabled: true},
			Validation: domscope.ValidationState{ID: testUUID(9005), Current: true},
		},
	}, nil
}

func (e *fakeEvaluator) AuditDenial(context.Context, audit.Actor, inbound.ScopeRequest, inbound.ScopeResult, string) {
}

type noLaunchErr struct {
	msg   string
	proof outbound.AttemptNoLaunchProof
	ok    bool
}

func (e noLaunchErr) Error() string { return e.msg }
func (e noLaunchErr) NoLaunchProof() (outbound.AttemptNoLaunchProof, bool) {
	return e.proof, e.ok
}

type fakeProofRunner struct {
	mu              sync.Mutex
	backend         outbound.BackendIdentity
	hasBackend      bool
	preflightCalls  int
	startCalls      int
	terminateCalls  int
	reconcileCalls  int
	lookupCalls     int
	reconcileReqs   []outbound.AttemptRecoveryRequest
	preflightFn     func(ctx context.Context, s outbound.LaunchSpec) error
	startFn         func(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error)
	lookupFn        func(ctx context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error)
	reconcileFn     func(ctx context.Context, req outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error)
	terminateResult bool
	terminateErr    error
}

func newFakeProofRunner() *fakeProofRunner {
	return &fakeProofRunner{
		backend:    outbound.BackendIdentity{ID: "backend-1", Generation: 1},
		hasBackend: true,
	}
}

func (r *fakeProofRunner) BackendIdentity() (outbound.BackendIdentity, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.backend, r.hasBackend
}

func (r *fakeProofRunner) Preflight(ctx context.Context, s outbound.LaunchSpec) error {
	r.mu.Lock()
	r.preflightCalls++
	fn := r.preflightFn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, s)
	}
	return nil
}

func (r *fakeProofRunner) Start(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
	r.mu.Lock()
	r.startCalls++
	fn := r.startFn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, s)
	}
	return nil, outbound.ErrSandboxUnavailable
}

func (r *fakeProofRunner) Terminate(context.Context, string, string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.terminateCalls++
	return r.terminateResult, r.terminateErr
}

func (r *fakeProofRunner) LookupOwnedInstance(ctx context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
	r.mu.Lock()
	r.lookupCalls++
	fn := r.lookupFn
	backend := r.backend
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	ref := req.ProcessRef
	if ref == "" {
		ref = "inst-ref-1"
	}
	return outbound.AttemptOwnedInstance{
		JobID:              req.JobID,
		AttemptID:          req.AttemptID,
		ClaimEpoch:         req.ClaimEpoch,
		Worker:             req.Worker,
		RecoveryGeneration: req.RecoveryGeneration,
		OperationDigest:    req.OperationDigest,
		BackendID:          backend.ID,
		BackendGeneration:  backend.Generation,
		InstanceID:         ref,
		InstanceBindingRef: "bind-1",
	}, nil
}

func (r *fakeProofRunner) ReconcileAttempt(ctx context.Context, req outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
	r.mu.Lock()
	r.reconcileCalls++
	r.reconcileReqs = append(r.reconcileReqs, req)
	fn := r.reconcileFn
	r.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return outbound.TerminalCleanupReceipt{}, errors.New("reconcile not configured")
}

// bareRunner implements only outbound.AttemptRunner (no ProofAttemptRunner).
type bareRunner struct {
	terminateOK  bool
	terminateErr error
	startErr     error
}

func (b *bareRunner) Preflight(context.Context, outbound.LaunchSpec) error { return nil }
func (b *bareRunner) Start(context.Context, outbound.LaunchSpec) (outbound.Process, error) {
	return nil, b.startErr
}
func (b *bareRunner) Terminate(context.Context, string, string) (bool, error) {
	return b.terminateOK, b.terminateErr
}

type fakeProofProc struct {
	ref             string
	done            chan outbound.ProcessExit
	stopErr         error
	stopCalls       atomic.Int32
	stopReceiptFn   func(ctx context.Context) (outbound.TerminalCleanupReceipt, error)
	exitReceiptFn   func(ctx context.Context) (outbound.TerminalCleanupReceipt, error)
	omitProofStop   bool
	omitExitReceipt bool
}

func newFakeProofProc(ref string) *fakeProofProc {
	return &fakeProofProc{ref: ref, done: make(chan outbound.ProcessExit, 1)}
}

func (p *fakeProofProc) Ref() string                       { return p.ref }
func (p *fakeProofProc) Done() <-chan outbound.ProcessExit { return p.done }
func (p *fakeProofProc) Stop(ctx context.Context) error {
	p.stopCalls.Add(1)
	return p.stopErr
}

func (p *fakeProofProc) StopWithReceipt(ctx context.Context) (outbound.TerminalCleanupReceipt, error) {
	p.stopCalls.Add(1)
	if p.stopReceiptFn != nil {
		return p.stopReceiptFn(ctx)
	}
	return outbound.TerminalCleanupReceipt{}, errors.New("no stop receipt")
}

func (p *fakeProofProc) TerminalReceipt(ctx context.Context) (outbound.TerminalCleanupReceipt, error) {
	if p.exitReceiptFn != nil {
		return p.exitReceiptFn(ctx)
	}
	return outbound.TerminalCleanupReceipt{}, errors.New("no exit receipt")
}

// bareProc implements only outbound.Process (no StopWithReceipt / TerminalReceipt).
type bareProc struct {
	ref       string
	done      chan outbound.ProcessExit
	stopErr   error
	stopCalls atomic.Int32
}

func (p *bareProc) Ref() string                       { return p.ref }
func (p *bareProc) Done() <-chan outbound.ProcessExit { return p.done }
func (p *bareProc) Stop(context.Context) error {
	p.stopCalls.Add(1)
	return p.stopErr
}

type testEnv struct {
	t      *testing.T
	store  *fakeJobStore
	rec    *fakeRecovery
	audit  *fakeAuditSink
	alerts *fakeAlerts
	uses   *fakeUses
	eval   *fakeEvaluator
	runner *fakeProofRunner
	clock  *fakeClock
	seq    atomic.Int64
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return &testEnv{
		t:      t,
		store:  newFakeJobStore(),
		rec:    newFakeRecovery(1),
		audit:  &fakeAuditSink{},
		alerts: &fakeAlerts{},
		uses:   &fakeUses{},
		eval:   newFakeEvaluator(t),
		runner: newFakeProofRunner(),
		clock:  newFakeClock(),
	}
}

const testJobID = "01900000-0000-7000-8000-000000000100"

func testUUID(n int64) string {
	return fmt.Sprintf("01900000-0000-7000-8000-%012d", n)
}

func mustClaimFake(t *testing.T, w *Worker) *Claim {
	t.Helper()
	c, err := w.ClaimNext(t.Context())
	if err != nil || c == nil {
		t.Fatalf("ClaimNext = (%v, %v)", c, err)
	}
	return c
}

func (e *testEnv) nextID() string {
	return testUUID(e.seq.Add(1))
}

func (e *testEnv) worker(id string, runner outbound.AttemptRunner) *Worker {
	e.t.Helper()
	if runner == nil {
		runner = e.runner
	}
	timing := job.Timing{
		LeaseTTL: 300 * time.Millisecond, Heartbeat: 40 * time.Millisecond, ControlPoll: 10 * time.Millisecond,
		Reap: 20 * time.Millisecond, StopTimeout: 200 * time.Millisecond, Watermark: time.Second,
	}
	w, err := New(Deps{
		Store: e.store, Uses: e.uses, Tx: e.store, Evaluator: e.eval, Runner: runner,
		Alerts: e.alerts, Audit: e.audit, Recovery: e.rec, Timing: timing, WorkerID: id,
		ClaimPoll: 10 * time.Millisecond, NewID: e.nextID, Now: e.clock.Now,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return w
}

func (e *testEnv) seedPassiveJob(id string, maxAttempts int, retry job.RetryPolicy) outbound.JobRecord {
	j := outbound.JobRecord{
		ID: id, ProgramID: testUUID(9001), AssessmentID: testUUID(9002), Kind: "tool_operation",
		OperationID: testUUID(9003), ScopeVersionID: testUUID(9004), ValidationID: testUUID(9005),
		Risk: job.Passive, State: job.Queued, Control: job.ControlNone,
		RetryPolicy: retry, MaxAttempts: maxAttempts, AvailableAt: e.clock.Now(),
	}
	e.store.seed(j)
	return j
}

func intPtr(v int) *int { return &v }

func validReceiptForSpec(s outbound.LaunchSpec, ref string, backend outbound.BackendIdentity, exitCode int, timedOut bool) outbound.TerminalCleanupReceipt {
	return outbound.TerminalCleanupReceipt{
		JobID:                s.JobID,
		AttemptID:            s.AttemptID,
		ClaimEpoch:           s.Epoch,
		Worker:               s.Worker,
		RecoveryGeneration:   s.RecoveryGeneration,
		OperationDigest:      s.OperationDigest,
		BackendID:            backend.ID,
		BackendGeneration:    backend.Generation,
		InstanceID:           ref,
		InstanceBindingRef:   "bind-1",
		OperationID:          "op-term-1",
		TerminationConfirmed: true,
		CleanupVerified:      true,
		EvidenceRef:          "ev-ref-1",
		ReceiptRef:           "rcpt-ref-1",
		ExitCode:             intPtr(exitCode),
		TimedOut:             timedOut,
	}
}

// --- Case 1: Start timeout after side effect or contradictory result ---

func TestStage2A_StartAmbiguousOrContradictoryFailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		startFn func(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error)
	}{
		{
			name: "timeout_after_fake_side_effect",
			startFn: func(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
				return nil, context.DeadlineExceeded
			},
		},
		{
			name: "generic_error_without_proof",
			startFn: func(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
				return nil, errors.New("spawn transport lost")
			},
		},
		{
			name: "contradictory_proc_and_error",
			startFn: func(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
				return newFakeProofProc("inst-1"), noLaunchErr{
					msg: "refused",
					ok:  true,
					proof: outbound.AttemptNoLaunchProof{
						JobID: s.JobID, AttemptID: s.AttemptID, ClaimEpoch: s.Epoch, Worker: s.Worker,
						RecoveryGeneration: s.RecoveryGeneration, OperationDigest: s.OperationDigest,
						BackendID: "backend-1", BackendGeneration: 1, OperationID: "op-nl-1",
						NoEarlierSideEffect: true, ProofRef: "proof-1",
					},
				}
			},
		},
		{
			name: "contradictory_nil_proc_and_nil_error",
			startFn: func(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
				return nil, nil
			},
		},
		{
			name: "contradictory_empty_process_ref",
			startFn: func(ctx context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
				return newFakeProofProc(""), nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.seedPassiveJob(testJobID, 3, job.RetryBounded)
			env.runner.startFn = tc.startFn
			w := env.worker("worker-a", nil)

			c, err := w.ClaimNext(t.Context())
			if err != nil || c == nil {
				t.Fatalf("ClaimNext = %v, %v", c, err)
			}
			active, err := w.Launch(t.Context(), c)
			if err == nil || active != nil {
				t.Fatalf("Launch = (%v, %v), want (nil, non-nil error)", active, err)
			}

			j := env.store.job(testJobID)
			if j.State != job.Running || j.Control != job.ControlStopFailed {
				t.Fatalf("job = %s/%s, want running/stop_failed", j.State, j.Control)
			}
			if j.Attempts != 1 {
				t.Fatalf("attempts = %d, want 1 (D-55 counted)", j.Attempts)
			}
			atts := env.store.attemptList(testJobID)
			if len(atts) != 1 || atts[0].State != job.AttemptLaunching || atts[0].TerminationConfirmed {
				t.Fatalf("attempt = %+v, want launching/unconfirmed", atts)
			}
			if len(env.store.moveLog()) != 0 {
				t.Fatalf("unexpected job moves: %+v", env.store.moveLog())
			}
			if env.alerts.count() != 1 {
				t.Fatalf("alerts = %d, want 1", env.alerts.count())
			}
			if env.audit.count("job.stop_failed") != 1 {
				t.Fatalf("job.stop_failed audits = %d, want 1", env.audit.count("job.stop_failed"))
			}
		})
	}
}

// --- Case 2: Definitive no-launch proof and current fence vs invalid/stale ---

func TestStage2A_DefinitiveNoLaunchProofRequeuesOnceAndRejectsInvalid(t *testing.T) {
	t.Run("valid_no_launch_proof_requeues_once", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			return nil, noLaunchErr{
				msg: "pre-dispatch refusal",
				ok:  true,
				proof: outbound.AttemptNoLaunchProof{
					JobID: s.JobID, AttemptID: s.AttemptID, ClaimEpoch: s.Epoch, Worker: s.Worker,
					RecoveryGeneration: s.RecoveryGeneration, OperationDigest: s.OperationDigest,
					BackendID: "backend-1", BackendGeneration: 1, OperationID: "op-nl-1",
					NoEarlierSideEffect: true, ProofRef: "proof-nl-1",
				},
			}
		}
		w := env.worker("worker-a", nil)
		c, err := w.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		active, err := w.Launch(t.Context(), c)
		if err != nil || active != nil {
			t.Fatalf("Launch = (%v, %v), want (nil, nil)", active, err)
		}
		j := env.store.job(testJobID)
		if j.State != job.Queued || j.Attempts != 1 {
			t.Fatalf("job = %s attempts=%d, want queued attempts=1", j.State, j.Attempts)
		}
		atts := env.store.attemptList(testJobID)
		if len(atts) != 1 || atts[0].State != job.AttemptFailed || !atts[0].TerminationConfirmed {
			t.Fatalf("attempt = %+v, want failed/confirmed", atts)
		}
		if len(env.store.moveLog()) != 1 || env.store.moveLog()[0].To != job.Queued {
			t.Fatalf("moves = %+v, want single requeue", env.store.moveLog())
		}
	})

	invalidMutators := []struct {
		name   string
		mutate func(p *outbound.AttemptNoLaunchProof)
	}{
		{"wrong_attempt", func(p *outbound.AttemptNoLaunchProof) { p.AttemptID = "other-attempt" }},
		{"wrong_job", func(p *outbound.AttemptNoLaunchProof) { p.JobID = "other-job" }},
		{"wrong_epoch", func(p *outbound.AttemptNoLaunchProof) { p.ClaimEpoch = 99 }},
		{"wrong_worker", func(p *outbound.AttemptNoLaunchProof) { p.Worker = "worker-other" }},
		{"wrong_recovery_gen", func(p *outbound.AttemptNoLaunchProof) { p.RecoveryGeneration = 99 }},
		{"wrong_digest", func(p *outbound.AttemptNoLaunchProof) { p.OperationDigest[0] ^= 0xff }},
		{"wrong_backend_gen", func(p *outbound.AttemptNoLaunchProof) { p.BackendGeneration = 2 }},
		{"earlier_side_effect_unproven", func(p *outbound.AttemptNoLaunchProof) { p.NoEarlierSideEffect = false }},
		{"missing_proof_ref", func(p *outbound.AttemptNoLaunchProof) { p.ProofRef = "" }},
		{"missing_op_id", func(p *outbound.AttemptNoLaunchProof) { p.OperationID = "" }},
	}

	for _, tc := range invalidMutators {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.seedPassiveJob(testJobID, 3, job.RetryBounded)
			env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
				p := outbound.AttemptNoLaunchProof{
					JobID: s.JobID, AttemptID: s.AttemptID, ClaimEpoch: s.Epoch, Worker: s.Worker,
					RecoveryGeneration: s.RecoveryGeneration, OperationDigest: s.OperationDigest,
					BackendID: "backend-1", BackendGeneration: 1, OperationID: "op-nl-1",
					NoEarlierSideEffect: true, ProofRef: "proof-nl-1",
				}
				tc.mutate(&p)
				return nil, noLaunchErr{msg: "refused", ok: true, proof: p}
			}
			w := env.worker("worker-a", nil)
			c, err := w.ClaimNext(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Launch(t.Context(), c); err == nil {
				t.Fatalf("Launch succeeded with invalid proof (%s)", tc.name)
			}
			j := env.store.job(testJobID)
			if j.State != job.Running || j.Control != job.ControlStopFailed {
				t.Fatalf("job = %s/%s, want running/stop_failed", j.State, j.Control)
			}
			atts := env.store.attemptList(testJobID)
			if len(atts) != 1 || atts[0].TerminationConfirmed || atts[0].State != job.AttemptLaunching {
				t.Fatalf("attempt = %+v, want launching/unconfirmed", atts)
			}
		})
	}
}

// --- Case 3: ProcessRef write fails + protective Stop absent/failing/ambiguous, then later recovery settles ---

func TestStage2A_ProcessRefWriteFailurePreservesRecoveryThenSettles(t *testing.T) {
	for _, stopMode := range []string{"stop_error", "stop_nil_without_receipt"} {
		t.Run(stopMode, func(t *testing.T) {
			env := newTestEnv(t)
			env.seedPassiveJob(testJobID, 3, job.RetryBounded)
			env.store.failUpdateRef = true

			var capturedSpec outbound.LaunchSpec
			var procStopCalls *atomic.Int32
			env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
				capturedSpec = s
				if stopMode == "stop_nil_without_receipt" {
					bp := &bareProc{ref: "inst-ref-1", done: make(chan outbound.ProcessExit, 1)}
					procStopCalls = &bp.stopCalls
					return bp, nil
				}
				fp := newFakeProofProc("inst-ref-1")
				fp.stopReceiptFn = func(context.Context) (outbound.TerminalCleanupReceipt, error) {
					return outbound.TerminalCleanupReceipt{}, errors.New("protective stop failed")
				}
				procStopCalls = &fp.stopCalls
				return fp, nil
			}

			w := env.worker("worker-a", nil)
			c, err := w.ClaimNext(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			active, err := w.Launch(t.Context(), c)
			if err == nil || active != nil {
				t.Fatalf("Launch = (%v, %v), want (nil, error)", active, err)
			}
			if procStopCalls.Load() != 1 {
				t.Fatalf("protective stop calls = %d, want 1", procStopCalls.Load())
			}
			j := env.store.job(testJobID)
			if j.State != job.Running || j.Control != job.ControlStopFailed {
				t.Fatalf("job = %s/%s, want running/stop_failed", j.State, j.Control)
			}
			atts := env.store.attemptList(testJobID)
			if len(atts) != 1 || atts[0].ProcessRef != "" || atts[0].TerminationConfirmed || atts[0].State != job.AttemptLaunching {
				t.Fatalf("attempt = %+v, want launching with empty ProcessRef and unconfirmed", atts)
			}

			// Now allow store writes, expire the lease, and let recovery settle with a valid receipt.
			env.store.failUpdateRef = false
			env.clock.Advance(time.Second)
			var sawEmptyRefOnLookup bool
			env.runner.lookupFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
				if req.ProcessRef == "" && req.AttemptID == capturedSpec.AttemptID {
					sawEmptyRefOnLookup = true
				}
				return outbound.AttemptOwnedInstance{
					JobID: req.JobID, AttemptID: req.AttemptID, ClaimEpoch: req.ClaimEpoch,
					Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
					OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
					InstanceID: "inst-ref-1", InstanceBindingRef: "bind-1",
				}, nil
			}
			env.runner.reconcileFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
				if req.ProcessRef != "inst-ref-1" || req.AttemptID != capturedSpec.AttemptID || req.Worker != "worker-a" || req.ClaimEpoch != 1 {
					return outbound.TerminalCleanupReceipt{}, fmt.Errorf("unexpected recovery request: %+v", req)
				}
				return validReceiptForSpec(capturedSpec, "inst-ref-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
			}
			if err := env.worker("worker-b", nil).Reap(t.Context()); err != nil {
				t.Fatalf("Reap = %v", err)
			}
			if !sawEmptyRefOnLookup {
				t.Fatal("LookupOwnedInstance did not observe empty ProcessRef")
			}
			j = env.store.job(testJobID)
			if j.State != job.Queued || j.Control != job.ControlNone {
				t.Fatalf("after recovery job = %s/%s, want queued/none", j.State, j.Control)
			}
			atts = env.store.attemptList(testJobID)
			if len(atts) != 1 || !atts[0].TerminationConfirmed {
				t.Fatalf("after recovery attempt = %+v, want confirmed", atts)
			}
		})
	}
}

// --- Case 4: Exit code 0, timeout, missing receipt, closed Done channel, malformed/contradictory receipt, stop precedence ---

func TestStage2A_ExitProofValidationAndStopPrecedence(t *testing.T) {
	t.Run("raw_exit_zero_without_receipt_fails_closed", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		bp := &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}
		env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) { return bp, nil }
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		bp.done <- outbound.ProcessExit{Code: 0}
		if err := w.Supervise(t.Context(), a); err == nil {
			t.Fatal("Supervise succeeded on raw exit 0 without receipt")
		}
		j := env.store.job(testJobID)
		if j.State != job.Running || j.Control != job.ControlStopFailed {
			t.Fatalf("job = %s/%s, want running/stop_failed", j.State, j.Control)
		}
		atts := env.store.attemptList(testJobID)
		if atts[0].TerminationConfirmed || atts[0].State != job.AttemptRunning {
			t.Fatalf("attempt = %+v, want running/unconfirmed", atts[0])
		}
	})

	t.Run("closed_done_channel_fails_closed", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		bp := &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit)}
		env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) { return bp, nil }
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		close(bp.done)
		if err := w.Supervise(t.Context(), a); err == nil {
			t.Fatal("Supervise succeeded on closed Done channel")
		}
		j := env.store.job(testJobID)
		if j.State != job.Running || j.Control != job.ControlStopFailed {
			t.Fatalf("job = %s/%s, want running/stop_failed", j.State, j.Control)
		}
	})

	t.Run("raw_timeout_without_receipt_fails_closed", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		bp := &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}
		env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) { return bp, nil }
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		bp.done <- outbound.ProcessExit{TimedOut: true}
		if err := w.Supervise(t.Context(), a); err == nil {
			t.Fatal("Supervise succeeded on raw timeout without receipt")
		}
		if env.store.job(testJobID).State != job.Running {
			t.Fatalf("job state = %s, want running", env.store.job(testJobID).State)
		}
	})

	t.Run("malformed_or_contradictory_receipt_fails_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			exit func(s outbound.LaunchSpec) outbound.ProcessExit
		}{
			{
				name: "cleanup_not_verified",
				exit: func(s outbound.LaunchSpec) outbound.ProcessExit {
					r := validReceiptForSpec(s, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
					r.CleanupVerified = false
					return outbound.ProcessExit{Code: 0, Receipt: &r}
				},
			},
			{
				name: "wrong_instance_id",
				exit: func(s outbound.LaunchSpec) outbound.ProcessExit {
					r := validReceiptForSpec(s, "inst-OTHER", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
					return outbound.ProcessExit{Code: 0, Receipt: &r}
				},
			},
			{
				name: "nil_exit_code_in_receipt",
				exit: func(s outbound.LaunchSpec) outbound.ProcessExit {
					r := validReceiptForSpec(s, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
					r.ExitCode = nil
					return outbound.ProcessExit{Code: 0, Receipt: &r}
				},
			},
			{
				name: "contradictory_nonzero_raw_and_zero_receipt",
				exit: func(s outbound.LaunchSpec) outbound.ProcessExit {
					r := validReceiptForSpec(s, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
					return outbound.ProcessExit{Code: 2, Receipt: &r}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				var spec outbound.LaunchSpec
				fp := newFakeProofProc("inst-1")
				env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
					spec = s
					return fp, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				a, err := w.Launch(t.Context(), c)
				if err != nil {
					t.Fatal(err)
				}
				fp.done <- tc.exit(spec)
				if err := w.Supervise(t.Context(), a); err == nil {
					t.Fatalf("Supervise succeeded on %s", tc.name)
				}
				if env.store.job(testJobID).State != job.Running {
					t.Fatalf("job state = %s, want running", env.store.job(testJobID).State)
				}
			})
		}
	})

	t.Run("uses_verified_receipt_exit_code_over_raw_zero", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		// Raw ProcessExit has zero Code, but verified receipt binds ExitCode=1.
		r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 1, false)
		fp.done <- outbound.ProcessExit{Code: 0, Receipt: &r}
		if err := w.Supervise(t.Context(), a); err != nil {
			t.Fatalf("Supervise = %v", err)
		}
		// Must NOT publish Succeeded; must requeue via D-80 because verified exit code is 1.
		j := env.store.job(testJobID)
		if j.State != job.Queued {
			t.Fatalf("job state = %s, want queued (not succeeded)", j.State)
		}
		atts := env.store.attemptList(testJobID)
		if atts[0].State != job.AttemptFailed || !atts[0].TerminationConfirmed {
			t.Fatalf("attempt = %+v, want failed/confirmed", atts[0])
		}
	})

	t.Run("stop_revoke_precedence_overrides_exit_zero_receipt", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		// Concurrent stop/revoke arrives before final decision commits.
		if _, err := env.store.RequestStop(t.Context(), testJobID, "approval_revoked"); err != nil {
			t.Fatal(err)
		}
		r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
		fp.done <- outbound.ProcessExit{Code: 0, Receipt: &r}
		if err := w.Supervise(t.Context(), a); err != nil {
			t.Fatalf("Supervise = %v", err)
		}
		j := env.store.job(testJobID)
		if j.State != job.Cancelled || j.Control != job.ControlStopConfirmed {
			t.Fatalf("job = %s/%s, want cancelled/stop_confirmed", j.State, j.Control)
		}
		atts := env.store.attemptList(testJobID)
		if atts[0].State != job.AttemptCancelled || !atts[0].TerminationConfirmed {
			t.Fatalf("attempt = %+v, want cancelled/confirmed", atts[0])
		}
	})
}

// --- Case 5: Expired lease and empty ProcessRef recovery + protective stop under degraded deps ---

func TestStage2A_ExpiredLeaseEmptyProcessRefRecoveryFencing(t *testing.T) {
	t.Run("bare_runner_without_proof_capability_fails_closed", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.store.failUpdateRef = true
		env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) {
			return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		_, _ = w.Launch(t.Context(), c)
		env.store.failUpdateRef = false
		env.clock.Advance(time.Second)

		// Bare runner returns Terminate=(true, nil) with no ProofAttemptRunner.
		reaper := env.worker("worker-b", &bareRunner{terminateOK: true})
		_ = reaper.Reap(t.Context())
		j := env.store.job(testJobID)
		if j.State != job.Running || j.Control != job.ControlStopFailed {
			t.Fatalf("job = %s/%s, want running/stop_failed", j.State, j.Control)
		}
		if env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatal("bare Terminate(true, nil) confirmed termination")
		}
	})

	t.Run("wrong_backend_generation_or_stale_recovery_gen_rejected", func(t *testing.T) {
		for _, mode := range []string{"wrong_backend_gen", "changed_recovery_gen", "mismatched_worker", "missing_instance_when_launched"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				env.store.failUpdateRef = true
				var spec outbound.LaunchSpec
				env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
					spec = s
					return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				_, _ = w.Launch(t.Context(), c)
				env.store.failUpdateRef = false
				env.clock.Advance(time.Second)

				env.runner.reconcileFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
					r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false)
					switch mode {
					case "wrong_backend_gen":
						r.BackendGeneration = 2
					case "changed_recovery_gen":
						env.rec.SetGeneration(2, true)
					case "mismatched_worker":
						r.Worker = "worker-other"
					case "missing_instance_when_launched":
						r.InstanceID = ""
						r.NoLaunch = false
					}
					return r, nil
				}
				_ = env.worker("worker-b", nil).Reap(t.Context())
				j := env.store.job(testJobID)
				if j.State != job.Running {
					t.Fatalf("mode %s: job state = %s, want running", mode, j.State)
				}
				if env.store.attemptList(testJobID)[0].TerminationConfirmed {
					t.Fatalf("mode %s: attempt was falsely confirmed", mode)
				}
			})
		}
	})

	t.Run("protective_stop_succeeds_under_degraded_policy_and_audit_with_zero_starts", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		startsBefore := env.runner.startCalls
		// Degrade policy evaluator, approval uses, and audit sink.
		env.eval.err = errors.New("policy store down")
		env.uses.checkErr = errors.New("approval store down")
		env.audit.gateErr = outbound.ErrAuditDegraded
		env.audit.recErr = outbound.ErrAuditNotRecorded

		fp.stopReceiptFn = func(context.Context) (outbound.TerminalCleanupReceipt, error) {
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 143, false), nil
		}
		if _, err := env.store.RequestStop(t.Context(), testJobID, "approval_revoked"); err != nil {
			t.Fatal(err)
		}
		if err := w.Supervise(t.Context(), a); err != nil {
			t.Fatalf("Supervise under degraded deps = %v", err)
		}
		j := env.store.job(testJobID)
		if j.State != job.Cancelled || j.Control != job.ControlStopConfirmed {
			t.Fatalf("job = %s/%s, want cancelled/stop_confirmed", j.State, j.Control)
		}
		if env.runner.startCalls != startsBefore {
			t.Fatalf("unexpected Start call during protective stop: %d -> %d", startsBefore, env.runner.startCalls)
		}
	})
}

// --- Case 6: Two reconcilers or concurrent newer claim / revocation / audit gate ---

func TestStage2A_ConcurrentReconcilersAndStaleWorkerFencing(t *testing.T) {
	t.Run("protective_receipt_bars_retry_after_worker_loss", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return newFakeProofProc("inst-1"), nil
		}
		w := env.worker("worker-a", nil)
		if _, err := w.Launch(t.Context(), mustClaimFake(t, w)); err != nil {
			t.Fatal(err)
		}
		env.clock.Advance(time.Second)
		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false)
			r.RetryBlockReason = job.RetryBlockAmbiguousStart
			return r, nil
		}
		if err := env.worker("reaper-1", nil).Reap(t.Context()); err != nil {
			t.Fatal(err)
		}
		moves := env.store.moveLog()
		if j := env.store.job(testJobID); j.State != job.Failed || len(moves) != 1 || moves[0].FailureClass != job.FailureNotRetryable {
			t.Fatalf("job = %s, moves = %+v, want failed/not_retryable", j.State, moves)
		}
	})

	t.Run("two_concurrent_reconcilers_produce_at_most_one_requeue", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return newFakeProofProc("inst-1"), nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		_, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		env.clock.Advance(time.Second)

		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = env.worker("reaper-1", nil).Reap(t.Context()) }()
		go func() { defer wg.Done(); _ = env.worker("reaper-2", nil).Reap(t.Context()) }()
		wg.Wait()

		j := env.store.job(testJobID)
		if j.State != job.Queued {
			t.Fatalf("job state = %s, want queued", j.State)
		}
		if len(env.store.moveLog()) != 1 {
			t.Fatalf("move count = %d, want 1 (at most one requeue)", len(env.store.moveLog()))
		}
	})

	t.Run("stale_worker_after_lease_expiry_and_newer_claim_writes_nothing", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec1 outbound.LaunchSpec
		fp1 := newFakeProofProc("inst-1")
		fp2 := newFakeProofProc("inst-2")
		call := 0
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			call++
			if call == 1 {
				spec1 = s
				return fp1, nil
			}
			return fp2, nil
		}
		w1 := env.worker("worker-a", nil)
		c1, _ := w1.ClaimNext(t.Context())
		a1, err := w1.Launch(t.Context(), c1)
		if err != nil {
			t.Fatal(err)
		}

		// Lease expires, reaper settles epoch 1, worker-b claims epoch 2.
		env.clock.Advance(time.Second)
		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			return validReceiptForSpec(spec1, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
		}
		if err := env.worker("reaper-1", nil).Reap(t.Context()); err != nil {
			t.Fatal(err)
		}
		w2 := env.worker("worker-b", nil)
		c2, err := w2.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w2.Launch(t.Context(), c2); err != nil {
			t.Fatal(err)
		}
		movesBefore := len(env.store.moveLog())

		// Stale worker-a now receives a valid exit-0 receipt for epoch 1 and tries to finalize.
		r1 := validReceiptForSpec(spec1, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
		err = w1.onExit(t.Context(), a1, outbound.ProcessExit{Code: 0, Receipt: &r1})
		if !errors.Is(err, ErrFenced) {
			t.Fatalf("stale worker onExit = %v, want ErrFenced", err)
		}
		j := env.store.job(testJobID)
		if j.State != job.Running || j.ClaimEpoch != 2 || j.LeaseOwner != "worker-b" {
			t.Fatalf("epoch 2 job was corrupted by stale worker: %+v", j)
		}
		if len(env.store.moveLog()) != movesBefore {
			t.Fatalf("stale worker wrote a move: %+v", env.store.moveLog()[movesBefore:])
		}
	})

	t.Run("audit_gate_still_blocks_claim_and_launch", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.audit.gateErr = outbound.ErrAuditDegraded
		w := env.worker("worker-a", nil)
		if _, err := w.ClaimNext(t.Context()); !errors.Is(err, outbound.ErrAuditDegraded) {
			t.Fatalf("ClaimNext = %v, want ErrAuditDegraded", err)
		}
		env.audit.gateErr = nil
		c, err := w.ClaimNext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		env.audit.gateErr = outbound.ErrAuditDegraded
		if a, err := w.Launch(t.Context(), c); !errors.Is(err, outbound.ErrAuditDegraded) || a != nil {
			t.Fatalf("Launch = (%v, %v), want (nil, ErrAuditDegraded)", a, err)
		}
		if env.runner.startCalls != 0 {
			t.Fatalf("Start called under degraded audit gate: %d", env.runner.startCalls)
		}
	})
}

func TestStage2A_AdditionalFencingAndLifecycleProofEdgeCases(t *testing.T) {
	t.Run("valid_exit_zero_receipt_publishes_succeeded", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
		fp.done <- outbound.ProcessExit{Code: 0, Receipt: &r}
		if err := w.Supervise(t.Context(), a); err != nil {
			t.Fatalf("Supervise = %v", err)
		}
		if env.store.job(testJobID).State != job.Succeeded {
			t.Fatalf("job state = %s, want succeeded", env.store.job(testJobID).State)
		}
		atts := env.store.attemptList(testJobID)
		if atts[0].State != job.AttemptSucceeded || !atts[0].TerminationConfirmed {
			t.Fatalf("attempt = %+v, want succeeded/confirmed", atts[0])
		}
		if env.audit.count("job.succeeded") != 1 {
			t.Fatalf("job.succeeded audits = %d, want 1", env.audit.count("job.succeeded"))
		}
	})

	t.Run("protective_cleanup_exit_zero_fails_without_retry_or_timeout", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		a, err := w.Launch(t.Context(), mustClaimFake(t, w))
		if err != nil {
			t.Fatal(err)
		}
		r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
		r.RetryBlockReason = job.RetryBlockCPU
		fp.done <- outbound.ProcessExit{Code: 0, Receipt: &r}
		if err := w.Supervise(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		moves := env.store.moveLog()
		if j := env.store.job(testJobID); j.State != job.Failed || len(moves) != 1 || moves[0].FailureClass != job.FailureNotRetryable {
			t.Fatalf("job = %s, moves = %+v, want failed/not_retryable", j.State, moves)
		}
		att := env.store.attemptList(testJobID)[0]
		if att.State != job.AttemptFailed || !att.TerminationConfirmed {
			t.Fatalf("attempt = %+v, want failed/confirmed", att)
		}
		if ok, err := w.hasValidatedPriorProof(t.Context(), att); ok || err != nil {
			t.Fatalf("E3 retry proof admission = %v, %v, want refused", ok, err)
		}
	})

	t.Run("valid_timeout_receipt_is_final_no_retry", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 124, true)
		fp.done <- outbound.ProcessExit{Code: 124, TimedOut: true, Receipt: &r}
		if err := w.Supervise(t.Context(), a); err != nil {
			t.Fatalf("Supervise = %v", err)
		}
		if env.store.job(testJobID).State != job.Failed {
			t.Fatalf("job state = %s, want failed", env.store.job(testJobID).State)
		}
		if env.store.attemptList(testJobID)[0].State != job.AttemptTimedOut {
			t.Fatalf("attempt state = %s, want timed_out", env.store.attemptList(testJobID)[0].State)
		}
	})

	t.Run("stale_recovery_generation_blocks_valid_no_launch_requeue", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			// Recovery generation advances before endAttempt commits.
			env.rec.SetGeneration(2, true)
			return nil, noLaunchErr{
				msg: "pre-dispatch refusal",
				ok:  true,
				proof: outbound.AttemptNoLaunchProof{
					JobID: s.JobID, AttemptID: s.AttemptID, ClaimEpoch: s.Epoch, Worker: s.Worker,
					RecoveryGeneration: s.RecoveryGeneration, OperationDigest: s.OperationDigest,
					BackendID: "backend-1", BackendGeneration: 1, OperationID: "op-nl-1",
					NoEarlierSideEffect: true, ProofRef: "proof-nl-1",
				},
			}
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		if _, err := w.Launch(t.Context(), c); !errors.Is(err, ErrFenced) {
			t.Fatalf("Launch = %v, want ErrFenced", err)
		}
		if env.store.job(testJobID).State != job.Running || len(env.store.moveLog()) != 0 {
			t.Fatalf("stale generation wrote state=%s moves=%d", env.store.job(testJobID).State, len(env.store.moveLog()))
		}
		if env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatal("stale generation confirmed termination")
		}
	})

	t.Run("reap_concurrent_stop_cancels_instead_of_requeue", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return newFakeProofProc("inst-1"), nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		if _, err := w.Launch(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		env.clock.Advance(time.Second)
		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			// Concurrent revocation / stop arrives while reconciler is running.
			_, _ = env.store.RequestStop(t.Context(), testJobID, "approval_revoked")
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
		}
		if err := env.worker("reaper-1", nil).Reap(t.Context()); err != nil {
			t.Fatalf("Reap = %v", err)
		}
		j := env.store.job(testJobID)
		if j.State != job.Cancelled || j.Control != job.ControlStopConfirmed {
			t.Fatalf("job = %s/%s, want cancelled/stop_confirmed", j.State, j.Control)
		}
	})

	t.Run("reap_skips_when_lease_renewed_before_lock", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return newFakeProofProc("inst-1"), nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		if _, err := w.Launch(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		env.clock.Advance(time.Second)
		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			// Live worker renews lease before reconciler acquires final lock.
			_, _ = env.store.Heartbeat(t.Context(), c.Fence, env.clock.Now().Add(time.Minute))
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
		}
		if err := env.worker("reaper-1", nil).Reap(t.Context()); err != nil {
			t.Fatalf("Reap = %v", err)
		}
		if env.store.job(testJobID).State != job.Running || len(env.store.moveLog()) != 0 {
			t.Fatalf("reaper moved job after lease renewal: state=%s moves=%d", env.store.job(testJobID).State, len(env.store.moveLog()))
		}
		if env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatal("reaper confirmed termination after lease renewal")
		}
	})

	t.Run("shutdown_requires_validated_receipt", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		bp := &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}
		env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) { return bp, nil }
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := w.Supervise(ctx, a); err == nil {
			t.Fatal("Supervise shutdown succeeded without receipt")
		}
		if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatalf("shutdown without receipt altered job/attempt: %+v %+v", env.store.job(testJobID), env.store.attemptList(testJobID))
		}
	})
}

// --- Review2 RED tests for 2A-01, 2A-02, 2A-03, 2A-04 ---

func (s *fakeJobStore) RecordAttemptAuthority(_ context.Context, auth outbound.AttemptAuthorityRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failAuthorityWrite {
		return errors.New("injected authority write failure")
	}
	if s.failInstanceBindingWrite && auth.InstanceID != "" {
		return errors.New("injected instance-binding authority write failure")
	}
	if s.authorities == nil {
		s.authorities = map[string]outbound.AttemptAuthorityRecord{}
	}
	s.authorities[auth.AttemptID] = auth
	return nil
}

func (s *fakeJobStore) AttemptAuthority(_ context.Context, attemptID string) (outbound.AttemptAuthorityRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, ok := s.authorities[attemptID]
	return auth, ok, nil
}

func (s *fakeJobStore) RecordAttemptProof(_ context.Context, receipt outbound.TerminalCleanupReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failProofWrite {
		return errors.New("injected proof write failure")
	}
	if s.proofs == nil {
		s.proofs = map[string]outbound.TerminalCleanupReceipt{}
	}
	s.proofs[receipt.AttemptID] = receipt
	return nil
}

func (s *fakeJobStore) AttemptProof(_ context.Context, attemptID string) (outbound.TerminalCleanupReceipt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.proofs[attemptID]
	return r, ok, nil
}

// legacyOnlyStore wraps fakeJobStore without implementing outbound.AttemptProofStore.
type legacyOnlyStore struct {
	inner *fakeJobStore
}

func (l *legacyOnlyStore) LockNextQueued(ctx context.Context, now time.Time) (outbound.JobRecord, error) {
	return l.inner.LockNextQueued(ctx, now)
}
func (l *legacyOnlyStore) Lock(ctx context.Context, id string) (outbound.JobRecord, error) {
	return l.inner.Lock(ctx, id)
}
func (l *legacyOnlyStore) Claim(ctx context.Context, c outbound.ClaimJob) error {
	return l.inner.Claim(ctx, c)
}
func (l *legacyOnlyStore) Move(ctx context.Context, m outbound.MoveJob) error {
	return l.inner.Move(ctx, m)
}
func (l *legacyOnlyStore) Cancel(ctx context.Context, c outbound.CancelJob) error {
	return l.inner.Cancel(ctx, c)
}
func (l *legacyOnlyStore) Heartbeat(ctx context.Context, f outbound.Fence, until time.Time) (job.Control, error) {
	return l.inner.Heartbeat(ctx, f, until)
}
func (l *legacyOnlyStore) Control(ctx context.Context, f outbound.Fence) (job.Control, error) {
	return l.inner.Control(ctx, f)
}
func (l *legacyOnlyStore) SetControl(ctx context.Context, f outbound.Fence, c job.Control) error {
	return l.inner.SetControl(ctx, f, c)
}
func (l *legacyOnlyStore) RequestStop(ctx context.Context, jobID, reason string) (bool, error) {
	return l.inner.RequestStop(ctx, jobID, reason)
}
func (l *legacyOnlyStore) ExpiredLeases(ctx context.Context, now time.Time, limit int) ([]outbound.JobRecord, error) {
	return l.inner.ExpiredLeases(ctx, now, limit)
}
func (l *legacyOnlyStore) StopRequestedWaiting(ctx context.Context, limit int) ([]outbound.JobRecord, error) {
	return l.inner.StopRequestedWaiting(ctx, limit)
}
func (l *legacyOnlyStore) RunningCount(ctx context.Context, approvalID string) (int, error) {
	return l.inner.RunningCount(ctx, approvalID)
}
func (l *legacyOnlyStore) AddAttempt(ctx context.Context, a outbound.NewAttempt) (outbound.Attempt, error) {
	return l.inner.AddAttempt(ctx, a)
}
func (l *legacyOnlyStore) UpdateAttempt(ctx context.Context, u outbound.AttemptUpdate) error {
	return l.inner.UpdateAttempt(ctx, u)
}
func (l *legacyOnlyStore) Attempts(ctx context.Context, jobID string) ([]outbound.Attempt, error) {
	return l.inner.Attempts(ctx, jobID)
}

func TestStage2A_Review2_2A01_IndependentRecoveryAuthorityAndRotation(t *testing.T) {
	t.Run("backend_rotation_before_reap_blocks_replacement_receipt_with_zero_reconcile_calls", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.store.failUpdateRef = true
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		_, _ = w.Launch(t.Context(), c)
		env.store.failUpdateRef = false
		env.clock.Advance(time.Second)

		// Backend rotates BEFORE reconciliation, and replacement backend would
		// produce a receipt matching its OWN new generation (2).
		env.runner.mu.Lock()
		env.runner.backend = outbound.BackendIdentity{ID: "backend-1", Generation: 2}
		env.runner.mu.Unlock()
		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 2}, 137, false), nil
		}

		_ = env.worker("reaper-1", nil).Reap(t.Context())
		if env.runner.reconcileCalls != 0 {
			t.Fatalf("reconcileCalls = %d, want 0 when backend rotated away from recorded authority", env.runner.reconcileCalls)
		}
		if env.store.job(testJobID).State != job.Running || len(env.store.moveLog()) != 0 {
			t.Fatalf("rotated backend settled job: state=%s moves=%d", env.store.job(testJobID).State, len(env.store.moveLog()))
		}
		if env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatal("rotated backend confirmed termination")
		}
	})

	t.Run("recovery_generation_rotation_before_reap_rejects_receipt_matching_new_gen", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.store.failUpdateRef = true
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		_, _ = w.Launch(t.Context(), c)
		env.store.failUpdateRef = false
		env.clock.Advance(time.Second)

		// Recovery generation rotates to 2 BEFORE reap; receipt matches caller's gen 2.
		env.rec.SetGeneration(2, true)
		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false)
			r.RecoveryGeneration = 2
			return r, nil
		}

		_ = env.worker("reaper-1", nil).Reap(t.Context())
		if env.runner.reconcileCalls != 0 {
			t.Fatalf("reconcileCalls = %d, want 0 when recovery generation rotated", env.runner.reconcileCalls)
		}
		if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatalf("stale recovery gen settled job: %+v %+v", env.store.job(testJobID), env.store.attemptList(testJobID))
		}
	})

	t.Run("reap_rejects_wrong_or_missing_digest_unbound_instance_and_unproved_no_launch", func(t *testing.T) {
		for _, mode := range []string{"wrong_digest", "zero_digest", "unbound_instance", "no_launch_without_prior_proof"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				env.store.failUpdateRef = true
				var spec outbound.LaunchSpec
				env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
					spec = s
					return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				_, _ = w.Launch(t.Context(), c)
				env.store.failUpdateRef = false
				env.clock.Advance(time.Second)

				env.runner.reconcileFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
					if req.OperationDigest != spec.OperationDigest || req.BackendID != "backend-1" || req.BackendGeneration != 1 {
						t.Errorf("recovery request missing recorded authority: %+v", req)
					}
					r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false)
					switch mode {
					case "wrong_digest":
						r.OperationDigest[0] ^= 0xff
					case "zero_digest":
						r.OperationDigest = [32]byte{}
					case "unbound_instance":
						r.InstanceBindingRef = ""
					case "no_launch_without_prior_proof":
						r.NoLaunch = true
						r.InstanceID = ""
						r.InstanceBindingRef = ""
						r.EvidenceRef = ""
						r.NoEarlierSideEffect = false
					}
					return r, nil
				}
				_ = env.worker("reaper-1", nil).Reap(t.Context())
				if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed {
					t.Fatalf("mode %s settled job/attempt", mode)
				}
			})
		}
	})

	t.Run("store_without_attempt_proof_capability_fails_closed_on_reap", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return newFakeProofProc("inst-1"), nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		if _, err := w.Launch(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		env.clock.Advance(time.Second)

		// Reaper wired with legacyOnlyStore (no AttemptProofStore).
		legacy := &legacyOnlyStore{inner: env.store}
		timing := job.Timing{
			LeaseTTL: 300 * time.Millisecond, Heartbeat: 40 * time.Millisecond, ControlPoll: 10 * time.Millisecond,
			Reap: 20 * time.Millisecond, StopTimeout: 200 * time.Millisecond, Watermark: time.Second,
		}
		reaper, err := New(Deps{
			Store: legacy, Uses: env.uses, Tx: env.store, Evaluator: env.eval, Runner: env.runner,
			Alerts: env.alerts, Audit: env.audit, Recovery: env.rec, Timing: timing, WorkerID: "reaper-legacy",
			ClaimPoll: 10 * time.Millisecond, NewID: env.nextID, Now: env.clock.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
		}
		_ = reaper.Reap(t.Context())
		if env.runner.reconcileCalls != 0 {
			t.Fatalf("reconcileCalls = %d, want 0 without AttemptProofStore", env.runner.reconcileCalls)
		}
		if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatal("legacy store without AttemptProofStore confirmed/settled attempt")
		}
	})
}

func TestStage2A_Review2_2A02_StaleAttemptAuthorityAndLegacyBoolean(t *testing.T) {
	t.Run("attempt_appearing_before_locked_read_blocks_stale_reap_requeue", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		env.clock.Advance(time.Second)

		// No attempt exists during initial read; an attempt appears right before Lock in settleLost.
		injected := false
		env.store.onLock = func(jobID string) {
			if !injected && jobID == testJobID {
				injected = true
				env.store.mu.Lock()
				env.store.attempts[testJobID] = append(env.store.attempts[testJobID], outbound.Attempt{
					ID: testUUID(777), JobID: testJobID, Worker: c.Fence.Worker, No: 1,
					ClaimEpoch: c.Fence.Epoch, State: job.AttemptLaunching,
				})
				j := env.store.jobs[testJobID]
				j.Attempts = 1
				env.store.jobs[testJobID] = j
				env.store.mu.Unlock()
			}
		}

		_ = env.worker("reaper-1", nil).Reap(t.Context())
		if env.store.job(testJobID).State != job.Running || len(env.store.moveLog()) != 0 {
			t.Fatalf("reaper requeued from stale absence: state=%s moves=%d", env.store.job(testJobID).State, len(env.store.moveLog()))
		}
	})

	t.Run("changed_process_ref_before_locked_read_blocks_stale_reap_confirm", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.store.failUpdateRef = true
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		_, _ = w.Launch(t.Context(), c)
		env.store.failUpdateRef = false
		env.clock.Advance(time.Second)

		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			// ProcessRef changes on the attempt row under the same job fence before Lock.
			env.store.mu.Lock()
			env.store.attempts[testJobID][0].ProcessRef = "inst-2-changed"
			env.store.mu.Unlock()
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
		}
		_ = env.worker("reaper-1", nil).Reap(t.Context())
		if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatalf("changed ProcessRef still settled: state=%s att=%+v", env.store.job(testJobID).State, env.store.attemptList(testJobID)[0])
		}
	})

	t.Run("legacy_confirmed_boolean_without_proof_blocks_reap_and_E3_admission", func(t *testing.T) {
		// 1) Reap with legacy TerminationConfirmed=true and NO durable proof.
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		env.store.mu.Lock()
		env.store.attempts[testJobID] = []outbound.Attempt{{
			ID: testUUID(888), JobID: testJobID, Worker: c.Fence.Worker, No: 1,
			ClaimEpoch: c.Fence.Epoch, State: job.AttemptLost, TerminationConfirmed: true,
		}}
		j := env.store.jobs[testJobID]
		j.Attempts = 1
		env.store.jobs[testJobID] = j
		env.store.mu.Unlock()
		env.clock.Advance(time.Second)

		_ = env.worker("reaper-1", nil).Reap(t.Context())
		if env.store.job(testJobID).State != job.Running || len(env.store.moveLog()) != 0 {
			t.Fatalf("legacy boolean alone settled reap: state=%s moves=%d", env.store.job(testJobID).State, len(env.store.moveLog()))
		}

		// 2) E3 retry admission with legacy TerminationConfirmed=true and NO durable proof.
		env2 := newTestEnv(t)
		env2.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env2.store.mu.Lock()
		env2.store.attempts[testJobID] = []outbound.Attempt{{
			ID: testUUID(889), JobID: testJobID, Worker: "worker-old", No: 1,
			ClaimEpoch: 1, State: job.AttemptFailed, TerminationConfirmed: true,
		}}
		j2 := env2.store.jobs[testJobID]
		j2.Attempts = 1
		env2.store.jobs[testJobID] = j2
		env2.store.mu.Unlock()

		w2 := env2.worker("worker-b", nil)
		c2 := mustClaimFake(t, w2)
		active, err := w2.Launch(t.Context(), c2)
		if err != nil || active != nil {
			t.Fatalf("E3 admitted legacy confirmed attempt without proof: active=%v err=%v", active, err)
		}
		if env2.store.job(testJobID).State != job.Failed {
			t.Fatalf("E3 denied job state = %s, want failed", env2.store.job(testJobID).State)
		}
		if env2.runner.startCalls != 0 {
			t.Fatalf("startCalls = %d, want 0", env2.runner.startCalls)
		}
	})

	t.Run("live_endAttempt_rejects_changed_process_ref_under_same_job_fence", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		// Mutate recorded ProcessRef under same job fence before endAttempt locks.
		env.store.mu.Lock()
		env.store.attempts[testJobID][0].ProcessRef = "inst-different"
		env.store.mu.Unlock()

		r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
		if err := w.onExit(t.Context(), a, outbound.ProcessExit{Code: 0, Receipt: &r}); !errors.Is(err, ErrFenced) {
			t.Fatalf("onExit with mutated ProcessRef = %v, want ErrFenced", err)
		}
		if env.store.job(testJobID).State != job.Running || len(env.store.moveLog()) != 0 {
			t.Fatalf("mutated ProcessRef still finalized: state=%s moves=%d", env.store.job(testJobID).State, len(env.store.moveLog()))
		}
	})
}

func TestStage2A_Review2_2A03_StaleClaimCannotReachStart(t *testing.T) {
	t.Run("lease_expiry_or_generation_change_during_preflight_blocks_start", func(t *testing.T) {
		for _, mode := range []string{"lease_expired_in_preflight", "gen_rotated_in_preflight"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				env.runner.preflightFn = func(_ context.Context, _ outbound.LaunchSpec) error {
					if mode == "lease_expired_in_preflight" {
						env.clock.Advance(time.Second)
					} else {
						env.rec.SetGeneration(2, true)
					}
					return nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				active, err := w.Launch(t.Context(), c)
				if !errors.Is(err, ErrFenced) || active != nil {
					t.Fatalf("mode %s: Launch = (%v, %v), want (nil, ErrFenced)", mode, active, err)
				}
				if env.runner.startCalls != 0 {
					t.Fatalf("mode %s: startCalls = %d, want 0", mode, env.runner.startCalls)
				}
				if env.store.job(testJobID).Attempts != 0 {
					t.Fatalf("mode %s: attempts = %d, want 0", mode, env.store.job(testJobID).Attempts)
				}
			})
		}
	})

	t.Run("stale_or_cancelled_after_intent_commit_withholds_start_with_zero_calls", func(t *testing.T) {
		for _, mode := range []string{"lease_expired_after_intent", "gen_rotated_after_intent", "stop_requested_after_intent"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				env.store.onAddAttempt = func() {
					switch mode {
					case "lease_expired_after_intent":
						env.clock.Advance(time.Second)
					case "gen_rotated_after_intent":
						env.rec.SetGeneration(2, true)
					case "stop_requested_after_intent":
						_, _ = env.store.RequestStop(t.Context(), testJobID, "approval_revoked")
					}
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				active, err := w.Launch(t.Context(), c)
				if err == nil || active != nil {
					t.Fatalf("mode %s: Launch = (%v, %v), want (nil, error)", mode, active, err)
				}
				if env.runner.startCalls != 0 {
					t.Fatalf("mode %s: startCalls = %d, want 0", mode, env.runner.startCalls)
				}
				// D-55 attempt stays counted, audit preserved, and no false confirmation/requeue.
				if env.store.job(testJobID).Attempts != 1 || env.audit.count("job.launched") != 1 {
					t.Fatalf("mode %s: attempts=%d launched_audits=%d, want 1/1", mode, env.store.job(testJobID).Attempts, env.audit.count("job.launched"))
				}
				if env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
					t.Fatalf("mode %s: local withhold falsely confirmed or moved job", mode)
				}
			})
		}
	})
}

func TestStage2A_Review2_2A04_SanitizedBoundedDiagnostics(t *testing.T) {
	const canary = "SECRET_CANARY_TOKEN_998877"

	t.Run("ambiguous_start_error_does_not_leak_canary", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) {
			return nil, errors.New("runner internal failure: " + canary)
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		_, err := w.Launch(t.Context(), c)
		if err == nil {
			t.Fatal("expected error")
		}
		if containsString(err.Error(), canary) {
			t.Fatalf("returned error leaked canary: %v", err)
		}
		for _, ev := range env.audit.events {
			if containsString(ev.Reason(), canary) || containsString(fmt.Sprintf("%+v", ev), canary) {
				t.Fatalf("audit leaked canary: %+v", ev)
			}
		}
		for _, al := range env.alerts.alerts {
			if containsString(fmt.Sprint(al.detail), canary) {
				t.Fatalf("alert leaked canary: %+v", al)
			}
		}
		if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatal("ambiguous start confirmed or moved job")
		}
	})

	t.Run("no_launch_proof_error_class_canary_is_bounded", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			return nil, noLaunchErr{
				msg: "refused: " + canary,
				ok:  true,
				proof: outbound.AttemptNoLaunchProof{
					JobID: s.JobID, AttemptID: s.AttemptID, ClaimEpoch: s.Epoch, Worker: s.Worker,
					RecoveryGeneration: s.RecoveryGeneration, OperationDigest: s.OperationDigest,
					BackendID: "backend-1", BackendGeneration: 1, OperationID: "op-nl-1",
					NoEarlierSideEffect: true, ProofRef: "proof-nl-1",
					ErrorClass: "evil_" + canary,
				},
			}
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		if _, err := w.Launch(t.Context(), c); err != nil {
			t.Fatalf("Launch = %v", err)
		}
		for _, u := range env.store.updates {
			if containsString(u.ErrorClass, canary) {
				t.Fatalf("UpdateAttempt persisted canary ErrorClass: %q", u.ErrorClass)
			}
		}
	})
}

func containsString(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// --- Review3 RED tests for R2-01, R2-02, R2-03 ---

func (e *testEnv) legacyWorker(id string) *Worker {
	e.t.Helper()
	legacy := &legacyOnlyStore{inner: e.store}
	timing := job.Timing{
		LeaseTTL: 300 * time.Millisecond, Heartbeat: 40 * time.Millisecond, ControlPoll: 10 * time.Millisecond,
		Reap: 20 * time.Millisecond, StopTimeout: 200 * time.Millisecond, Watermark: time.Second,
	}
	w, err := New(Deps{
		Store: legacy, Uses: e.uses, Tx: e.store, Evaluator: e.eval, Runner: e.runner,
		Alerts: e.alerts, Audit: e.audit, Recovery: e.rec, Timing: timing, WorkerID: id,
		ClaimPoll: 10 * time.Millisecond, NewID: e.nextID, Now: e.clock.Now,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return w
}

func TestStage2A_Review3_R201_ProofStoreRequiredForDispatchAndFinalization(t *testing.T) {
	t.Run("missing_proof_store_blocks_dispatch_with_zero_starts_and_zero_attempts", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) {
			return newFakeProofProc("inst-1"), nil
		}
		w := env.legacyWorker("worker-a")
		c := mustClaimFake(t, w)
		active, err := w.Launch(t.Context(), c)
		if active != nil {
			t.Fatalf("Launch with missing AttemptProofStore returned active=%v, err=%v", active, err)
		}
		if env.runner.startCalls != 0 {
			t.Fatalf("startCalls = %d, want 0 without AttemptProofStore", env.runner.startCalls)
		}
		if len(env.store.attemptList(testJobID)) != 0 {
			t.Fatalf("attempts created without AttemptProofStore: %+v", env.store.attemptList(testJobID))
		}
	})

	t.Run("authority_write_failure_rolls_back_attempt_and_blocks_start", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.store.failAuthorityWrite = true
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		active, err := w.Launch(t.Context(), c)
		if err == nil || active != nil {
			t.Fatalf("Launch = (%v, %v), want (nil, error)", active, err)
		}
		if env.runner.startCalls != 0 {
			t.Fatalf("startCalls = %d, want 0 when authority write fails", env.runner.startCalls)
		}
		if len(env.store.attemptList(testJobID)) != 0 {
			t.Fatalf("attempt persisted despite authority write failure: %+v", env.store.attemptList(testJobID))
		}
	})

	t.Run("missing_proof_store_on_live_finalization_blocks_confirm_and_move", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		wFull := env.worker("worker-a", nil)
		c := mustClaimFake(t, wFull)
		a, err := wFull.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		movesBefore := len(env.store.moveLog())

		// Finalize through a worker whose store lacks AttemptProofStore.
		wLegacy := env.legacyWorker("worker-a")
		r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
		if err := wLegacy.onExit(t.Context(), a, outbound.ProcessExit{Code: 0, Receipt: &r}); err == nil {
			t.Fatal("onExit succeeded without AttemptProofStore")
		}
		if env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != movesBefore {
			t.Fatalf("missing AttemptProofStore confirmed or moved job: att=%+v moves=%d", env.store.attemptList(testJobID)[0], len(env.store.moveLog()))
		}
	})

	t.Run("receipt_write_failure_blocks_confirm_and_move_then_full_store_settles_once", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		env.store.failProofWrite = true
		r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
		if err := w.onExit(t.Context(), a, outbound.ProcessExit{Code: 0, Receipt: &r}); err == nil {
			t.Fatal("onExit succeeded despite RecordAttemptProof failure")
		}
		if env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
			t.Fatalf("failed proof write confirmed or moved job: att=%+v moves=%d", env.store.attemptList(testJobID)[0], len(env.store.moveLog()))
		}

		// Restore proof write and verify current proof settles exactly once.
		env.store.failProofWrite = false
		if err := w.onExit(t.Context(), a, outbound.ProcessExit{Code: 0, Receipt: &r}); err != nil {
			t.Fatalf("onExit with working proof store = %v", err)
		}
		if env.store.job(testJobID).State != job.Succeeded || len(env.store.moveLog()) != 1 {
			t.Fatalf("job=%s moves=%d, want succeeded and 1 move", env.store.job(testJobID).State, len(env.store.moveLog()))
		}
	})
}

func TestStage2A_Review3_R202_LiveReloadedAuthorityAndScopedInstanceBinding(t *testing.T) {
	t.Run("live_finalization_reloads_authority_and_rejects_substituted_digest_or_backend_gen", func(t *testing.T) {
		for _, mode := range []string{"substituted_digest", "substituted_backend_gen"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				var spec outbound.LaunchSpec
				fp := newFakeProofProc("inst-1")
				env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
					spec = s
					return fp, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				a, err := w.Launch(t.Context(), c)
				if err != nil {
					t.Fatal(err)
				}
				// Mutate ONLY the independent AttemptAuthorityRecord while keeping ProcessRef and job fence unchanged.
				env.store.mu.Lock()
				rec := env.store.authorities[a.Attempt.ID]
				if mode == "substituted_digest" {
					rec.OperationDigest[0] ^= 0xff
				} else {
					rec.BackendGeneration = 99
				}
				env.store.authorities[a.Attempt.ID] = rec
				env.store.mu.Unlock()

				r := validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 0, false)
				if err := w.onExit(t.Context(), a, outbound.ProcessExit{Code: 0, Receipt: &r}); err == nil {
					t.Fatalf("mode %s: onExit succeeded despite substituted recorded authority", mode)
				}
				if env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
					t.Fatalf("mode %s: confirmed or moved job with substituted recorded authority", mode)
				}
			})
		}
	})

	t.Run("post_start_instance_binding_write_failure_preserves_unresolved_and_guards_stop", func(t *testing.T) {
		for _, owned := range []bool{true, false} {
			name := "positively_owned_instance_stops"
			if !owned {
				name = "unowned_instance_skips_stop"
			}
			t.Run(name, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				env.store.failInstanceBindingWrite = true
				fp := newFakeProofProc("inst-1")
				env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) {
					return fp, nil
				}
				env.runner.lookupFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
					if !owned {
						return outbound.AttemptOwnedInstance{
							JobID: req.JobID, AttemptID: "other-attempt", ClaimEpoch: req.ClaimEpoch,
							Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
							OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
							InstanceID: "inst-foreign", InstanceBindingRef: "bind-foreign",
						}, nil
					}
					return outbound.AttemptOwnedInstance{
						JobID: req.JobID, AttemptID: req.AttemptID, ClaimEpoch: req.ClaimEpoch,
						Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
						OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
						InstanceID: "inst-1", InstanceBindingRef: "bind-1",
					}, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				active, err := w.Launch(t.Context(), c)
				if err == nil || active != nil {
					t.Fatalf("Launch = (%v, %v), want (nil, error)", active, err)
				}
				wantStops := int32(0)
				if owned {
					wantStops = 1
				}
				if fp.stopCalls.Load() != wantStops {
					t.Fatalf("stopCalls = %d, want %d", fp.stopCalls.Load(), wantStops)
				}
				if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
					t.Fatalf("instance-binding write failure confirmed or moved job")
				}
			})
		}
	})

	t.Run("empty_process_ref_recovery_rejects_unrelated_instance_with_populated_binding_ref", func(t *testing.T) {
		for _, mode := range []string{"lookup_returns_unrelated_attempt", "receipt_substitutes_unrelated_instance"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				env.store.failUpdateRef = true
				var spec outbound.LaunchSpec
				env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
					spec = s
					return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				_, _ = w.Launch(t.Context(), c)
				env.store.failUpdateRef = false
				env.clock.Advance(time.Second)

				env.runner.lookupFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
					if mode == "lookup_returns_unrelated_attempt" {
						return outbound.AttemptOwnedInstance{
							JobID: req.JobID, AttemptID: "other-attempt", ClaimEpoch: req.ClaimEpoch,
							Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
							OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
							InstanceID: "inst-unrelated", InstanceBindingRef: "bind-populated-unrelated",
						}, nil
					}
					return outbound.AttemptOwnedInstance{
						JobID: req.JobID, AttemptID: req.AttemptID, ClaimEpoch: req.ClaimEpoch,
						Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
						OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
						InstanceID: "inst-1", InstanceBindingRef: "bind-1",
					}, nil
				}
				env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
					// Receipt claims an unrelated instance with a populated binding ref!
					r := validReceiptForSpec(spec, "inst-unrelated", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false)
					r.InstanceBindingRef = "bind-populated-unrelated"
					return r, nil
				}

				_ = env.worker("reaper-1", nil).Reap(t.Context())
				if mode == "lookup_returns_unrelated_attempt" && env.runner.reconcileCalls != 0 {
					t.Fatalf("reconcileCalls = %d, want 0 when lookup returned unrelated instance", env.runner.reconcileCalls)
				}
				if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
					t.Fatalf("mode %s settled unrelated instance: state=%s", mode, env.store.job(testJobID).State)
				}
			})
		}
	})
}

func TestStage2A_Review3_R203_LateContextCancellationAndClaimAuthority(t *testing.T) {
	t.Run("missing_claim_generation_refused_without_backfill_and_zero_starts", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		c.Generation = 0 // missing issued claim authority
		active, err := w.Launch(t.Context(), c)
		if !errors.Is(err, ErrFenced) || active != nil {
			t.Fatalf("Launch with zero claim generation = (%v, %v), want (nil, ErrFenced)", active, err)
		}
		if env.runner.startCalls != 0 || env.runner.preflightCalls != 0 {
			t.Fatalf("preflight=%d start=%d, want 0/0", env.runner.preflightCalls, env.runner.startCalls)
		}
	})

	t.Run("context_cancelled_inside_final_pre_dispatch_lock_blocks_start", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		lockCount := 0
		env.store.onLock = func(jobID string) {
			if jobID == testJobID {
				lockCount++
				// Lock #1 is AddAttempt tx; Lock #2 is final pre-dispatch fence check.
				if lockCount == 2 {
					cancel()
				}
			}
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		active, err := w.Launch(ctx, c)
		if err == nil || active != nil {
			t.Fatalf("Launch = (%v, %v), want (nil, error)", active, err)
		}
		if env.runner.startCalls != 0 {
			t.Fatalf("startCalls = %d, want 0 when ctx cancelled during final lock", env.runner.startCalls)
		}
		if env.store.job(testJobID).Attempts != 1 || env.audit.count("job.launched") != 1 {
			t.Fatalf("attempts=%d launched=%d, want 1/1", env.store.job(testJobID).Attempts, env.audit.count("job.launched"))
		}
		if env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
			t.Fatal("cancelled pre-dispatch falsely confirmed or moved job")
		}
	})

	t.Run("context_cancelled_after_final_pre_dispatch_tx_before_start_blocks_start", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)

		lockCount := 0
		env.store.onLock = func(jobID string) {
			if jobID == testJobID {
				lockCount++
				if lockCount == 2 {
					// Arm post-tx cancellation: fires on the clock check after Lock #2 tx closes!
					env.clock.mu.Lock()
					callsAfterSecondLock := 0
					env.clock.onNow = func() {
						callsAfterSecondLock++
						// Call 1 is inside Lock #2's checkLiveFence; Call 2 is after Lock #2 tx returns!
						if callsAfterSecondLock >= 2 {
							cancel()
						}
					}
					env.clock.mu.Unlock()
				}
			}
		}

		active, err := w.Launch(ctx, c)
		env.clock.mu.Lock()
		env.clock.onNow = nil
		env.clock.mu.Unlock()
		if err == nil || active != nil {
			t.Fatalf("Launch = (%v, %v), want (nil, error)", active, err)
		}
		if env.runner.startCalls != 0 {
			t.Fatalf("startCalls = %d, want 0 when ctx cancelled after pre-dispatch tx", env.runner.startCalls)
		}
		if env.store.job(testJobID).Attempts != 1 || env.audit.count("job.launched") != 1 {
			t.Fatalf("attempts=%d launched=%d, want 1/1", env.store.job(testJobID).Attempts, env.audit.count("job.launched"))
		}
		if env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
			t.Fatal("post-tx cancelled pre-dispatch falsely confirmed or moved job")
		}
	})
}

// --- Review4 RED tests for R3-01, R3-02, R3-03 ---

func TestStage2A_Review4_R301_NormalStartAndAbandonRequirePositiveOwnership(t *testing.T) {
	t.Run("successful_start_with_unproved_or_mismatched_ref_not_adopted_and_zero_foreign_stops", func(t *testing.T) {
		for _, mode := range []string{"lookup_error", "mismatched_attempt", "mismatched_instance"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				fp := newFakeProofProc("inst-claimed-1")
				env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) {
					return fp, nil
				}
				env.runner.lookupFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
					switch mode {
					case "lookup_error":
						return outbound.AttemptOwnedInstance{}, errors.New("not found")
					case "mismatched_attempt":
						return outbound.AttemptOwnedInstance{
							JobID: req.JobID, AttemptID: "other-attempt", ClaimEpoch: req.ClaimEpoch,
							Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
							OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
							InstanceID: "inst-claimed-1", InstanceBindingRef: "bind-foreign",
						}, nil
					default:
						return outbound.AttemptOwnedInstance{
							JobID: req.JobID, AttemptID: req.AttemptID, ClaimEpoch: req.ClaimEpoch,
							Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
							OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
							InstanceID: "inst-different-2", InstanceBindingRef: "bind-2",
						}, nil
					}
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				active, err := w.Launch(t.Context(), c)
				if err == nil || active != nil {
					t.Fatalf("mode %s: Launch adopted unproved instance: active=%v err=%v", mode, active, err)
				}
				if fp.stopCalls.Load() != 0 {
					t.Fatalf("mode %s: stopCalls = %d, want 0 on unproved instance", mode, fp.stopCalls.Load())
				}
				atts := env.store.attemptList(testJobID)
				if len(atts) != 1 || atts[0].State != job.AttemptLaunching || atts[0].ProcessRef != "" || atts[0].TerminationConfirmed {
					t.Fatalf("mode %s: attempt = %+v, want launching/empty-ref/unconfirmed", mode, atts)
				}
				authRec, found, _ := env.store.AttemptAuthority(t.Context(), atts[0].ID)
				if !found || authRec.InstanceID != "" {
					t.Fatalf("mode %s: authority record adopted unproved instance: %+v", mode, authRec)
				}
				if len(env.store.moveLog()) != 0 {
					t.Fatalf("mode %s: unexpected moves: %+v", mode, env.store.moveLog())
				}
			})
		}
	})

	t.Run("abandon_with_stale_backend_or_unproved_ownership_makes_zero_stop_calls", func(t *testing.T) {
		for _, mode := range []string{"rotated_backend", "unproved_ownership"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				fp := newFakeProofProc("inst-1")
				env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) {
					return fp, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				a, err := w.Launch(t.Context(), c)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "rotated_backend" {
					env.runner.mu.Lock()
					env.runner.backend.Generation = 2
					env.runner.mu.Unlock()
				} else {
					env.runner.lookupFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
						return outbound.AttemptOwnedInstance{}, errors.New("ownership lost")
					}
				}
				if err := w.abandon(t.Context(), a); !errors.Is(err, ErrFenced) {
					t.Fatalf("mode %s: abandon = %v, want ErrFenced", mode, err)
				}
				if fp.stopCalls.Load() != 0 {
					t.Fatalf("mode %s: abandon called Stop %d times without proved ownership, want 0", mode, fp.stopCalls.Load())
				}
			})
		}
	})

	t.Run("abandon_with_positively_owned_instance_stops_under_degraded_policy_and_writes_nothing", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		fp := newFakeProofProc("inst-1")
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return fp, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		a, err := w.Launch(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		// Degrade policy and audit; positive ownership still allows protective stop on abandon.
		env.eval.err = errors.New("policy down")
		env.audit.gateErr = outbound.ErrAuditDegraded
		fp.stopReceiptFn = func(context.Context) (outbound.TerminalCleanupReceipt, error) {
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 143, false), nil
		}
		movesBefore := len(env.store.moveLog())
		if err := w.abandon(t.Context(), a); !errors.Is(err, ErrFenced) {
			t.Fatalf("abandon = %v, want ErrFenced", err)
		}
		if fp.stopCalls.Load() != 1 {
			t.Fatalf("stopCalls = %d, want 1 for positively owned instance", fp.stopCalls.Load())
		}
		if len(env.store.moveLog()) != movesBefore || env.store.attemptList(testJobID)[0].TerminationConfirmed {
			t.Fatal("abandon wrote confirmation or move")
		}
	})
}

func TestStage2A_Review4_R302_PostStartFenceAndPostLookupRevalidation(t *testing.T) {
	t.Run("lease_or_generation_change_during_start_blocks_bind_and_retains_recoverable_intent", func(t *testing.T) {
		for _, mode := range []string{"lease_expired_in_start", "gen_rotated_in_start"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				fp := newFakeProofProc("inst-1")
				env.runner.startFn = func(_ context.Context, _ outbound.LaunchSpec) (outbound.Process, error) {
					if mode == "lease_expired_in_start" {
						env.clock.Advance(time.Second)
					} else {
						env.rec.SetGeneration(2, true)
					}
					return fp, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				active, err := w.Launch(t.Context(), c)
				if !errors.Is(err, ErrFenced) || active != nil {
					t.Fatalf("mode %s: Launch = (%v, %v), want (nil, ErrFenced)", mode, active, err)
				}
				atts := env.store.attemptList(testJobID)
				if len(atts) != 1 || atts[0].State != job.AttemptLaunching || atts[0].ProcessRef != "" || atts[0].TerminationConfirmed {
					t.Fatalf("mode %s: stale Start wrote attempt = %+v", mode, atts)
				}
				authRec, found, _ := env.store.AttemptAuthority(t.Context(), atts[0].ID)
				if !found || authRec.InstanceID != "" {
					t.Fatalf("mode %s: stale Start wrote instance authority = %+v", mode, authRec)
				}
				if fp.stopCalls.Load() != 1 {
					t.Fatalf("mode %s: expected 1 protective stop for positively owned instance, got %d", mode, fp.stopCalls.Load())
				}
			})
		}
	})

	t.Run("generation_or_backend_change_during_reap_lookup_causes_zero_reconcile_calls", func(t *testing.T) {
		for _, mode := range []string{"gen_rotated_in_lookup", "backend_rotated_in_lookup", "lease_renewed_in_lookup"} {
			t.Run(mode, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				env.store.failUpdateRef = true
				var spec outbound.LaunchSpec
				env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
					spec = s
					return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				_, _ = w.Launch(t.Context(), c)
				env.store.failUpdateRef = false
				env.clock.Advance(time.Second)

				env.runner.lookupFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
					switch mode {
					case "gen_rotated_in_lookup":
						env.rec.SetGeneration(2, true)
					case "backend_rotated_in_lookup":
						env.runner.mu.Lock()
						env.runner.backend.Generation = 2
						env.runner.mu.Unlock()
					case "lease_renewed_in_lookup":
						_, _ = env.store.Heartbeat(t.Context(), c.Fence, env.clock.Now().Add(time.Minute))
					}
					return outbound.AttemptOwnedInstance{
						JobID: req.JobID, AttemptID: req.AttemptID, ClaimEpoch: req.ClaimEpoch,
						Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
						OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
						InstanceID: "inst-1", InstanceBindingRef: "bind-1",
					}, nil
				}
				env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
					return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
				}

				_ = env.worker("reaper-1", nil).Reap(t.Context())
				if env.runner.reconcileCalls != 0 {
					t.Fatalf("mode %s: reconcileCalls = %d, want 0 after stale change during lookup", mode, env.runner.reconcileCalls)
				}
				if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed {
					t.Fatalf("mode %s: stale reaper settled job/attempt", mode)
				}
			})
		}
	})
}

func TestStage2A_Review4_R303_UnacknowledgedIntentCommitPreservesRecoverability(t *testing.T) {
	t.Run("lost_commit_ack_after_intent_commit_does_not_release_or_start", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)

		// Arm lost commit ack on the AddAttempt intent transaction.
		env.store.onAddAttempt = func() {
			env.store.mu.Lock()
			env.store.failCommitAckOnce = true
			env.store.mu.Unlock()
		}

		active, err := w.Launch(t.Context(), c)
		if err == nil || active != nil {
			t.Fatalf("Launch = (%v, %v), want (nil, error)", active, err)
		}
		if env.runner.startCalls != 0 {
			t.Fatalf("startCalls = %d, want 0 after lost intent commit ack", env.runner.startCalls)
		}
		j := env.store.job(testJobID)
		if j.State != job.Running || j.Attempts != 1 {
			t.Fatalf("job = %s attempts=%d, want running attempts=1 (not released to queued)", j.State, j.Attempts)
		}
		atts := env.store.attemptList(testJobID)
		if len(atts) != 1 || atts[0].State != job.AttemptLaunching || atts[0].TerminationConfirmed {
			t.Fatalf("attempt = %+v, want launching/unconfirmed", atts)
		}
		if env.audit.count("job.launched") != 1 {
			t.Fatalf("job.launched audits = %d, want 1", env.audit.count("job.launched"))
		}
		if len(env.store.moveLog()) != 0 {
			t.Fatalf("unexpected moves after lost commit ack: %+v", env.store.moveLog())
		}
	})

	t.Run("lost_commit_ack_with_concurrent_stop_does_not_falsely_confirm_stop", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)

		env.store.onAddAttempt = func() {
			_, _ = env.store.RequestStop(t.Context(), testJobID, "approval_revoked")
			env.store.mu.Lock()
			env.store.failCommitAckOnce = true
			env.store.mu.Unlock()
		}

		active, err := w.Launch(t.Context(), c)
		if err == nil || active != nil {
			t.Fatalf("Launch = (%v, %v), want (nil, error)", active, err)
		}
		if env.runner.startCalls != 0 {
			t.Fatalf("startCalls = %d, want 0", env.runner.startCalls)
		}
		j := env.store.job(testJobID)
		if j.State != job.Running || j.Control == job.ControlStopConfirmed {
			t.Fatalf("job = %s/%s, must not falsely confirm stop when attempt committed", j.State, j.Control)
		}
		if env.audit.count("job.stop_confirmed") != 0 {
			t.Fatalf("job.stop_confirmed audits = %d, want 0", env.audit.count("job.stop_confirmed"))
		}
	})
}

// --- Review5 RED tests for R4-01 ---

func TestStage2A_Review5_R401_UnifiedReaperPreDispatchFence(t *testing.T) {
	for _, refMode := range []string{"empty_ref", "known_ref"} {
		for _, fault := range []string{"gen_changed_in_lock", "backend_changed_in_lock", "ctx_cancelled_in_lock"} {
			t.Run(refMode+"_"+fault, func(t *testing.T) {
				env := newTestEnv(t)
				env.seedPassiveJob(testJobID, 3, job.RetryBounded)
				if refMode == "empty_ref" {
					env.store.failUpdateRef = true
				}
				var spec outbound.LaunchSpec
				env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
					spec = s
					if refMode == "empty_ref" {
						return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
					}
					return newFakeProofProc("inst-1"), nil
				}
				w := env.worker("worker-a", nil)
				c := mustClaimFake(t, w)
				_, _ = w.Launch(t.Context(), c)
				env.store.failUpdateRef = false
				env.clock.Advance(time.Second)

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				env.runner.lookupFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
					return outbound.AttemptOwnedInstance{
						JobID: req.JobID, AttemptID: req.AttemptID, ClaimEpoch: req.ClaimEpoch,
						Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
						OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
						InstanceID: "inst-1", InstanceBindingRef: "bind-1",
					}, nil
				}
				env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
					return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
				}

				// Mutate generation, backend, or cancel ctx INSIDE the pre-dispatch reaper Lock!
				fired := false
				env.store.onLock = func(jobID string) {
					if !fired && jobID == testJobID {
						fired = true
						switch fault {
						case "gen_changed_in_lock":
							env.rec.SetGeneration(2, true)
						case "backend_changed_in_lock":
							env.runner.mu.Lock()
							env.runner.backend.Generation = 2
							env.runner.mu.Unlock()
						case "ctx_cancelled_in_lock":
							cancel()
						}
					}
				}

				_ = env.worker("reaper-1", nil).Reap(ctx)
				if env.runner.reconcileCalls != 0 {
					t.Fatalf("%s/%s: reconcileCalls = %d, want 0", refMode, fault, env.runner.reconcileCalls)
				}
				if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
					t.Fatalf("%s/%s: stale reaper confirmed or moved job", refMode, fault)
				}
			})
		}
	}

	t.Run("attempt_binding_changed_during_lookup_blocks_reconcile", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		env.store.failUpdateRef = true
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return &bareProc{ref: "inst-1", done: make(chan outbound.ProcessExit, 1)}, nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		_, _ = w.Launch(t.Context(), c)
		env.store.failUpdateRef = false
		env.clock.Advance(time.Second)

		env.runner.lookupFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.AttemptOwnedInstance, error) {
			// Mutate recorded AttemptAuthorityRecord while lookup is outstanding.
			env.store.mu.Lock()
			rec := env.store.authorities[req.AttemptID]
			rec.OperationDigest[0] ^= 0xff
			env.store.authorities[req.AttemptID] = rec
			env.store.mu.Unlock()
			return outbound.AttemptOwnedInstance{
				JobID: req.JobID, AttemptID: req.AttemptID, ClaimEpoch: req.ClaimEpoch,
				Worker: req.Worker, RecoveryGeneration: req.RecoveryGeneration,
				OperationDigest: req.OperationDigest, BackendID: req.BackendID, BackendGeneration: req.BackendGeneration,
				InstanceID: "inst-1", InstanceBindingRef: "bind-1",
			}, nil
		}
		env.runner.reconcileFn = func(_ context.Context, _ outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			return validReceiptForSpec(spec, "inst-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
		}

		_ = env.worker("reaper-1", nil).Reap(t.Context())
		if env.runner.reconcileCalls != 0 {
			t.Fatalf("reconcileCalls = %d, want 0 when recorded authority changed during lookup", env.runner.reconcileCalls)
		}
		if env.store.job(testJobID).State != job.Running || env.store.attemptList(testJobID)[0].TerminationConfirmed || len(env.store.moveLog()) != 0 {
			t.Fatal("changed attempt binding confirmed or moved job")
		}
	})

	t.Run("normally_owned_expired_known_ref_attempt_cleans_up_and_requeues_once", func(t *testing.T) {
		env := newTestEnv(t)
		env.seedPassiveJob(testJobID, 3, job.RetryBounded)
		var spec outbound.LaunchSpec
		env.runner.startFn = func(_ context.Context, s outbound.LaunchSpec) (outbound.Process, error) {
			spec = s
			return newFakeProofProc("inst-known-1"), nil
		}
		w := env.worker("worker-a", nil)
		c := mustClaimFake(t, w)
		if _, err := w.Launch(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		env.clock.Advance(time.Second)

		env.runner.reconcileFn = func(_ context.Context, req outbound.AttemptRecoveryRequest) (outbound.TerminalCleanupReceipt, error) {
			if req.ProcessRef != "inst-known-1" {
				return outbound.TerminalCleanupReceipt{}, fmt.Errorf("unexpected ref %q", req.ProcessRef)
			}
			return validReceiptForSpec(spec, "inst-known-1", outbound.BackendIdentity{ID: "backend-1", Generation: 1}, 137, false), nil
		}
		if err := env.worker("reaper-1", nil).Reap(t.Context()); err != nil {
			t.Fatalf("Reap = %v", err)
		}
		if env.runner.reconcileCalls != 1 {
			t.Fatalf("reconcileCalls = %d, want 1", env.runner.reconcileCalls)
		}
		if env.store.job(testJobID).State != job.Queued || len(env.store.moveLog()) != 1 {
			t.Fatalf("job=%s moves=%d, want queued and 1 move", env.store.job(testJobID).State, len(env.store.moveLog()))
		}
	})
}
