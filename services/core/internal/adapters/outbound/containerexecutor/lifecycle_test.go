package containerexecutor_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ce "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
)

// ---- test-only in-process fakes (never in production code) ----

type fakeStore struct {
	mu           sync.Mutex
	records      map[string]ce.AttemptRecord
	getErr       error
	getHook      func(ctx context.Context, attemptID string) error
	casHook      func(expectedVersion uint64, next ce.AttemptRecord) error
	casCtxHook   func(ctx context.Context, expectedVersion uint64, next ce.AttemptRecord) error
	readBackHook func(rec ce.AttemptRecord) ce.AttemptRecord
}

func newFakeStore() *fakeStore {
	return &fakeStore{records: map[string]ce.AttemptRecord{}}
}

func (s *fakeStore) seed(rec ce.AttemptRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[rec.Ownership.AttemptID] = rec
}

func (s *fakeStore) Get(ctx context.Context, attemptID string) (ce.AttemptRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return ce.AttemptRecord{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getHook != nil {
		if err := s.getHook(ctx, attemptID); err != nil {
			return ce.AttemptRecord{}, false, err
		}
	}
	if s.getErr != nil {
		return ce.AttemptRecord{}, false, s.getErr
	}
	rec, ok := s.records[attemptID]
	if ok && s.readBackHook != nil {
		rec = s.readBackHook(rec)
	}
	return rec, ok, nil
}

func (s *fakeStore) CompareAndSwap(ctx context.Context, expectedVersion uint64, next ce.AttemptRecord) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.casCtxHook != nil {
		if err := s.casCtxHook(ctx, expectedVersion, next); err != nil {
			return false, err
		}
	}
	if s.casHook != nil {
		if err := s.casHook(expectedVersion, next); err != nil {
			return false, err
		}
	}
	cur, exists := s.records[next.Ownership.AttemptID]
	if expectedVersion == 0 {
		if exists {
			return false, nil
		}
	} else {
		if !exists || cur.Version != expectedVersion {
			return false, nil
		}
	}
	if next.Version != expectedVersion+1 {
		return false, fmt.Errorf("invalid next version %d for expected %d", next.Version, expectedVersion)
	}
	s.records[next.Ownership.AttemptID] = next
	return true, nil
}

func (s *fakeStore) mustRecord(t *testing.T, attemptID string) ce.AttemptRecord {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[attemptID]
	if !ok {
		t.Fatalf("attempt %q not found in store", attemptID)
	}
	return rec
}

type storedEvidence struct {
	ev       ce.BoundedEvidence
	proofRef string
}

type fakeEvidenceSink struct {
	mu          sync.Mutex
	byID        map[string]storedEvidence
	retained    []ce.BoundedEvidence
	retainCalls int
	err         error
	retainHook  func(ctx context.Context, ev ce.BoundedEvidence) (ce.EvidenceReceipt, error, bool)
}

func (e *fakeEvidenceSink) Retain(ctx context.Context, ev ce.BoundedEvidence) (ce.EvidenceReceipt, error) {
	if err := ctx.Err(); err != nil {
		return ce.EvidenceReceipt{}, err
	}
	e.mu.Lock()
	e.retainCalls++
	hook := e.retainHook
	e.mu.Unlock()
	if hook != nil {
		if rcpt, err, handled := hook(ctx, ev); handled {
			return rcpt, err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.err != nil {
		return ce.EvidenceReceipt{}, e.err
	}
	if e.byID == nil {
		e.byID = map[string]storedEvidence{}
	}
	if existing, ok := e.byID[ev.EvidenceID]; ok {
		if existing.ev.ContentDigest != ev.ContentDigest || existing.ev.Ownership != ev.Ownership || existing.ev.InstanceID != ev.InstanceID {
			return ce.EvidenceReceipt{}, ce.ErrEvidenceConflict
		}
		return ce.EvidenceReceipt{
			EvidenceID:    ev.EvidenceID,
			ContentDigest: ev.ContentDigest,
			ProofRef:      existing.proofRef,
			Durable:       true,
			Replayed:      true,
		}, nil
	}
	cp := ev
	cp.Payload = append([]byte(nil), ev.Payload...)
	proofRef := fmt.Sprintf("ev-proof-%d", len(e.retained)+1)
	e.byID[ev.EvidenceID] = storedEvidence{ev: cp, proofRef: proofRef}
	e.retained = append(e.retained, cp)
	return ce.EvidenceReceipt{
		EvidenceID:    ev.EvidenceID,
		ContentDigest: ev.ContentDigest,
		ProofRef:      proofRef,
		Durable:       true,
		Replayed:      false,
	}, nil
}

type fakeRedactor struct {
	mu            sync.Mutex
	calls         int
	lastTruncated bool
	err           error
}

func (r *fakeRedactor) Redact(ctx context.Context, raw []byte, truncated bool) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	r.mu.Lock()
	r.calls++
	r.lastTruncated = truncated
	err := r.err
	r.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	const canary = "SECRET_CANARY_TOKEN_999"
	s := string(raw)
	redacted := false
	if strings.Contains(s, canary) {
		s = strings.ReplaceAll(s, canary, "[REDACTED]")
		redacted = true
	}
	if truncated {
		// A clipped tail may hold an incomplete token: drop any suffix that is a
		// proper prefix of the canary.
		for i := len(canary) - 1; i > 0; i-- {
			if strings.HasSuffix(s, canary[:i]) {
				s = s[:len(s)-i]
				redacted = true
				break
			}
		}
	}
	return []byte(s), redacted, nil
}

type removedEntry struct {
	ownership   ce.OwnershipBinding
	operationID string
}

type fakeExecutor struct {
	mu        sync.Mutex
	calls     []string
	nextSeq   int
	instances map[string]*ce.ObservedInstance
	removed   map[string]removedEntry

	onCreate  func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error)
	onStart   func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error)
	onInspect func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error)
	onStop    func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error)
	onWait    func(ctx context.Context, req ce.WaitRequest) (ce.WaitResult, error)
	onRemove  func(ctx context.Context, req ce.RemoveRequest) (ce.RemoveResult, error)

	waitOutput     []byte
	exitCode       int
	lastWaitMaxOut int64
}

func newFakeExecutor() *fakeExecutor {
	return &fakeExecutor{
		instances:  map[string]*ce.ObservedInstance{},
		removed:    map[string]removedEntry{},
		waitOutput: []byte("inert-fixture-ok\n"),
	}
}

func (f *fakeExecutor) count(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == op {
			n++
		}
	}
	return n
}

func (f *fakeExecutor) callLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeExecutor) createLocal(req ce.CreateRequest) ce.CreateResult {
	f.nextSeq++
	id := fmt.Sprintf("ctr-%d", f.nextSeq)
	f.instances[id] = &ce.ObservedInstance{
		InstanceID:      id,
		Ownership:       req.Ownership,
		OwnershipProved: true,
		State:           ce.StateCreated,
		Policy:          observedFromPolicy(req.Policy, req.Ownership.OperationDigest),
		Settlement: &ce.SettlementProof{
			Confirmed:   true,
			OperationID: req.OperationID,
			Intent:      ce.IntentCreate,
			Ownership:   req.Ownership,
			InstanceID:  id,
		},
	}
	return ce.CreateResult{InstanceID: id, Ownership: req.Ownership}
}

func (f *fakeExecutor) Create(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "Create")
	hook := f.onCreate
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, req)
	}
	if err := ctx.Err(); err != nil {
		return ce.CreateResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.createLocal(req), nil
}

func (f *fakeExecutor) Start(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "Start")
	hook := f.onStart
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, req)
	}
	if err := ctx.Err(); err != nil {
		return ce.StartResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	inst, ok := f.instances[req.InstanceID]
	if !ok {
		return ce.StartResult{}, errors.New("instance not found")
	}
	inst.State = ce.StateRunning
	inst.Settlement = &ce.SettlementProof{
		Confirmed:   true,
		OperationID: req.OperationID,
		Intent:      ce.IntentStart,
		Ownership:   req.Ownership,
		InstanceID:  req.InstanceID,
	}
	return ce.StartResult{InstanceID: req.InstanceID}, nil
}

func (f *fakeExecutor) Inspect(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "Inspect")
	hook := f.onInspect
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, req)
	}
	if err := ctx.Err(); err != nil {
		return ce.InspectResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var matches []ce.ObservedInstance
	if req.InstanceID != "" {
		if inst, ok := f.instances[req.InstanceID]; ok {
			matches = append(matches, *inst)
			return ce.InspectResult{Instances: matches}, nil
		}
		if entry, ok := f.removed[req.InstanceID]; ok && entry.ownership == req.Ownership {
			return ce.InspectResult{
				Absence: &ce.AbsenceProof{
					Confirmed:   true,
					OperationID: entry.operationID,
					InstanceID:  req.InstanceID,
					Ownership:   entry.ownership,
				},
			}, nil
		}
		return ce.InspectResult{}, nil
	}
	for _, inst := range f.instances {
		if inst.Ownership.AttemptID == req.Ownership.AttemptID {
			matches = append(matches, *inst)
		}
	}
	return ce.InspectResult{Instances: matches}, nil
}

func (f *fakeExecutor) Stop(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "Stop")
	hook := f.onStop
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, req)
	}
	if err := ctx.Err(); err != nil {
		return ce.StopResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	inst, ok := f.instances[req.InstanceID]
	if !ok {
		return ce.StopResult{}, errors.New("instance not found")
	}
	inst.State = ce.StateStopping
	inst.Settlement = &ce.SettlementProof{
		Confirmed:   true,
		OperationID: req.OperationID,
		Intent:      ce.IntentStop,
		Ownership:   req.Ownership,
		InstanceID:  req.InstanceID,
	}
	return ce.StopResult{InstanceID: req.InstanceID}, nil
}

func (f *fakeExecutor) Wait(ctx context.Context, req ce.WaitRequest) (ce.WaitResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "Wait")
	hook := f.onWait
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, req)
	}
	if err := ctx.Err(); err != nil {
		return ce.WaitResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	inst, ok := f.instances[req.InstanceID]
	if !ok {
		return ce.WaitResult{}, errors.New("instance not found")
	}
	inst.State = ce.StateExited
	inst.ExitCode = f.exitCode
	f.lastWaitMaxOut = req.MaxOutputBytes
	rawLen := int64(len(f.waitOutput))
	copyLen := rawLen
	if req.MaxOutputBytes > 0 && copyLen > req.MaxOutputBytes {
		copyLen = req.MaxOutputBytes
	}
	out := make([]byte, copyLen)
	copy(out, f.waitOutput[:copyLen])
	return ce.WaitResult{
		InstanceID:  req.InstanceID,
		ExitCode:    f.exitCode,
		Output:      out,
		OutputBytes: rawLen,
	}, nil
}

func (f *fakeExecutor) Remove(ctx context.Context, req ce.RemoveRequest) (ce.RemoveResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, "Remove")
	hook := f.onRemove
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, req)
	}
	if err := ctx.Err(); err != nil {
		return ce.RemoveResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if inst, ok := f.instances[req.InstanceID]; ok {
		f.removed[req.InstanceID] = removedEntry{ownership: inst.Ownership, operationID: req.OperationID}
	}
	delete(f.instances, req.InstanceID)
	return ce.RemoveResult{InstanceID: req.InstanceID}, nil
}

func newTestCoordinator(t *testing.T, exec *fakeExecutor, store *fakeStore, ev *fakeEvidenceSink) *ce.Coordinator {
	t.Helper()
	fixedNow := time.Date(2026, 11, 28, 2, 0, 0, 0, time.UTC)
	c, err := ce.NewCoordinator(ce.CoordinatorConfig{
		Executor:  exec,
		Store:     store,
		Evidence:  ev,
		Redactor:  &fakeRedactor{},
		Now:       func() time.Time { return fixedNow },
		OpTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewCoordinator failed: %v", err)
	}
	return c
}

type anchoredFakeExecutor struct {
	*fakeExecutor
	prepare func(context.Context, ce.OwnershipBinding) (string, error)
}

func (f anchoredFakeExecutor) PrepareAttemptAnchor(ctx context.Context, own ce.OwnershipBinding) (string, error) {
	return f.prepare(ctx, own)
}

func TestAnchorBindingIsCommittedBeforePodmanCreate(t *testing.T) {
	for _, rejectCAS := range []bool{false, true} {
		t.Run(fmt.Sprintf("reject_binding_CAS_%v", rejectCAS), func(t *testing.T) {
			own := validOwnership()
			store := newFakeStore()
			base := newFakeExecutor()
			anchor := strings.Repeat("a", 32)
			executor := anchoredFakeExecutor{fakeExecutor: base, prepare: func(ctx context.Context, own ce.OwnershipBinding) (string, error) {
				rec, found, err := store.Get(ctx, own.AttemptID)
				if err != nil || !found || rec.State != ce.StateCreating || rec.Version != 1 {
					t.Fatalf("prepare was called without initial journal intent: %+v, %v, %v", rec, found, err)
				}
				return anchor, nil
			}}
			base.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
				rec, found, err := store.Get(ctx, req.Ownership.AttemptID)
				if err != nil || !found || rec.AnchorInvocationRef != anchor || req.AnchorInvocationRef != anchor || rec.Version != 2 {
					t.Fatalf("create was called without durable binding: %+v, %v, %v", rec, found, err)
				}
				return ce.CreateResult{}, errors.New("fixture create response lost")
			}
			if rejectCAS {
				store.casHook = func(expected uint64, _ ce.AttemptRecord) error {
					if expected == 1 {
						return errors.New("fixture binding commit failed")
					}
					return nil
				}
			}
			coordinator, err := ce.NewCoordinator(ce.CoordinatorConfig{
				Executor: executor, Store: store, Evidence: &fakeEvidenceSink{}, Redactor: &fakeRedactor{},
				Now: time.Now, OpTimeout: 5 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			out, err := coordinator.Launch(t.Context(), ce.LaunchRequest{Ownership: own, Policy: validPolicy()})
			wantCreates := 1
			if rejectCAS {
				wantCreates = 0
			}
			if out.Kind != ce.OutcomeUnknown || err == nil || base.count("Create") != wantCreates || base.count("Start") != 0 {
				t.Fatalf("Launch kind=%s err=%v calls=%v", out.Kind, err, base.callLog())
			}
			if out.Record.NoLaunchProof || out.Record.NoLaunchReceipt != "" || ce.CanAdmitRetry(out.Record) == nil {
				t.Fatalf("failure at/after anchor binding must never forge no-launch proof: %+v", out.Record)
			}
		})
	}
}

func TestAnchorBindingBudgetExpiryAfterCASNeverForgesNoLaunchProof(t *testing.T) {
	own := validOwnership()
	store := newFakeStore()
	base := newFakeExecutor()
	anchor := strings.Repeat("a", 32)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	executor := anchoredFakeExecutor{fakeExecutor: base, prepare: func(context.Context, ce.OwnershipBinding) (string, error) {
		return anchor, nil
	}}
	// Advance clock past WallDeadline right after anchor binding CAS (expected == 1).
	store.casHook = func(expected uint64, _ ce.AttemptRecord) error {
		if expected == 1 {
			now = now.Add(2 * time.Hour)
		}
		return nil
	}
	coordinator, err := ce.NewCoordinator(ce.CoordinatorConfig{
		Executor: executor, Store: store, Evidence: &fakeEvidenceSink{}, Redactor: &fakeRedactor{},
		Now: func() time.Time { return now }, OpTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := coordinator.Launch(t.Context(), ce.LaunchRequest{Ownership: own, Policy: validPolicy()})
	if out.Kind != ce.OutcomeUnknown || !errors.Is(err, ce.ErrUnknownState) || base.count("Create") != 0 {
		t.Fatalf("Launch = (%+v, %v), creates=%d, want OutcomeUnknown + 0 creates", out, err, base.count("Create"))
	}
	rec, found, _ := store.Get(t.Context(), own.AttemptID)
	if !found || rec.State != ce.StateUnknown || rec.AnchorInvocationRef != anchor || rec.NoLaunchProof || rec.NoLaunchReceipt != "" {
		t.Fatalf("stored record = %+v, want StateUnknown with anchor binding and zero no-launch proof", rec)
	}
	if ce.CanAdmitRetry(rec) == nil {
		t.Fatal("CanAdmitRetry allowed retry after anchor binding without cleanup")
	}
}

func TestNewCoordinatorRejectsNilDependencies(t *testing.T) {
	base := ce.CoordinatorConfig{
		Executor:  newFakeExecutor(),
		Store:     newFakeStore(),
		Evidence:  &fakeEvidenceSink{},
		Redactor:  &fakeRedactor{},
		Now:       time.Now,
		OpTimeout: time.Second,
	}
	cases := []struct {
		name   string
		mutate func(*ce.CoordinatorConfig)
	}{
		{"nil executor", func(c *ce.CoordinatorConfig) { c.Executor = nil }},
		{"nil store", func(c *ce.CoordinatorConfig) { c.Store = nil }},
		{"nil evidence", func(c *ce.CoordinatorConfig) { c.Evidence = nil }},
		{"nil redactor", func(c *ce.CoordinatorConfig) { c.Redactor = nil }},
		{"nil clock", func(c *ce.CoordinatorConfig) { c.Now = nil }},
		{"zero timeout", func(c *ce.CoordinatorConfig) { c.OpTimeout = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			if _, err := ce.NewCoordinator(cfg); !errors.Is(err, ce.ErrInvalidDependency) {
				t.Fatalf("got err=%v, want ErrInvalidDependency", err)
			}
		})
	}
}

func TestValidOwnedFixtureLifecycle(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	out, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}
	if out.Kind != ce.OutcomeRunning {
		t.Fatalf("Launch outcome = %s, want RUNNING", out.Kind)
	}
	if out.Record.InstanceID == "" || out.Record.State != ce.StateRunning {
		t.Fatalf("unexpected record after Launch: %+v", out.Record)
	}
	if exec.count("Create") != 1 || exec.count("Start") != 1 {
		t.Fatalf("expected 1 Create and 1 Start, got calls=%v", exec.callLog())
	}

	stopOut, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
		Ownership:  validOwnership(),
		InstanceID: out.Record.InstanceID,
	})
	if err != nil {
		t.Fatalf("StopAndCleanup failed: %v", err)
	}
	if stopOut.Kind != ce.OutcomeRemoved {
		t.Fatalf("StopAndCleanup outcome = %s, want REMOVED", stopOut.Kind)
	}
	if !stopOut.Record.EvidenceRetained || !stopOut.Record.CleanupVerified || !stopOut.Record.TerminalProof {
		t.Fatalf("terminal proof flags missing: %+v", stopOut.Record)
	}
	if len(ev.retained) != 1 || ev.retained[0].InstanceID != out.Record.InstanceID {
		t.Fatalf("unexpected retained evidence: %+v", ev.retained)
	}
	wantOrder := []string{"Create", "Inspect", "Start", "Inspect", "Inspect", "Stop", "Wait", "Inspect", "Remove", "Inspect"}
	if !slices.Equal(exec.callLog(), wantOrder) {
		t.Fatalf("call order = %v, want %v", exec.callLog(), wantOrder)
	}
}

func TestExplicitProvedPreMutationRefusalZeroMutations(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	badPolicy := validPolicy()
	badPolicy.NetworkMode = "bridge"

	out, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    badPolicy,
	})
	if !errors.Is(err, ce.ErrNoLaunchRefused) || !errors.Is(err, ce.ErrPolicyViolation) {
		t.Fatalf("got err=%v, want ErrNoLaunchRefused + ErrPolicyViolation", err)
	}
	if out.Kind != ce.OutcomeNoLaunch {
		t.Fatalf("outcome = %s, want NO_LAUNCH", out.Kind)
	}
	if len(exec.callLog()) != 0 {
		t.Fatalf("expected zero executor calls on pre-mutation refusal, got %v", exec.callLog())
	}
	if _, ok, _ := store.Get(context.Background(), validOwnership().AttemptID); ok {
		t.Fatalf("expected zero store records on pre-mutation refusal")
	}
}

func TestEffectiveObservationContradictsDesiredDeniesStartAndRetainsOwnedState(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
		exec.mu.Lock()
		defer exec.mu.Unlock()
		inst := *exec.instances[req.InstanceID]
		inst.Policy.Privileged = true // contradicts desired policy
		return ce.InspectResult{Instances: []ce.ObservedInstance{inst}}, nil
	}

	out, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if !errors.Is(err, ce.ErrEffectivePolicyMismatch) {
		t.Fatalf("got err=%v, want ErrEffectivePolicyMismatch", err)
	}
	if out.Kind != ce.OutcomeDenied {
		t.Fatalf("outcome = %s, want DENIED", out.Kind)
	}
	if exec.count("Start") != 0 {
		t.Fatalf("Start must not be called on effective policy mismatch, calls=%v", exec.callLog())
	}
	rec := store.mustRecord(t, validOwnership().AttemptID)
	if rec.State != ce.StateUnknown || rec.InstanceID == "" {
		t.Fatalf("expected unresolved owned state retained with InstanceID, got %+v", rec)
	}
}

func TestInitialCreateIntentWriteFailurePreventsCreateAndStart(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
		return errors.New("disk full")
	}
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	out, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if !errors.Is(err, ce.ErrNoLaunchRefused) || !errors.Is(err, ce.ErrJournalWriteFailed) {
		t.Fatalf("got err=%v, want ErrNoLaunchRefused + ErrJournalWriteFailed", err)
	}
	if out.Kind != ce.OutcomeNoLaunch {
		t.Fatalf("outcome = %s, want NO_LAUNCH", out.Kind)
	}
	if exec.count("Create") != 0 || exec.count("Start") != 0 {
		t.Fatalf("expected zero Create/Start on intent write failure, got %v", exec.callLog())
	}
}

func TestCreateTimeoutReturnsUnknownAndReconcilesOnlyExactSameGenerationCandidate(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
		exec.mu.Lock()
		exec.createLocal(req) // remote side effect occurred
		exec.mu.Unlock()
		return ce.CreateResult{}, context.DeadlineExceeded
	}

	out, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
		t.Fatalf("got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
	}
	if exec.count("Create") != 1 || exec.count("Start") != 0 {
		t.Fatalf("expected 1 Create and 0 Start, got %v", exec.callLog())
	}

	// Reconcile resolves exact positively bound candidate in same backend generation.
	recOut, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{
		Ownership: validOwnership(),
	})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if recOut.Kind != ce.OutcomeCreated || recOut.Record.InstanceID == "" {
		t.Fatalf("unexpected Reconcile outcome: %+v", recOut)
	}
	if exec.count("Create") != 1 || exec.count("Start") != 0 {
		t.Fatalf("Reconcile must not blind-retry Create or Start, got %v", exec.callLog())
	}
}

func TestStartTimeoutReturnsUnknownAndBlocksSecondStartUntilReconciled(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
		exec.mu.Lock()
		inst := exec.instances[req.InstanceID]
		inst.State = ce.StateRunning // remote side effect
		inst.Settlement = &ce.SettlementProof{Confirmed: true, OperationID: req.OperationID, Intent: ce.IntentStart, Ownership: req.Ownership, InstanceID: req.InstanceID}
		exec.mu.Unlock()
		return ce.StartResult{}, context.DeadlineExceeded
	}

	out, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
		t.Fatalf("got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
	}
	if exec.count("Start") != 1 {
		t.Fatalf("expected 1 Start, got %d", exec.count("Start"))
	}

	// Replay Launch must be refused without a second Create or Start.
	replayOut, replayErr := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if !errors.Is(replayErr, ce.ErrConcurrentMutation) || replayOut.Kind != ce.OutcomeDenied {
		t.Fatalf("replay Launch got (%s, %v), want (DENIED, ErrConcurrentMutation)", replayOut.Kind, replayErr)
	}
	if exec.count("Create") != 1 || exec.count("Start") != 1 {
		t.Fatalf("replay triggered extra mutations: %v", exec.callLog())
	}

	// Reconcile resolves verified running state without a second Start.
	recOut, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{
		Ownership: validOwnership(),
	})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if recOut.Kind != ce.OutcomeRunning || recOut.Record.State != ce.StateRunning {
		t.Fatalf("unexpected Reconcile outcome: %+v", recOut)
	}
	if exec.count("Start") != 1 {
		t.Fatalf("expected still 1 Start after Reconcile, got %d", exec.count("Start"))
	}
}

func TestMissingObjectWithInFlightMutationRemainsUnresolved(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	// Simulate in-flight create timeout where Inspect finds nothing.
	exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
		return ce.CreateResult{}, context.DeadlineExceeded
	}
	_, _ = coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})

	recOut, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{
		Ownership: validOwnership(),
	})
	if !errors.Is(err, ce.ErrUnknownState) || recOut.Kind != ce.OutcomeUnknown {
		t.Fatalf("ambiguous NotFound must remain UNKNOWN, got (%s, %v)", recOut.Kind, err)
	}
	rec := store.mustRecord(t, validOwnership().AttemptID)
	if rec.State != ce.StateUnknown || rec.TerminalProof {
		t.Fatalf("expected StateUnknown with TerminalProof=false, got %+v", rec)
	}
}

func TestConcurrentConflictingRequestsPermitAtMostOneCreateAndStart(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	const workers = 8
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	runningCount := 0
	deniedCount := 0

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			out, err := coord.Launch(context.Background(), ce.LaunchRequest{
				Ownership: validOwnership(),
				Policy:    validPolicy(),
			})
			mu.Lock()
			defer mu.Unlock()
			if err == nil && out.Kind == ce.OutcomeRunning {
				runningCount++
			} else if out.Kind == ce.OutcomeDenied && errors.Is(err, ce.ErrConcurrentMutation) {
				deniedCount++
			} else {
				t.Errorf("unexpected concurrent outcome: (%s, %v)", out.Kind, err)
			}
		}()
	}
	close(startGate)
	wg.Wait()

	if runningCount != 1 || deniedCount != workers-1 {
		t.Fatalf("got running=%d denied=%d, want 1 and %d", runningCount, deniedCount, workers-1)
	}
	if exec.count("Create") != 1 || exec.count("Start") != 1 {
		t.Fatalf("expected exactly 1 Create and 1 Start, got %v", exec.callLog())
	}
}

func TestStaleEpochMismatchAndDuplicateLookupZeroForeignMutations(t *testing.T) {
	setupRunning := func(t *testing.T) (*ce.Coordinator, *fakeExecutor, *fakeStore, string) {
		t.Helper()
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		out, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("setup Launch failed: %v", err)
		}
		return coord, exec, store, out.Record.InstanceID
	}

	mismatchCases := []struct {
		name   string
		mutate func(*ce.OwnershipBinding, *string)
	}{
		{"stale epoch", func(b *ce.OwnershipBinding, _ *string) { b.Epoch = b.Epoch - 1 }},
		{"mismatched job", func(b *ce.OwnershipBinding, _ *string) { b.JobID = "job-other" }},
		{"mismatched operation digest", func(b *ce.OwnershipBinding, _ *string) { b.OperationDigest = "sha256:" + strings.Repeat("9", 64) }},
		{"mismatched backend id", func(b *ce.OwnershipBinding, _ *string) { b.BackendID = "engine-other" }},
		{"mismatched backend generation", func(b *ce.OwnershipBinding, _ *string) { b.BackendGeneration = 99 }},
		{"mismatched instance id", func(_ *ce.OwnershipBinding, id *string) { *id = "ctr-foreign" }},
	}

	for _, tc := range mismatchCases {
		t.Run("stop_"+tc.name, func(t *testing.T) {
			coord, exec, _, id := setupRunning(t)
			own := validOwnership()
			reqID := id
			tc.mutate(&own, &reqID)

			out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
				Ownership:  own,
				InstanceID: reqID,
			})
			if !errors.Is(err, ce.ErrIdentityMismatch) || out.Kind != ce.OutcomeDenied {
				t.Fatalf("got (%s, %v), want (DENIED, ErrIdentityMismatch)", out.Kind, err)
			}
			if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
				t.Fatalf("foreign Stop/Remove must not run: %v", exec.callLog())
			}
		})
	}

	t.Run("duplicate_lookup_and_label_only_match", func(t *testing.T) {
		coord, exec, _, id := setupRunning(t)
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			exec.mu.Lock()
			defer exec.mu.Unlock()
			inst := *exec.instances[id]
			return ce.InspectResult{Instances: []ce.ObservedInstance{inst, inst}}, nil
		}
		out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(err, ce.ErrDuplicateIdentity) || out.Kind != ce.OutcomeDenied {
			t.Fatalf("duplicate lookup got (%s, %v), want (DENIED, ErrDuplicateIdentity)", out.Kind, err)
		}

		// Label-only match (OwnershipProved == false) must be rejected.
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			exec.mu.Lock()
			defer exec.mu.Unlock()
			inst := *exec.instances[id]
			inst.OwnershipProved = false
			return ce.InspectResult{Instances: []ce.ObservedInstance{inst}}, nil
		}
		out, err = coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(err, ce.ErrIdentityMismatch) || out.Kind != ce.OutcomeDenied {
			t.Fatalf("label-only match got (%s, %v), want (DENIED, ErrIdentityMismatch)", out.Kind, err)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 0 || exec.count("Start") != 1 {
			t.Fatalf("unexpected mutations on rejected lookup: %v", exec.callLog())
		}
	})
}

func TestCancelOrDeadlineDuringStartOrReconcileIsBoundedAndFailClosed(t *testing.T) {
	t.Run("cancel_before_start_prevents_stale_start", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		ctx, cancel := context.WithCancel(context.Background())
		exec.onInspect = func(ictx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			cancel() // cancel right after post-create inspect
			exec.mu.Lock()
			defer exec.mu.Unlock()
			return ce.InspectResult{Instances: []ce.ObservedInstance{*exec.instances[req.InstanceID]}}, nil
		}

		out, err := coord.Launch(ctx, ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		if exec.count("Start") != 0 {
			t.Fatalf("cancelled context must not dispatch stale Start, calls=%v", exec.callLog())
		}
	})

	t.Run("bounded_op_timeout_during_reconcile", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		fixedNow := time.Date(2026, 11, 28, 2, 0, 0, 0, time.UTC)
		coord, err := ce.NewCoordinator(ce.CoordinatorConfig{
			Executor:  exec,
			Store:     store,
			Evidence:  &fakeEvidenceSink{},
			Redactor:  &fakeRedactor{},
			Now:       func() time.Time { return fixedNow },
			OpTimeout: 25 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewCoordinator failed: %v", err)
		}
		// Seed an unknown record.
		_, _ = store.CompareAndSwap(context.Background(), 0, ce.AttemptRecord{
			Version:       1,
			Ownership:     validOwnership(),
			State:         ce.StateUnknown,
			LastIntent:    ce.IntentCreate,
			DesiredPolicy: validPolicy(),
		})

		exec.onInspect = func(ictx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			<-ictx.Done()
			return ce.InspectResult{}, ictx.Err()
		}

		out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
	})
}

func TestStopWaitInspectRemoveFailuresNeverReportCleanupSuccess(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeExecutor, string)
	}{
		{
			name: "stop_fails",
			setup: func(f *fakeExecutor, _ string) {
				f.onStop = func(context.Context, ce.StopRequest) (ce.StopResult, error) {
					return ce.StopResult{}, errors.New("stop rpc error")
				}
			},
		},
		{
			name: "wait_fails",
			setup: func(f *fakeExecutor, _ string) {
				f.onWait = func(context.Context, ce.WaitRequest) (ce.WaitResult, error) {
					return ce.WaitResult{}, context.DeadlineExceeded
				}
			},
		},
		{
			name: "inspect_after_wait_still_running",
			setup: func(f *fakeExecutor, id string) {
				f.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
					f.mu.Lock()
					defer f.mu.Unlock()
					inst := *f.instances[id]
					inst.State = ce.StateRunning
					return ce.InspectResult{Instances: []ce.ObservedInstance{inst}}, nil
				}
			},
		},
		{
			name: "remove_fails",
			setup: func(f *fakeExecutor, _ string) {
				f.onRemove = func(context.Context, ce.RemoveRequest) (ce.RemoveResult, error) {
					return ce.RemoveResult{}, errors.New("remove refused")
				}
			},
		},
		{
			name: "post_remove_inspect_still_finds_instance",
			setup: func(f *fakeExecutor, id string) {
				f.onRemove = func(ctx context.Context, req ce.RemoveRequest) (ce.RemoveResult, error) {
					// Simulate Remove returning nil while container still exists.
					return ce.RemoveResult{InstanceID: req.InstanceID}, nil
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec := newFakeExecutor()
			store := newFakeStore()
			ev := &fakeEvidenceSink{}
			coord := newTestCoordinator(t, exec, store, ev)

			launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
				Ownership: validOwnership(),
				Policy:    validPolicy(),
			})
			if err != nil {
				t.Fatalf("Launch failed: %v", err)
			}
			tc.setup(exec, launched.Record.InstanceID)

			out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
				Ownership:  validOwnership(),
				InstanceID: launched.Record.InstanceID,
			})
			if err == nil || out.Kind == ce.OutcomeRemoved {
				t.Fatalf("expected failure/non-removed outcome, got (%s, %v)", out.Kind, err)
			}
			rec := store.mustRecord(t, validOwnership().AttemptID)
			if rec.TerminalProof || rec.CleanupVerified {
				t.Fatalf("cleanup proof must not be fabricated on failure: %+v", rec)
			}
		})
	}
}

func TestEvidenceOrTerminalJournalWriteFailureFailsClosed(t *testing.T) {
	t.Run("evidence_retain_failure_blocks_remove", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{err: errors.New("evidence storage unavailable")}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(err, ce.ErrEvidenceRetentionFailed) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("got (%s, %v), want (UNKNOWN, ErrEvidenceRetentionFailed)", out.Kind, err)
		}
		if exec.count("Remove") != 0 {
			t.Fatalf("Remove must not run if evidence retention failed, calls=%v", exec.callLog())
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.TerminalProof || rec.EvidenceRetained {
			t.Fatalf("unexpected proof flags after evidence failure: %+v", rec)
		}
	})

	t.Run("terminal_journal_write_failure_suppresses_success", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateRemoved {
				return errors.New("journal commit failed")
			}
			return nil
		}

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(err, ce.ErrJournalWriteFailed) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("got (%s, %v), want (UNKNOWN, ErrJournalWriteFailed)", out.Kind, err)
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.TerminalProof || rec.State == ce.StateRemoved {
			t.Fatalf("terminal proof must not be committed when journal write fails: %+v", rec)
		}
	})
}

func TestFakeProcessRestartEmptyProcessRefReconcilesByAttemptAndRejectsGenerationDrift(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}

	// Worker 1 records intent and creates container remotely, then crashes before recording InstanceID.
	exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
		exec.mu.Lock()
		exec.createLocal(req)
		exec.mu.Unlock()
		return ce.CreateResult{}, context.Canceled
	}
	coord1 := newTestCoordinator(t, exec, store, ev)
	_, err := coord1.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if !errors.Is(err, ce.ErrUnknownState) {
		t.Fatalf("expected ErrUnknownState on crash, got %v", err)
	}
	rec := store.mustRecord(t, validOwnership().AttemptID)
	if rec.InstanceID != "" {
		t.Fatalf("expected empty ProcessRef/InstanceID before restart, got %q", rec.InstanceID)
	}

	// Worker 2 restarts with fresh coordinator over same store.
	// First simulate backend generation drift -> must be rejected.
	exec.mu.Lock()
	for _, inst := range exec.instances {
		inst.Ownership.BackendGeneration = 999
	}
	exec.mu.Unlock()

	coord2 := newTestCoordinator(t, exec, store, ev)
	badOut, badErr := coord2.Reconcile(context.Background(), ce.ReconcileRequest{
		Ownership: validOwnership(),
	})
	if !errors.Is(badErr, ce.ErrIdentityMismatch) || badOut.Kind != ce.OutcomeDenied {
		t.Fatalf("generation drift got (%s, %v), want (DENIED, ErrIdentityMismatch)", badOut.Kind, badErr)
	}

	// Restore matching generation -> Reconcile by attempt resolves exact owned ID.
	exec.mu.Lock()
	for _, inst := range exec.instances {
		inst.Ownership.BackendGeneration = validOwnership().BackendGeneration
	}
	exec.mu.Unlock()

	okOut, okErr := coord2.Reconcile(context.Background(), ce.ReconcileRequest{
		Ownership: validOwnership(),
	})
	if okErr != nil {
		t.Fatalf("Reconcile after restart failed: %v", okErr)
	}
	if okOut.Kind != ce.OutcomeCreated || okOut.Record.InstanceID == "" {
		t.Fatalf("unexpected restart Reconcile outcome: %+v", okOut)
	}
}

func TestAbsentRecordCannotAuthorizeAndOversizedEvidenceIsBounded(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	// Absent record cannot authorize Reconcile or StopAndCleanup.
	if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); !errors.Is(err, ce.ErrStaleState) || out.Kind != ce.OutcomeDenied {
		t.Fatalf("absent Reconcile got (%s, %v), want (DENIED, ErrStaleState)", out.Kind, err)
	}
	if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: "ctr-1"}); !errors.Is(err, ce.ErrStaleState) || out.Kind != ce.OutcomeDenied {
		t.Fatalf("absent StopAndCleanup got (%s, %v), want (DENIED, ErrStaleState)", out.Kind, err)
	}
	if len(exec.callLog()) != 0 {
		t.Fatalf("absent record must not invoke executor, calls=%v", exec.callLog())
	}

	// Oversized container output is strictly bounded to MaxOutputBytes and marked Truncated.
	pol := validPolicy()
	pol.Limits.MaxOutputBytes = 16
	exec.waitOutput = []byte("0123456789abcdef-OVERFLOW")
	launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: pol})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}
	stopOut, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
	if err != nil || stopOut.Kind != ce.OutcomeRemoved {
		t.Fatalf("StopAndCleanup got (%s, %v), want (REMOVED, nil)", stopOut.Kind, err)
	}
	if len(ev.retained) != 1 || len(ev.retained[0].Payload) != 16 || !ev.retained[0].Truncated {
		t.Fatalf("expected 16-byte truncated evidence, got %+v", ev.retained)
	}
}

// ---- Finding 1 tests: current backend ownership proof & no conflicting Create adoption ----

func TestCreateConflictingOwnershipRefusesToAdoptInstanceID(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

	exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
		foreign := req.Ownership
		foreign.JobID = "job-foreign"
		return ce.CreateResult{InstanceID: "ctr-foreign-99", Ownership: foreign}, nil
	}

	out, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if !errors.Is(err, ce.ErrIdentityMismatch) || out.Kind != ce.OutcomeUnknown {
		t.Fatalf("got (%s, %v), want (UNKNOWN, ErrIdentityMismatch)", out.Kind, err)
	}
	if out.Record.InstanceID != "" {
		t.Fatalf("conflicting Create ID must not be adopted in outcome, got %q", out.Record.InstanceID)
	}
	rec := store.mustRecord(t, validOwnership().AttemptID)
	if rec.InstanceID != "" {
		t.Fatalf("conflicting Create ID must not be stored, got %q", rec.InstanceID)
	}
	if exec.count("Start") != 0 || exec.count("Stop") != 0 || exec.count("Remove") != 0 {
		t.Fatalf("unexpected mutations after conflicting Create: %v", exec.callLog())
	}
}

func TestStopAndCleanupRequiresCurrentBackendOwnershipProof(t *testing.T) {
	setupRunning := func(t *testing.T) (*ce.Coordinator, *fakeExecutor, *fakeStore, *fakeEvidenceSink, string) {
		t.Helper()
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		return coord, exec, store, ev, launched.Record.InstanceID
	}

	t.Run("stale_or_replaced_backend_generation_blocks_stop", func(t *testing.T) {
		coord, exec, _, _, id := setupRunning(t)
		exec.mu.Lock()
		exec.instances[id].Ownership.BackendGeneration = 999
		exec.mu.Unlock()

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: id,
		})
		if !errors.Is(err, ce.ErrIdentityMismatch) || out.Kind != ce.OutcomeDenied {
			t.Fatalf("got (%s, %v), want (DENIED, ErrIdentityMismatch)", out.Kind, err)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
			t.Fatalf("foreign Stop/Remove must not run on stale generation: %v", exec.callLog())
		}
	})

	t.Run("duplicate_observations_block_stop", func(t *testing.T) {
		coord, exec, _, _, id := setupRunning(t)
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			exec.mu.Lock()
			defer exec.mu.Unlock()
			inst := *exec.instances[id]
			return ce.InspectResult{Instances: []ce.ObservedInstance{inst, inst}}, nil
		}

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: id,
		})
		if !errors.Is(err, ce.ErrDuplicateIdentity) || out.Kind != ce.OutcomeDenied {
			t.Fatalf("got (%s, %v), want (DENIED, ErrDuplicateIdentity)", out.Kind, err)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
			t.Fatalf("foreign Stop/Remove must not run on duplicate observations: %v", exec.callLog())
		}
	})

	t.Run("missing_ownership_proof_blocks_stop", func(t *testing.T) {
		coord, exec, _, _, id := setupRunning(t)
		exec.mu.Lock()
		exec.instances[id].OwnershipProved = false
		exec.mu.Unlock()

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: id,
		})
		if !errors.Is(err, ce.ErrIdentityMismatch) || out.Kind != ce.OutcomeDenied {
			t.Fatalf("got (%s, %v), want (DENIED, ErrIdentityMismatch)", out.Kind, err)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
			t.Fatalf("foreign Stop/Remove must not run when ownership is unproved: %v", exec.callLog())
		}
	})

	t.Run("unsafe_policy_but_positively_owned_can_still_be_stopped", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		// Corrupt effective policy on the created instance while keeping positive ownership.
		exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
			exec.mu.Lock()
			defer exec.mu.Unlock()
			res := exec.createLocal(req)
			exec.instances[res.InstanceID].Policy.Privileged = true
			return res, nil
		}

		launchOut, launchErr := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if !errors.Is(launchErr, ce.ErrEffectivePolicyMismatch) || launchOut.Kind != ce.OutcomeDenied {
			t.Fatalf("Launch got (%s, %v), want (DENIED, ErrEffectivePolicyMismatch)", launchOut.Kind, launchErr)
		}
		if launchOut.Record.InstanceID == "" {
			t.Fatalf("expected owned InstanceID retained after policy refusal")
		}

		stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launchOut.Record.InstanceID,
		})
		if stopErr != nil || stopOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("unsafe but positively owned instance must still be stoppable, got (%s, %v)", stopOut.Kind, stopErr)
		}
		if !stopOut.Record.CleanupVerified || !stopOut.Record.TerminalProof {
			t.Fatalf("expected verified cleanup after stopping unsafe owned instance: %+v", stopOut.Record)
		}
	})
}

// ---- Finding 2 tests: valid state/intent transitions & fenced in-flight mutations ----

func TestPendingStartFencedAgainstConcurrentReconcileAndStop(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	startEntered := make(chan struct{})
	releaseStart := make(chan struct{})
	var startOnce sync.Once
	exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
		startOnce.Do(func() { close(startEntered) })
		select {
		case <-releaseStart:
		case <-ctx.Done():
			return ce.StartResult{}, ctx.Err()
		}
		exec.mu.Lock()
		defer exec.mu.Unlock()
		exec.instances[req.InstanceID].State = ce.StateRunning
		return ce.StartResult{InstanceID: req.InstanceID}, nil
	}

	type launchResult struct {
		out ce.Outcome
		err error
	}
	launchDone := make(chan launchResult, 1)
	go func() {
		out, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		launchDone <- launchResult{out: out, err: err}
	}()

	<-startEntered

	// While Start is in flight, Reconcile must NOT report OutcomeCreated or overwrite StateStarting.
	recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
	if !errors.Is(recErr, ce.ErrConcurrentMutation) || recOut.Kind != ce.OutcomeUnknown {
		t.Fatalf("concurrent Reconcile during Start got (%s, %v), want (UNKNOWN, ErrConcurrentMutation)", recOut.Kind, recErr)
	}
	midRec := store.mustRecord(t, validOwnership().AttemptID)
	if midRec.State != ce.StateStarting {
		t.Fatalf("Reconcile overwrote in-flight StateStarting to %s", midRec.State)
	}

	// While Start is in flight, StopAndCleanup must NOT claim the next version or issue Stop.
	stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
		Ownership:  validOwnership(),
		InstanceID: midRec.InstanceID,
	})
	if !errors.Is(stopErr, ce.ErrConcurrentMutation) || stopOut.Kind != ce.OutcomeDenied {
		t.Fatalf("concurrent Stop during Start got (%s, %v), want (DENIED, ErrConcurrentMutation)", stopOut.Kind, stopErr)
	}
	if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
		t.Fatalf("Stop/Remove must not run while Start is in flight: %v", exec.callLog())
	}

	close(releaseStart)
	res := <-launchDone
	if res.err != nil || res.out.Kind != ce.OutcomeRunning {
		t.Fatalf("in-flight Launch should finish RUNNING, got (%s, %v)", res.out.Kind, res.err)
	}
	if exec.count("Create") != 1 || exec.count("Start") != 1 || exec.count("Stop") != 0 {
		t.Fatalf("unexpected call counts after fenced Start: %v", exec.callLog())
	}
}

func TestConcurrentStopAndCleanupFencedZeroDuplicateMutations(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}

	stopEntered := make(chan struct{})
	releaseStop := make(chan struct{})
	var stopOnce sync.Once
	exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
		stopOnce.Do(func() { close(stopEntered) })
		select {
		case <-releaseStop:
		case <-ctx.Done():
			return ce.StopResult{}, ctx.Err()
		}
		exec.mu.Lock()
		defer exec.mu.Unlock()
		exec.instances[req.InstanceID].State = ce.StateStopping
		return ce.StopResult{InstanceID: req.InstanceID}, nil
	}

	type stopResult struct {
		out ce.Outcome
		err error
	}
	firstDone := make(chan stopResult, 1)
	go func() {
		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		firstDone <- stopResult{out: out, err: err}
	}()

	<-stopEntered

	// Second concurrent StopAndCleanup must be fenced out with zero duplicate Stop/Remove.
	secondOut, secondErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
		Ownership:  validOwnership(),
		InstanceID: launched.Record.InstanceID,
	})
	if !errors.Is(secondErr, ce.ErrConcurrentMutation) || secondOut.Kind != ce.OutcomeDenied {
		t.Fatalf("second StopAndCleanup got (%s, %v), want (DENIED, ErrConcurrentMutation)", secondOut.Kind, secondErr)
	}

	close(releaseStop)
	first := <-firstDone
	if first.err != nil || first.out.Kind != ce.OutcomeRemoved {
		t.Fatalf("first StopAndCleanup got (%s, %v), want (REMOVED, nil)", first.out.Kind, first.err)
	}
	if exec.count("Stop") != 1 || exec.count("Wait") != 1 || exec.count("Remove") != 1 {
		t.Fatalf("expected exactly 1 Stop/Wait/Remove, got %v", exec.callLog())
	}
}

func TestReconcilePreservesAmbiguityWhenStartTimedOutAndContainerStillCreated(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

	exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
		return ce.StartResult{}, context.DeadlineExceeded
	}
	_, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if !errors.Is(err, ce.ErrUnknownState) {
		t.Fatalf("expected ErrUnknownState after Start timeout, got %v", err)
	}

	// Container still reports StateCreated, but Start outcome was ambiguous -> must stay UNKNOWN.
	recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
	if !errors.Is(recErr, ce.ErrUnknownState) || recOut.Kind != ce.OutcomeUnknown {
		t.Fatalf("Reconcile after Start timeout with StateCreated got (%s, %v), want (UNKNOWN, ErrUnknownState)", recOut.Kind, recErr)
	}
	rec := store.mustRecord(t, validOwnership().AttemptID)
	if rec.State != ce.StateUnknown {
		t.Fatalf("expected StateUnknown preserved, got %s", rec.State)
	}
}

// ---- Finding 3 tests: authoritative scoped absence proof & lost Remove reply ----

func TestPostRemoveAbsenceVerificationRequiresAuthoritativeScopedProof(t *testing.T) {
	t.Run("zero_value_inspect_result_rejected", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			exec.mu.Lock()
			defer exec.mu.Unlock()
			if inst, ok := exec.instances[req.InstanceID]; ok {
				return ce.InspectResult{Instances: []ce.ObservedInstance{*inst}}, nil
			}
			// Zero-value InspectResult without AbsenceProof.
			return ce.InspectResult{}, nil
		}

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("zero-value post-remove inspect got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", out.Kind, err)
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.CleanupVerified || rec.TerminalProof || rec.State == ce.StateRemoved {
			t.Fatalf("zero-value inspect must not prove cleanup: %+v", rec)
		}
	})

	t.Run("stale_generation_absence_proof_rejected", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			exec.mu.Lock()
			defer exec.mu.Unlock()
			if inst, ok := exec.instances[req.InstanceID]; ok {
				return ce.InspectResult{Instances: []ce.ObservedInstance{*inst}}, nil
			}
			staleOwn := req.Ownership
			staleOwn.BackendGeneration++
			return ce.InspectResult{
				Absence: &ce.AbsenceProof{
					Confirmed:  true,
					InstanceID: req.InstanceID,
					Ownership:  staleOwn,
				},
			}, nil
		}

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("stale-generation absence proof got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", out.Kind, err)
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.CleanupVerified || rec.TerminalProof {
			t.Fatalf("stale-generation absence proof must not prove cleanup: %+v", rec)
		}
	})
}

func TestLostRemoveReplyReconcilesSafelyWithoutBlindRetry(t *testing.T) {
	t.Run("lost_remove_reply_with_authoritative_absence_proof", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		// Remove succeeds remotely, then reply is lost (timeout).
		exec.onRemove = func(ctx context.Context, req ce.RemoveRequest) (ce.RemoveResult, error) {
			exec.mu.Lock()
			if inst, ok := exec.instances[req.InstanceID]; ok {
				exec.removed[req.InstanceID] = removedEntry{ownership: inst.Ownership, operationID: req.OperationID}
				delete(exec.instances, req.InstanceID)
			}
			exec.mu.Unlock()
			return ce.RemoveResult{}, context.DeadlineExceeded
		}

		stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(stopErr, ce.ErrCleanupUnverified) || stopOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("lost Remove reply got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", stopOut.Kind, stopErr)
		}
		mid := store.mustRecord(t, validOwnership().AttemptID)
		if !mid.EvidenceRetained || mid.LastIntent != ce.IntentRemove || mid.TerminalProof {
			t.Fatalf("expected durable EvidenceRetained + IntentRemove + TerminalProof=false, got %+v", mid)
		}

		// Reconcile resolves via authoritative AbsenceProof without reissuing Remove.
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if recErr != nil || recOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("Reconcile after lost Remove reply got (%s, %v), want (REMOVED, nil)", recOut.Kind, recErr)
		}
		if !recOut.Record.EvidenceRetained || !recOut.Record.CleanupVerified || !recOut.Record.TerminalProof {
			t.Fatalf("expected terminal proof preserved after Reconcile: %+v", recOut.Record)
		}
		if exec.count("Remove") != 1 {
			t.Fatalf("Reconcile must not blind-retry Remove, got Remove count=%d", exec.count("Remove"))
		}
	})

	t.Run("lost_remove_reply_without_authoritative_proof_stays_unknown", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		exec.onRemove = func(ctx context.Context, req ce.RemoveRequest) (ce.RemoveResult, error) {
			return ce.RemoveResult{}, context.DeadlineExceeded
		}
		_, _ = coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})

		// Inspect returns zero-value result (no authoritative absence proof).
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			return ce.InspectResult{}, nil
		}
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(recErr, ce.ErrCleanupUnverified) || recOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile without absence proof got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", recOut.Kind, recErr)
		}
		if exec.count("Remove") != 1 {
			t.Fatalf("Reconcile must not blind-retry Remove, got Remove count=%d", exec.count("Remove"))
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if !rec.EvidenceRetained || rec.TerminalProof || rec.CleanupVerified {
			t.Fatalf("expected EvidenceRetained=true and TerminalProof=false, got %+v", rec)
		}
	})
}

// ---- Finding 4 tests: absolute wall deadline, bounded journal ctx, output cap, Wait vs Inspect ----

func TestWallDeadlineAndJournalContextAreStrictlyBounded(t *testing.T) {
	t.Run("journal_operations_receive_bounded_context", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		store.getHook = func(ctx context.Context, _ string) error {
			if _, ok := ctx.Deadline(); !ok {
				return errors.New("Store.Get called without deadline")
			}
			return nil
		}
		store.casCtxHook = func(ctx context.Context, _ uint64, _ ce.AttemptRecord) error {
			if _, ok := ctx.Deadline(); !ok {
				return errors.New("Store.CompareAndSwap called without deadline")
			}
			return nil
		}

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		if _, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); err != nil {
			t.Fatalf("Reconcile failed: %v", err)
		}
		if _, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		}); err != nil {
			t.Fatalf("StopAndCleanup failed: %v", err)
		}
	})

	t.Run("launch_clamps_to_wall_deadline_budget", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		pol := validPolicy()
		pol.Limits.WallDeadline = 30 * time.Millisecond

		var observedRemaining time.Duration
		exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
			dl, ok := ctx.Deadline()
			if !ok {
				t.Errorf("Create called without deadline")
			} else {
				observedRemaining = time.Until(dl)
			}
			<-ctx.Done()
			return ce.CreateResult{}, ctx.Err()
		}

		out, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    pol,
		})
		if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		if observedRemaining > 150*time.Millisecond {
			t.Fatalf("Create deadline was not clamped by WallDeadline (30ms): remaining=%v", observedRemaining)
		}
	})

	t.Run("fake_clock_past_wall_deadline_blocks_start", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		now := time.Date(2026, 11, 28, 2, 0, 0, 0, time.UTC)
		coord, err := ce.NewCoordinator(ce.CoordinatorConfig{
			Executor:  exec,
			Store:     store,
			Evidence:  &fakeEvidenceSink{},
			Redactor:  &fakeRedactor{},
			Now:       func() time.Time { return now },
			OpTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewCoordinator failed: %v", err)
		}

		pol := validPolicy()
		pol.Limits.WallDeadline = 10 * time.Second
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			// Advance fake clock past WallDeadline before Start.
			now = now.Add(15 * time.Second)
			exec.mu.Lock()
			defer exec.mu.Unlock()
			return ce.InspectResult{Instances: []ce.ObservedInstance{*exec.instances[req.InstanceID]}}, nil
		}

		out, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    pol,
		})
		if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("expired wall deadline before Start got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		if exec.count("Start") != 0 {
			t.Fatalf("Start must not be called after WallDeadline expired, calls=%v", exec.callLog())
		}
	})

	t.Run("cleanup_budget_expiry_keeps_uncertainty_visible", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		pol := validPolicy()
		pol.Limits.WallDeadline = 40 * time.Millisecond
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    pol,
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		exec.onWait = func(ctx context.Context, req ce.WaitRequest) (ce.WaitResult, error) {
			<-ctx.Done()
			return ce.WaitResult{}, ctx.Err()
		}

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("cleanup timeout got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		if out.Record.CleanupVerified || out.Record.TerminalProof || exec.count("Remove") != 0 {
			t.Fatalf("cleanup uncertainty must remain visible with zero Remove: %+v calls=%v", out.Record, exec.callLog())
		}
	})
}

func TestOutputBoundEnforcedAtWaitInterfaceAndCappedBeforeCopy(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	pol := validPolicy()
	pol.Limits.MaxOutputBytes = 16
	launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    pol,
	})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}

	// Simulate misbehaving backend returning oversized slice despite MaxOutputBytes request.
	oversized := []byte(strings.Repeat("A", 1024))
	var gotWaitMax int64
	exec.onWait = func(ctx context.Context, req ce.WaitRequest) (ce.WaitResult, error) {
		gotWaitMax = req.MaxOutputBytes
		exec.mu.Lock()
		exec.instances[req.InstanceID].State = ce.StateExited
		exec.instances[req.InstanceID].ExitCode = 0
		exec.mu.Unlock()
		return ce.WaitResult{
			InstanceID:  req.InstanceID,
			ExitCode:    0,
			Output:      oversized,
			OutputBytes: int64(len(oversized)),
		}, nil
	}

	out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
		Ownership:  validOwnership(),
		InstanceID: launched.Record.InstanceID,
	})
	if err != nil || out.Kind != ce.OutcomeRemoved {
		t.Fatalf("StopAndCleanup got (%s, %v), want (REMOVED, nil)", out.Kind, err)
	}
	if gotWaitMax != 16 {
		t.Fatalf("WaitRequest.MaxOutputBytes = %d, want 16", gotWaitMax)
	}
	if len(ev.retained) != 1 {
		t.Fatalf("expected 1 retained evidence item, got %d", len(ev.retained))
	}
	if len(ev.retained[0].Payload) != 16 || cap(ev.retained[0].Payload) != 16 || !ev.retained[0].Truncated || ev.retained[0].OutputBytes != 1024 {
		t.Fatalf("expected 16-byte capped payload (cap=16, truncated=true, outputBytes=1024), got len=%d cap=%d truncated=%v outputBytes=%d",
			len(ev.retained[0].Payload), cap(ev.retained[0].Payload), ev.retained[0].Truncated, ev.retained[0].OutputBytes)
	}
}

func TestWaitVsInspectExitCodeMismatchFailsClosed(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}

	// Wait reports exit code 0, while post-wait Inspect reports exit code 137.
	exec.onWait = func(ctx context.Context, req ce.WaitRequest) (ce.WaitResult, error) {
		exec.mu.Lock()
		exec.instances[req.InstanceID].State = ce.StateExited
		exec.instances[req.InstanceID].ExitCode = 137
		exec.mu.Unlock()
		return ce.WaitResult{
			InstanceID:  req.InstanceID,
			ExitCode:    0,
			Output:      []byte("ok"),
			OutputBytes: 2,
		}, nil
	}

	out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
		Ownership:  validOwnership(),
		InstanceID: launched.Record.InstanceID,
	})
	if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
		t.Fatalf("Wait vs Inspect exit code mismatch got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
	}
	if len(ev.retained) != 0 || exec.count("Remove") != 0 {
		t.Fatalf("contradictory exit code must block evidence retention and Remove: retained=%d calls=%v", len(ev.retained), exec.callLog())
	}
	rec := store.mustRecord(t, validOwnership().AttemptID)
	if rec.TerminalProof || rec.CleanupVerified || rec.State != ce.StateUnknown {
		t.Fatalf("expected StateUnknown without terminal proof, got %+v", rec)
	}
}

// ---- Follow-up Finding 1 tests: UNKNOWN/START and UNKNOWN/STOP stay fenced ----

func TestStopRefusesUnresolvedUnknownStartAndUnknownStopWithBarriers(t *testing.T) {
	t.Run("unknown_start_observing_created_blocks_stop", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		startEntered := make(chan struct{})
		releaseStart := make(chan struct{})
		exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
			close(startEntered)
			<-releaseStart
			// Start fails/times out while fake instance still observes CREATED.
			return ce.StartResult{}, context.DeadlineExceeded
		}

		launchDone := make(chan error, 1)
		go func() {
			_, err := coord.Launch(context.Background(), ce.LaunchRequest{
				Ownership: validOwnership(),
				Policy:    validPolicy(),
			})
			launchDone <- err
		}()
		<-startEntered
		close(releaseStart)
		if err := <-launchDone; !errors.Is(err, ce.ErrUnknownState) {
			t.Fatalf("Launch got %v, want ErrUnknownState", err)
		}

		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateUnknown || rec.LastIntent != ce.IntentStart {
			t.Fatalf("expected UNKNOWN/START, got %s/%s", rec.State, rec.LastIntent)
		}

		stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: rec.InstanceID,
		})
		if !errors.Is(stopErr, ce.ErrUnknownState) || stopOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("Stop on unresolved UNKNOWN/START got (%s, %v), want (UNKNOWN, ErrUnknownState)", stopOut.Kind, stopErr)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
			t.Fatalf("Stop/Remove must not run on unresolved UNKNOWN/START: %v", exec.callLog())
		}
	})

	t.Run("unknown_stop_observing_running_blocks_duplicate_stop", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		stopEntered := make(chan struct{})
		releaseStop := make(chan struct{})
		var once sync.Once
		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			once.Do(func() { close(stopEntered) })
			<-releaseStop
			// Lost Stop reply while fake instance still observes RUNNING.
			return ce.StopResult{}, context.DeadlineExceeded
		}

		stopDone := make(chan error, 1)
		go func() {
			_, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
				Ownership:  validOwnership(),
				InstanceID: launched.Record.InstanceID,
			})
			stopDone <- err
		}()
		<-stopEntered
		close(releaseStop)
		if err := <-stopDone; !errors.Is(err, ce.ErrUnknownState) {
			t.Fatalf("first Stop got %v, want ErrUnknownState", err)
		}

		// Reconcile seeing RUNNING must NOT clear UNKNOWN/STOP back to RUNNING.
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(recErr, ce.ErrUnknownState) || recOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile on UNKNOWN/STOP observing RUNNING got (%s, %v), want (UNKNOWN, ErrUnknownState)", recOut.Kind, recErr)
		}

		// Second StopAndCleanup must NOT issue a blind duplicate Stop.
		stop2Out, stop2Err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(stop2Err, ce.ErrUnknownState) || stop2Out.Kind != ce.OutcomeUnknown {
			t.Fatalf("second Stop on UNKNOWN/STOP got (%s, %v), want (UNKNOWN, ErrUnknownState)", stop2Out.Kind, stop2Err)
		}
		if exec.count("Stop") != 1 || exec.count("Remove") != 0 {
			t.Fatalf("expected exactly 1 Stop and 0 Remove, got %v", exec.callLog())
		}
	})
}

// ---- Follow-up Finding 2 tests: proof-based recovery of durable in-flight records ----

func TestCrashRecoveryOfDurableInFlightRecords(t *testing.T) {
	t.Run("durable_creating_without_instance_id_recovers_when_proved", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		// Simulate genuine writer death after persisting CREATING intent and before
		// persisting InstanceID or markUnknown.
		_, _ = store.CompareAndSwap(context.Background(), 0, ce.AttemptRecord{
			Version:         1,
			Ownership:       validOwnership(),
			State:           ce.StateCreating,
			LastIntent:      ce.IntentCreate,
			LastOperationID: "att-1-op-1",
			DesiredPolicy:   validPolicy(),
		})

		// Before backend has a proved instance, Reconcile must stay UNKNOWN and not mutate store.
		out1, err1 := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(err1, ce.ErrUnknownState) || out1.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile on CREATING without backend proof got (%s, %v), want (UNKNOWN, ErrUnknownState)", out1.Kind, err1)
		}
		if rec := store.mustRecord(t, validOwnership().AttemptID); rec.State != ce.StateCreating || rec.Version != 1 {
			t.Fatalf("CREATING without proof must stay fenced at v1, got %+v", rec)
		}

		// Once backend positively shows the owned CREATED instance settled for op-1, Reconcile recovers it.
		exec.mu.Lock()
		created := exec.createLocal(ce.CreateRequest{OperationID: "att-1-op-1", Ownership: validOwnership(), Policy: validPolicy()})
		exec.mu.Unlock()

		out2, err2 := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if err2 != nil || out2.Kind != ce.OutcomeCreated || out2.Record.InstanceID != created.InstanceID {
			t.Fatalf("Reconcile on CREATING with scoped proof got (%s, %v, id=%q), want (CREATED, nil, %q)", out2.Kind, err2, out2.Record.InstanceID, created.InstanceID)
		}
		if exec.count("Create") != 0 || exec.count("Start") != 0 {
			t.Fatalf("recovery must not reissue Create/Start: %v", exec.callLog())
		}
	})

	t.Run("durable_removing_after_terminal_cas_failure_recovers_only_with_absence_proof", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		// Fail the terminal REMOVING -> REMOVED CAS so durable REMOVING remains.
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateRemoved {
				return errors.New("terminal journal write failed")
			}
			return nil
		}
		stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(stopErr, ce.ErrJournalWriteFailed) || stopOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("StopAndCleanup with terminal CAS failure got (%s, %v), want (UNKNOWN, ErrJournalWriteFailed)", stopOut.Kind, stopErr)
		}
		mid := store.mustRecord(t, validOwnership().AttemptID)
		if mid.State != ce.StateRemoving || !mid.EvidenceRetained || mid.TerminalProof {
			t.Fatalf("expected durable REMOVING with EvidenceRetained=true and TerminalProof=false, got %+v", mid)
		}
		store.casHook = nil

		// Without authoritative absence proof, Reconcile stays UNKNOWN and does not reissue Remove.
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			return ce.InspectResult{}, nil
		}
		noProofOut, noProofErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(noProofErr, ce.ErrCleanupUnverified) || noProofOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile on REMOVING without proof got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", noProofOut.Kind, noProofErr)
		}
		if exec.count("Remove") != 1 {
			t.Fatalf("Reconcile must not blind-reissue Remove: %v", exec.callLog())
		}

		// With authoritative scoped absence proof, Reconcile recovers to REMOVED.
		exec.onInspect = nil
		okOut, okErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if okErr != nil || okOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("Reconcile on REMOVING with absence proof got (%s, %v), want (REMOVED, nil)", okOut.Kind, okErr)
		}
		if !okOut.Record.EvidenceRetained || !okOut.Record.CleanupVerified || !okOut.Record.TerminalProof {
			t.Fatalf("expected full terminal proof after REMOVING recovery: %+v", okOut.Record)
		}
		if exec.count("Remove") != 1 {
			t.Fatalf("expected still 1 Remove after recovery, got %d", exec.count("Remove"))
		}
	})

	t.Run("deadline_expiry_alone_never_proves_settlement", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		_, _ = store.CompareAndSwap(context.Background(), 0, ce.AttemptRecord{
			Version:       1,
			Ownership:     validOwnership(),
			State:         ce.StateCreating,
			LastIntent:    ce.IntentCreate,
			DesiredPolicy: validPolicy(),
			Deadline:      time.Date(2026, 11, 28, 1, 0, 0, 0, time.UTC), // already expired vs fixedNow 02:00
		})

		out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("expired deadline without proof got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.TerminalProof || rec.State != ce.StateCreating {
			t.Fatalf("deadline expiry alone must not settle CREATING: %+v", rec)
		}
	})
}

// ---- Follow-up Finding 3 tests: EXITED cleanup without redundant Stop & safe retry ----

func TestNaturalExitReconcileThenCleanupWithoutRedundantStop(t *testing.T) {
	exec := newFakeExecutor()
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	coord := newTestCoordinator(t, exec, store, ev)

	launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
		Ownership: validOwnership(),
		Policy:    validPolicy(),
	})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}

	// Simulate natural workload exit on backend.
	exec.mu.Lock()
	exec.instances[launched.Record.InstanceID].State = ce.StateExited
	exec.instances[launched.Record.InstanceID].ExitCode = 0
	exec.mu.Unlock()

	recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
	if recErr != nil || recOut.Kind != ce.OutcomeExited || recOut.Record.State != ce.StateExited {
		t.Fatalf("Reconcile natural exit got (%s, %v), want (EXITED, nil)", recOut.Kind, recErr)
	}

	stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
		Ownership:  validOwnership(),
		InstanceID: launched.Record.InstanceID,
	})
	if stopErr != nil || stopOut.Kind != ce.OutcomeRemoved {
		t.Fatalf("cleanup of EXITED attempt got (%s, %v), want (REMOVED, nil)", stopOut.Kind, stopErr)
	}
	if exec.count("Stop") != 0 {
		t.Fatalf("cleanup of EXITED attempt must not issue redundant Stop, calls=%v", exec.callLog())
	}
	if exec.count("Wait") != 1 || exec.count("Remove") != 1 || len(ev.retained) != 1 {
		t.Fatalf("expected 1 Wait, 1 Remove, 1 evidence; calls=%v retained=%d", exec.callLog(), len(ev.retained))
	}
	if !stopOut.Record.EvidenceRetained || !stopOut.Record.CleanupVerified || !stopOut.Record.TerminalProof {
		t.Fatalf("expected full terminal proof after EXITED cleanup: %+v", stopOut.Record)
	}
}

func TestExitedCleanupRetryAfterEvidenceOrRemoveIntentFailure(t *testing.T) {
	setupExited := func(t *testing.T) (*ce.Coordinator, *fakeExecutor, *fakeStore, *fakeEvidenceSink, string) {
		t.Helper()
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		exec.mu.Lock()
		exec.instances[launched.Record.InstanceID].State = ce.StateExited
		exec.instances[launched.Record.InstanceID].ExitCode = 0
		exec.mu.Unlock()
		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); err != nil || out.Kind != ce.OutcomeExited {
			t.Fatalf("setup Reconcile got (%s, %v), want (EXITED, nil)", out.Kind, err)
		}
		return coord, exec, store, ev, launched.Record.InstanceID
	}

	t.Run("retry_after_evidence_retention_failure", func(t *testing.T) {
		coord, exec, store, ev, id := setupExited(t)
		ev.err = errors.New("transient evidence outage")

		out1, err1 := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if !errors.Is(err1, ce.ErrEvidenceRetentionFailed) || out1.Kind != ce.OutcomeUnknown {
			t.Fatalf("first cleanup got (%s, %v), want (UNKNOWN, ErrEvidenceRetentionFailed)", out1.Kind, err1)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
			t.Fatalf("expected 0 Stop and 0 Remove on evidence failure, calls=%v", exec.callLog())
		}
		if rec := store.mustRecord(t, validOwnership().AttemptID); rec.TerminalProof || rec.EvidenceRetained {
			t.Fatalf("unexpected proof flags after evidence failure: %+v", rec)
		}

		ev.err = nil
		out2, err2 := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if err2 != nil || out2.Kind != ce.OutcomeRemoved {
			t.Fatalf("retry cleanup got (%s, %v), want (REMOVED, nil)", out2.Kind, err2)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 1 || len(ev.retained) != 1 {
			t.Fatalf("expected 0 Stop, 1 Remove, 1 retained; calls=%v retained=%d", exec.callLog(), len(ev.retained))
		}
	})

	t.Run("retry_after_remove_intent_cas_failure", func(t *testing.T) {
		coord, exec, store, ev, id := setupExited(t)
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateRemoving {
				return errors.New("transient journal error")
			}
			return nil
		}

		out1, err1 := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if !errors.Is(err1, ce.ErrJournalWriteFailed) || out1.Kind != ce.OutcomeUnknown {
			t.Fatalf("first cleanup got (%s, %v), want (UNKNOWN, ErrJournalWriteFailed)", out1.Kind, err1)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
			t.Fatalf("Remove must not run when remove-intent CAS failed, calls=%v", exec.callLog())
		}

		store.casHook = nil
		out2, err2 := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if err2 != nil || out2.Kind != ce.OutcomeRemoved {
			t.Fatalf("retry cleanup got (%s, %v), want (REMOVED, nil)", out2.Kind, err2)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 1 || len(ev.retained) == 0 {
			t.Fatalf("expected 0 Stop, 1 Remove, retained evidence; calls=%v retained=%d", exec.callLog(), len(ev.retained))
		}
	})
}

// ---- Follow-up Finding 4 tests: expired fence after intent CAS dispatches zero mutations ----

func TestExpiredFenceAfterIntentCASDispatchesZeroMutations(t *testing.T) {
	t.Run("create_intent_cas_advances_clock_past_wall_deadline", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		now := time.Date(2026, 11, 28, 2, 0, 0, 0, time.UTC)
		coord, err := ce.NewCoordinator(ce.CoordinatorConfig{
			Executor:  exec,
			Store:     store,
			Evidence:  &fakeEvidenceSink{},
			Redactor:  &fakeRedactor{},
			Now:       func() time.Time { return now },
			OpTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewCoordinator failed: %v", err)
		}

		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateCreating {
				now = now.Add(time.Minute) // expire WallDeadline right as intent persists
			}
			return nil
		}

		out, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if !errors.Is(err, ce.ErrNoLaunchRefused) || out.Kind != ce.OutcomeNoLaunch {
			t.Fatalf("expired fence after Create CAS got (%s, %v), want (NO_LAUNCH, ErrNoLaunchRefused)", out.Kind, err)
		}
		if exec.count("Create") != 0 || exec.count("Start") != 0 {
			t.Fatalf("expired fence must dispatch zero Create/Start calls, got %v", exec.callLog())
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateNoLaunch || rec.LastIntent != ce.IntentCreate || rec.LastDispatch != ce.DispatchNotDispatched || !rec.NoLaunchProof {
			t.Fatalf("expected durable NO_LAUNCH/NOT_DISPATCHED proof, got %+v", rec)
		}
		if rec.LastOperationID == "" || rec.NotDispatchedIntent != ce.IntentCreate || rec.NotDispatchedOperationID != rec.LastOperationID {
			t.Fatalf("expected non-dispatch bound to the create operation, got %+v", rec)
		}
	})

	t.Run("start_intent_cas_cancels_caller_context", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		ctx, cancel := context.WithCancel(context.Background())
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStarting {
				cancel()
			}
			return nil
		}

		out, err := coord.Launch(ctx, ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err == nil || out.Kind != ce.OutcomeCreated {
			t.Fatalf("cancelled fence after Start CAS got (%s, %v), want (CREATED, non-nil err)", out.Kind, err)
		}
		if exec.count("Start") != 0 {
			t.Fatalf("cancelled fence must dispatch zero Start calls, got %v", exec.callLog())
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateCreated || rec.LastIntent != ce.IntentCreate || rec.LastDispatch != ce.DispatchSettled || rec.NotDispatchedIntent != ce.IntentStart || rec.NoLaunchProof {
			t.Fatalf("expected restored CREATED with settled Create and recorded unsent Start, got %+v", rec)
		}
	})

	t.Run("stop_intent_cas_cancels_caller_context", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStopping {
				cancel()
			}
			return nil
		}

		out, err := coord.StopAndCleanup(ctx, ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if err == nil || out.Kind != ce.OutcomeRunning {
			t.Fatalf("cancelled fence after Stop CAS got (%s, %v), want (RUNNING, non-nil err)", out.Kind, err)
		}
		if exec.count("Stop") != 0 || exec.count("Remove") != 0 {
			t.Fatalf("cancelled fence must dispatch zero Stop/Remove calls, got %v", exec.callLog())
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateRunning || rec.LastIntent != ce.IntentStart || rec.LastDispatch != ce.DispatchSettled || rec.NotDispatchedIntent != ce.IntentStop {
			t.Fatalf("expected restored RUNNING with settled Start and recorded unsent Stop, got %+v", rec)
		}
	})

	t.Run("remove_intent_cas_cancels_caller_context", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateRemoving {
				cancel()
			}
			return nil
		}

		out, err := coord.StopAndCleanup(ctx, ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeExited {
			t.Fatalf("cancelled fence after Remove CAS got (%s, %v), want (EXITED, ErrCleanupUnverified)", out.Kind, err)
		}
		if exec.count("Remove") != 0 {
			t.Fatalf("cancelled fence must dispatch zero Remove calls, got %v", exec.callLog())
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateExited || rec.LastIntent != ce.IntentStop || rec.LastDispatch != ce.DispatchSettled || rec.NotDispatchedIntent != ce.IntentRemove || !rec.EvidenceRetained || rec.TerminalProof {
			t.Fatalf("expected restored EXITED with settled Stop, recorded unsent Remove and EvidenceRetained=true, got %+v", rec)
		}
	})
}

// ---- Priority A tests: Known non-dispatch, recovery, fresh cleanup & retry admission ----

func TestKnownNonDispatchRecoveryAndFreshCleanup(t *testing.T) {
	t.Run("unsent_create_durable_proof_admits_retry_while_missing_proof_blocks", func(t *testing.T) {
		// Case 1: durable non-dispatch proof succeeds -> NO_LAUNCH + CanAdmitRetry == nil.
		exec1 := newFakeExecutor()
		store1 := newFakeStore()
		coord1 := newTestCoordinator(t, exec1, store1, &fakeEvidenceSink{})
		ctx1, cancel1 := context.WithCancel(context.Background())
		store1.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateCreating {
				cancel1()
			}
			return nil
		}
		out1, err1 := coord1.Launch(ctx1, ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err1, ce.ErrNoLaunchRefused) || out1.Kind != ce.OutcomeNoLaunch {
			t.Fatalf("unsent Create got (%s, %v), want (NO_LAUNCH, ErrNoLaunchRefused)", out1.Kind, err1)
		}
		if exec1.count("Create") != 0 {
			t.Fatalf("expected zero Create calls, got %v", exec1.callLog())
		}
		rec1 := store1.mustRecord(t, validOwnership().AttemptID)
		if err := ce.CanAdmitRetry(rec1); err != nil {
			t.Fatalf("durable NO_LAUNCH proof must admit retry, got %v", err)
		}

		// Case 2: non-dispatch proof write fails -> retains CREATING fence, blocks retry.
		exec2 := newFakeExecutor()
		store2 := newFakeStore()
		coord2 := newTestCoordinator(t, exec2, store2, &fakeEvidenceSink{})
		ctx2, cancel2 := context.WithCancel(context.Background())
		store2.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateCreating {
				cancel2()
				return nil
			}
			if next.State == ce.StateNoLaunch {
				return errors.New("proof write failed")
			}
			return nil
		}
		out2, err2 := coord2.Launch(ctx2, ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err2, ce.ErrUnknownState) || out2.Kind != ce.OutcomeUnknown {
			t.Fatalf("failed Create non-dispatch proof write got (%s, %v), want (UNKNOWN, ErrUnknownState)", out2.Kind, err2)
		}
		rec2 := store2.mustRecord(t, validOwnership().AttemptID)
		if rec2.State != ce.StateCreating || rec2.NoLaunchProof {
			t.Fatalf("expected CREATING fence retained on proof write failure, got %+v", rec2)
		}
		if err := ce.CanAdmitRetry(rec2); err == nil {
			t.Fatalf("missing non-dispatch proof write must block retry admission")
		}
	})

	t.Run("unsent_start_retains_created_cleanup_obligation_and_blocks_retry_until_cleaned", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		ctx, cancel := context.WithCancel(context.Background())
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStarting {
				cancel()
			}
			return nil
		}
		out, err := coord.Launch(ctx, ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err == nil || out.Kind != ce.OutcomeCreated {
			t.Fatalf("unsent Start got (%s, %v), want (CREATED, err)", out.Kind, err)
		}
		if exec.count("Create") != 1 || exec.count("Start") != 0 {
			t.Fatalf("expected 1 Create and 0 Start, got %v", exec.callLog())
		}
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if err := ce.CanAdmitRetry(rec); err == nil {
			t.Fatalf("created container with skipped Start must NOT admit retry before cleanup")
		}

		// Fresh cleanup finishes the created container once and then admits retry.
		store.casHook = nil
		stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: rec.InstanceID,
		})
		if stopErr != nil || stopOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("cleanup after unsent Start got (%s, %v), want (REMOVED, nil)", stopOut.Kind, stopErr)
		}
		if err := ce.CanAdmitRetry(stopOut.Record); err != nil {
			t.Fatalf("verified cleanup receipt must admit retry, got %v", err)
		}
	})

	t.Run("unsent_stop_and_unsent_remove_allow_fresh_cleanup_once_and_missing_proof_stays_fenced", func(t *testing.T) {
		// Unsent Stop -> restored RUNNING -> fresh StopAndCleanup executes Stop & Remove once.
		exec1 := newFakeExecutor()
		store1 := newFakeStore()
		ev1 := &fakeEvidenceSink{}
		coord1 := newTestCoordinator(t, exec1, store1, ev1)
		launched1, err := coord1.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		ctx1, cancel1 := context.WithCancel(context.Background())
		store1.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStopping {
				cancel1()
			}
			return nil
		}
		if out, err := coord1.StopAndCleanup(ctx1, ce.StopRequest{Ownership: validOwnership(), InstanceID: launched1.Record.InstanceID}); err == nil || out.Kind != ce.OutcomeRunning {
			t.Fatalf("unsent Stop got (%s, %v), want (RUNNING, err)", out.Kind, err)
		}
		if exec1.count("Stop") != 0 {
			t.Fatalf("expected 0 Stop calls on unsent Stop, got %v", exec1.callLog())
		}
		store1.casHook = nil
		ok1, err1 := coord1.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched1.Record.InstanceID})
		if err1 != nil || ok1.Kind != ce.OutcomeRemoved {
			t.Fatalf("fresh StopAndCleanup after unsent Stop got (%s, %v), want (REMOVED, nil)", ok1.Kind, err1)
		}
		if exec1.count("Stop") != 1 || exec1.count("Remove") != 1 {
			t.Fatalf("expected 1 Stop and 1 Remove, got %v", exec1.callLog())
		}

		// Unsent Remove -> restored EXITED (EvidenceRetained=true) -> fresh cleanup executes Remove once with 0 extra Stop.
		exec2 := newFakeExecutor()
		store2 := newFakeStore()
		ev2 := &fakeEvidenceSink{}
		coord2 := newTestCoordinator(t, exec2, store2, ev2)
		launched2, err := coord2.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		ctx2, cancel2 := context.WithCancel(context.Background())
		store2.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateRemoving {
				cancel2()
			}
			return nil
		}
		if out, err := coord2.StopAndCleanup(ctx2, ce.StopRequest{Ownership: validOwnership(), InstanceID: launched2.Record.InstanceID}); !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeExited {
			t.Fatalf("unsent Remove got (%s, %v), want (EXITED, ErrCleanupUnverified)", out.Kind, err)
		}
		if exec2.count("Remove") != 0 || exec2.count("Stop") != 1 {
			t.Fatalf("expected 1 Stop and 0 Remove on unsent Remove, got %v", exec2.callLog())
		}
		store2.casHook = nil
		ok2, err2 := coord2.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched2.Record.InstanceID})
		if err2 != nil || ok2.Kind != ce.OutcomeRemoved {
			t.Fatalf("fresh cleanup after unsent Remove got (%s, %v), want (REMOVED, nil)", ok2.Kind, err2)
		}
		if exec2.count("Stop") != 1 || exec2.count("Remove") != 1 || len(ev2.retained) != 1 {
			t.Fatalf("expected 1 Stop, 1 Remove, 1 logical evidence; calls=%v retained=%d", exec2.callLog(), len(ev2.retained))
		}

		// Missing proof write on unsent Stop keeps STOPPING fence and blocks second Stop.
		exec3 := newFakeExecutor()
		store3 := newFakeStore()
		coord3 := newTestCoordinator(t, exec3, store3, &fakeEvidenceSink{})
		launched3, err := coord3.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		ctx3, cancel3 := context.WithCancel(context.Background())
		store3.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStopping {
				cancel3()
				return nil
			}
			if next.NotDispatchedIntent == ce.IntentStop {
				return errors.New("proof write failed")
			}
			return nil
		}
		if out, err := coord3.StopAndCleanup(ctx3, ce.StopRequest{Ownership: validOwnership(), InstanceID: launched3.Record.InstanceID}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("missing Stop non-dispatch proof got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		store3.casHook = nil
		if out, err := coord3.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched3.Record.InstanceID}); !errors.Is(err, ce.ErrConcurrentMutation) || out.Kind != ce.OutcomeDenied {
			t.Fatalf("second Stop while STOPPING fence retained got (%s, %v), want (DENIED, ErrConcurrentMutation)", out.Kind, err)
		}
	})
}

// ---- Priority B tests: Protective cleanup during policy drift ----

func TestProtectiveCleanupDuringPolicyDrift(t *testing.T) {
	t.Run("lost_start_with_policy_drift_permits_cleanup_only", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		// Start runs remotely, drifts effective policy, and loses reply.
		exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
			exec.mu.Lock()
			inst := exec.instances[req.InstanceID]
			inst.State = ce.StateRunning
			inst.Policy.Privileged = true
			inst.Settlement = &ce.SettlementProof{Confirmed: true, OperationID: req.OperationID, Intent: ce.IntentStart, Ownership: req.Ownership, InstanceID: req.InstanceID}
			exec.mu.Unlock()
			return ce.StartResult{}, context.DeadlineExceeded
		}
		launchOut, launchErr := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if !errors.Is(launchErr, ce.ErrUnknownState) || launchOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("Launch got (%s, %v), want (UNKNOWN, ErrUnknownState)", launchOut.Kind, launchErr)
		}

		// Reconcile proves settled owned RUNNING instance with policy drift -> CLEANUP_ONLY, zero Start.
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(recErr, ce.ErrEffectivePolicyMismatch) || recOut.Kind != ce.OutcomeCleanupOnly {
			t.Fatalf("Reconcile drifted running got (%s, %v), want (CLEANUP_ONLY, ErrEffectivePolicyMismatch)", recOut.Kind, recErr)
		}
		if !recOut.Record.PolicyDrift || recOut.Record.State != ce.StateRunning {
			t.Fatalf("expected StateRunning with PolicyDrift=true, got %+v", recOut.Record)
		}
		if exec.count("Start") != 1 {
			t.Fatalf("Reconcile must never issue Start, calls=%v", exec.callLog())
		}

		// Protective cleanup completes cleanly on the drifted owned instance.
		stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: recOut.Record.InstanceID,
		})
		if stopErr != nil || stopOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("protective cleanup on drifted running instance got (%s, %v), want (REMOVED, nil)", stopOut.Kind, stopErr)
		}
		if err := ce.CanAdmitRetry(stopOut.Record); err != nil {
			t.Fatalf("verified protective cleanup must admit retry, got %v", err)
		}
	})

	t.Run("lost_stop_with_policy_drift_finishes_cleanup_without_redundant_stop", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		// Stop succeeds remotely (container exits with drifted policy), then reply is lost.
		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			exec.mu.Lock()
			inst := exec.instances[req.InstanceID]
			inst.State = ce.StateExited
			inst.ExitCode = 0
			inst.Policy.Privileged = true
			inst.Settlement = &ce.SettlementProof{Confirmed: true, OperationID: req.OperationID, Intent: ce.IntentStop, Ownership: req.Ownership, InstanceID: req.InstanceID}
			exec.mu.Unlock()
			return ce.StopResult{}, context.DeadlineExceeded
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("lost Stop got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}

		// Reconcile proves owned EXITED despite policy drift.
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if recErr != nil || recOut.Kind != ce.OutcomeExited || !recOut.Record.PolicyDrift {
			t.Fatalf("Reconcile drifted exited got (%s, %v, drift=%v), want (EXITED, nil, true)", recOut.Kind, recErr, recOut.Record.PolicyDrift)
		}

		// Cleanup finishes evidence + Remove without issuing a redundant Stop.
		exec.onStop = nil
		cleanOut, cleanErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if cleanErr != nil || cleanOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("cleanup after drifted lost Stop got (%s, %v), want (REMOVED, nil)", cleanOut.Kind, cleanErr)
		}
		if exec.count("Stop") != 1 || exec.count("Remove") != 1 {
			t.Fatalf("expected 1 total Stop (no redundant Stop) and 1 Remove, got %v", exec.callLog())
		}
	})

	t.Run("unsettled_lost_stop_and_foreign_or_stale_generation_with_drift_stay_closed", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{
			Ownership: validOwnership(),
			Policy:    validPolicy(),
		})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			exec.mu.Lock()
			exec.instances[req.InstanceID].Policy.Privileged = true
			exec.mu.Unlock()
			return ce.StopResult{}, context.DeadlineExceeded
		}
		_, _ = coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})

		// Still RUNNING with drift -> unsettled lost Stop stays UNKNOWN, zero extra Stop/Remove.
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(recErr, ce.ErrUnknownState) || recOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("unsettled lost Stop with drift got (%s, %v), want (UNKNOWN, ErrUnknownState)", recOut.Kind, recErr)
		}

		// Stale backend generation with drift -> DENIED, zero foreign Stop/Remove.
		exec.mu.Lock()
		exec.instances[launched.Record.InstanceID].Ownership.BackendGeneration = 999
		exec.mu.Unlock()
		staleOut, staleErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(staleErr, ce.ErrIdentityMismatch) || staleOut.Kind != ce.OutcomeDenied {
			t.Fatalf("stale generation with drift got (%s, %v), want (DENIED, ErrIdentityMismatch)", staleOut.Kind, staleErr)
		}
		if exec.count("Stop") != 1 || exec.count("Remove") != 0 || exec.count("Start") != 1 {
			t.Fatalf("unexpected mutations on unsettled/stale drift cases: %v", exec.callLog())
		}
	})
}

// ---- Priority C tests: Idempotent durable evidence & cleanup receipt ----

func TestIdempotentDurableEvidenceAndCleanupReceipt(t *testing.T) {
	setupExited := func(t *testing.T) (*ce.Coordinator, *fakeExecutor, *fakeStore, *fakeEvidenceSink, string) {
		t.Helper()
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		exec.mu.Lock()
		exec.instances[launched.Record.InstanceID].State = ce.StateExited
		exec.instances[launched.Record.InstanceID].ExitCode = 0
		exec.mu.Unlock()
		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); err != nil || out.Kind != ce.OutcomeExited {
			t.Fatalf("Reconcile setup got (%s, %v)", out.Kind, err)
		}
		return coord, exec, store, ev, launched.Record.InstanceID
	}

	t.Run("concurrent_exited_cleanup_produces_one_logical_evidence_and_one_remove", func(t *testing.T) {
		coord, exec, _, ev, id := setupExited(t)

		// Synchronize both callers inside Retain so both race to commit StateRemoving.
		bothInRetain := make(chan struct{})
		var mu sync.Mutex
		inRetain := 0
		ev.retainHook = func(ctx context.Context, item ce.BoundedEvidence) (ce.EvidenceReceipt, error, bool) {
			mu.Lock()
			inRetain++
			if inRetain == 2 {
				close(bothInRetain)
			}
			mu.Unlock()
			select {
			case <-bothInRetain:
			case <-ctx.Done():
				return ce.EvidenceReceipt{}, ctx.Err(), true
			}
			return ce.EvidenceReceipt{}, nil, false // fall through to idempotent sink
		}

		type res struct {
			out ce.Outcome
			err error
		}
		ch := make(chan res, 2)
		for i := 0; i < 2; i++ {
			go func() {
				out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
				ch <- res{out: out, err: err}
			}()
		}
		r1, r2 := <-ch, <-ch
		removedCount := 0
		conflictCount := 0
		for _, r := range []res{r1, r2} {
			if r.err == nil && r.out.Kind == ce.OutcomeRemoved {
				removedCount++
			} else if errors.Is(r.err, ce.ErrConcurrentMutation) || errors.Is(r.err, ce.ErrStaleState) {
				conflictCount++
			} else {
				t.Fatalf("unexpected concurrent EXITED cleanup outcome: (%s, %v)", r.out.Kind, r.err)
			}
		}
		if removedCount != 1 || conflictCount != 1 {
			t.Fatalf("got removed=%d conflict=%d, want 1 and 1", removedCount, conflictCount)
		}
		if len(ev.retained) != 1 || exec.count("Remove") != 1 || exec.count("Stop") != 0 {
			t.Fatalf("expected 1 logical evidence, 1 Remove, 0 Stop; retained=%d calls=%v", len(ev.retained), exec.callLog())
		}
	})

	t.Run("lost_journal_after_retain_replays_idempotently_and_blocks_conflicts_or_missing_durability", func(t *testing.T) {
		coord, exec, store, ev, id := setupExited(t)

		// Fail remove-intent CAS after Retain commits -> retry replays exact same EvidenceID/ContentDigest.
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateRemoving {
				return errors.New("lost journal response after retain")
			}
			return nil
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id}); !errors.Is(err, ce.ErrJournalWriteFailed) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("lost journal after Retain got (%s, %v), want (UNKNOWN, ErrJournalWriteFailed)", out.Kind, err)
		}
		if len(ev.retained) != 1 || exec.count("Remove") != 0 {
			t.Fatalf("expected 1 logical evidence and 0 Remove, retained=%d calls=%v", len(ev.retained), exec.callLog())
		}

		// Conflicting content on retry must fail with ErrEvidenceConflict and block Remove.
		exec.waitOutput = []byte("TAMPERED-OUTPUT")
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id}); !errors.Is(err, ce.ErrEvidenceConflict) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("conflicting replay got (%s, %v), want (UNKNOWN, ErrEvidenceConflict)", out.Kind, err)
		}
		if exec.count("Remove") != 0 {
			t.Fatalf("conflicting evidence must block Remove: %v", exec.callLog())
		}

		// Non-durable receipt must block Remove.
		exec.waitOutput = []byte("inert-fixture-ok\n")
		ev.retainHook = func(ctx context.Context, item ce.BoundedEvidence) (ce.EvidenceReceipt, error, bool) {
			return ce.EvidenceReceipt{
				EvidenceID:    item.EvidenceID,
				ContentDigest: item.ContentDigest,
				ProofRef:      "ev-proof-1",
				Durable:       false,
			}, nil, true
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id}); !errors.Is(err, ce.ErrEvidenceRetentionFailed) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("non-durable receipt got (%s, %v), want (UNKNOWN, ErrEvidenceRetentionFailed)", out.Kind, err)
		}
		if exec.count("Remove") != 0 {
			t.Fatalf("non-durable receipt must block Remove: %v", exec.callLog())
		}

		// Exact replay succeeds with 1 logical record, 1 Remove, and valid CleanupReceipt.
		ev.retainHook = nil
		store.casHook = nil
		okOut, okErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if okErr != nil || okOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("exact replay cleanup got (%s, %v), want (REMOVED, nil)", okOut.Kind, okErr)
		}
		if len(ev.retained) != 1 || exec.count("Remove") != 1 {
			t.Fatalf("expected 1 logical evidence and 1 Remove, retained=%d calls=%v", len(ev.retained), exec.callLog())
		}
		if err := ce.CanAdmitRetry(okOut.Record); err != nil {
			t.Fatalf("valid cleanup receipt must admit retry, got %v", err)
		}

		// Tampered CleanupReceipt must block retry admission.
		tampered := okOut.Record
		tampered.CleanupReceipt = "sha256:" + strings.Repeat("0", 64)
		if err := ce.CanAdmitRetry(tampered); err == nil {
			t.Fatalf("mismatched CleanupReceipt must block retry admission")
		}
	})
}

// ---- Review Finding 1 tests: operation-bound settlement proof ----

func TestReconcileRequiresMatchingOperationSettlementProof(t *testing.T) {
	t.Run("natural_exit_during_pending_stop_stays_fenced_with_barrier", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		stopEntered := make(chan struct{})
		releaseStop := make(chan struct{})
		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			// Before Stop executes, simulate natural exit (Settlement still belongs to earlier Start op!).
			exec.mu.Lock()
			exec.instances[req.InstanceID].State = ce.StateExited
			exec.instances[req.InstanceID].ExitCode = 0
			exec.mu.Unlock()
			close(stopEntered)
			<-releaseStop
			exec.mu.Lock()
			exec.instances[req.InstanceID].Settlement = &ce.SettlementProof{
				Confirmed:   true,
				OperationID: req.OperationID,
				Intent:      ce.IntentStop,
				Ownership:   req.Ownership,
				InstanceID:  req.InstanceID,
			}
			exec.mu.Unlock()
			return ce.StopResult{InstanceID: req.InstanceID}, nil
		}

		stopDone := make(chan error, 1)
		go func() {
			_, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
				Ownership:  validOwnership(),
				InstanceID: launched.Record.InstanceID,
			})
			stopDone <- err
		}()

		<-stopEntered

		// Container observes EXITED, but Stop operation has NOT settled yet -> Reconcile must keep STOPPING fenced.
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(recErr, ce.ErrConcurrentMutation) || recOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile with natural exit during pending Stop got (%s, %v), want (UNKNOWN, ErrConcurrentMutation)", recOut.Kind, recErr)
		}
		if rec := store.mustRecord(t, validOwnership().AttemptID); rec.State != ce.StateStopping {
			t.Fatalf("STOPPING fence was overwritten before Stop settled: %+v", rec)
		}
		if exec.count("Remove") != 0 {
			t.Fatalf("Remove must not run while Stop is unsettled: %v", exec.callLog())
		}

		close(releaseStop)
		if err := <-stopDone; err != nil {
			t.Fatalf("in-flight StopAndCleanup should finish cleanly after barrier release: %v", err)
		}
	})

	t.Run("stale_or_absent_settlement_blocks_start_and_remove_recovery_healthy_and_drifted", func(t *testing.T) {
		for _, drifted := range []bool{false, true} {
			name := "healthy"
			if drifted {
				name = "drifted"
			}
			t.Run(name, func(t *testing.T) {
				exec := newFakeExecutor()
				store := newFakeStore()
				coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

				var capturedStartOp string
				exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
					capturedStartOp = req.OperationID
					exec.mu.Lock()
					inst := exec.instances[req.InstanceID]
					inst.State = ce.StateRunning
					inst.Policy.Privileged = drifted
					// Leave Settlement pointing at stale Create op (does NOT match capturedStartOp).
					exec.mu.Unlock()
					return ce.StartResult{}, context.DeadlineExceeded
				}
				_, _ = coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})

				// Stale SettlementProof must keep UNKNOWN/START fenced.
				staleOut, staleErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
				if !errors.Is(staleErr, ce.ErrUnknownState) || staleOut.Kind != ce.OutcomeUnknown {
					t.Fatalf("stale SettlementProof got (%s, %v), want (UNKNOWN, ErrUnknownState)", staleOut.Kind, staleErr)
				}

				// Matching OperationID settlement unlocks recovery (RUNNING or CLEANUP_ONLY).
				exec.mu.Lock()
				for _, inst := range exec.instances {
					inst.Settlement = &ce.SettlementProof{
						Confirmed:   true,
						OperationID: capturedStartOp,
						Intent:      ce.IntentStart,
						Ownership:   validOwnership(),
						InstanceID:  inst.InstanceID,
					}
				}
				exec.mu.Unlock()
				okOut, okErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
				if drifted {
					if !errors.Is(okErr, ce.ErrEffectivePolicyMismatch) || okOut.Kind != ce.OutcomeCleanupOnly {
						t.Fatalf("matching drifted settlement got (%s, %v), want (CLEANUP_ONLY, ErrEffectivePolicyMismatch)", okOut.Kind, okErr)
					}
				} else {
					if okErr != nil || okOut.Kind != ce.OutcomeRunning {
						t.Fatalf("matching healthy settlement got (%s, %v), want (RUNNING, nil)", okOut.Kind, okErr)
					}
				}
			})
		}

		// Stale AbsenceProof.OperationID blocks Remove recovery.
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		exec.onRemove = func(ctx context.Context, req ce.RemoveRequest) (ce.RemoveResult, error) {
			exec.mu.Lock()
			if inst, ok := exec.instances[req.InstanceID]; ok {
				exec.removed[req.InstanceID] = removedEntry{ownership: inst.Ownership, operationID: "stale-op-0"}
				delete(exec.instances, req.InstanceID)
			}
			exec.mu.Unlock()
			return ce.RemoveResult{}, context.DeadlineExceeded
		}
		_, _ = coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		badOut, badErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(badErr, ce.ErrCleanupUnverified) || badOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("stale AbsenceProof OperationID got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", badOut.Kind, badErr)
		}
	})
}

// ---- Review Finding 2 tests: unsent protective Stop preserves Create context & lost Create drift ----

func TestUnsentProtectiveStopPreservesCreateContextAndLostCreateDriftRecovers(t *testing.T) {
	t.Run("unsent_protective_stop_on_unknown_create_preserves_context_and_retries_once", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
			exec.mu.Lock()
			defer exec.mu.Unlock()
			res := exec.createLocal(req)
			exec.instances[res.InstanceID].Policy.Privileged = true
			return res, nil
		}
		launchOut, launchErr := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(launchErr, ce.ErrEffectivePolicyMismatch) || launchOut.Kind != ce.OutcomeDenied {
			t.Fatalf("Launch got (%s, %v), want (DENIED, ErrEffectivePolicyMismatch)", launchOut.Kind, launchErr)
		}

		// Cancel protective Stop right after StateStopping CAS (before Executor.Stop).
		ctx, cancel := context.WithCancel(context.Background())
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStopping {
				cancel()
			}
			return nil
		}
		_, stopErr := coord.StopAndCleanup(ctx, ce.StopRequest{Ownership: validOwnership(), InstanceID: launchOut.Record.InstanceID})
		if stopErr == nil {
			t.Fatalf("expected error on cancelled unsent protective Stop")
		}
		if exec.count("Stop") != 0 {
			t.Fatalf("unsent protective Stop must issue zero Stop calls, got %v", exec.callLog())
		}
		mid := store.mustRecord(t, validOwnership().AttemptID)
		if mid.State != ce.StateUnknown || mid.LastIntent != ce.IntentCreate || mid.LastOperationID != launchOut.Record.LastOperationID || mid.LastDispatch != launchOut.Record.LastDispatch || mid.NotDispatchedIntent != ce.IntentStop {
			t.Fatalf("prior UNKNOWN/CREATE context must be preserved with the unsent Stop recorded separately, got %+v", mid)
		}
		if err := ce.CanAdmitRetry(mid); err == nil {
			t.Fatalf("retry must stay blocked before terminal cleanup proof")
		}

		// Fresh valid StopAndCleanup finishes cleanup with 1 actual Stop and 0 Start.
		store.casHook = nil
		okOut, okErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launchOut.Record.InstanceID})
		if okErr != nil || okOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("fresh protective cleanup got (%s, %v), want (REMOVED, nil)", okOut.Kind, okErr)
		}
		if exec.count("Stop") != 1 || exec.count("Start") != 0 || exec.count("Remove") != 1 {
			t.Fatalf("expected 1 Stop, 0 Start, 1 Remove, got %v", exec.callLog())
		}
		if err := ce.CanAdmitRetry(okOut.Record); err != nil {
			t.Fatalf("valid terminal proof must admit retry, got %v", err)
		}
	})

	t.Run("lost_create_reply_empty_id_with_policy_drift_retains_binding_for_protective_cleanup", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
			exec.mu.Lock()
			res := exec.createLocal(req)
			exec.instances[res.InstanceID].Policy.Privileged = true
			exec.mu.Unlock()
			return ce.CreateResult{}, context.DeadlineExceeded
		}
		if out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("Launch got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		if rec := store.mustRecord(t, validOwnership().AttemptID); rec.InstanceID != "" {
			t.Fatalf("expected empty InstanceID after lost Create reply, got %q", rec.InstanceID)
		}

		// Reconcile must retain InstanceID binding and return CLEANUP_ONLY + ErrEffectivePolicyMismatch.
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(recErr, ce.ErrEffectivePolicyMismatch) || recOut.Kind != ce.OutcomeCleanupOnly {
			t.Fatalf("Reconcile lost Create with drift got (%s, %v), want (CLEANUP_ONLY, ErrEffectivePolicyMismatch)", recOut.Kind, recErr)
		}
		if recOut.Record.InstanceID == "" || !recOut.Record.PolicyDrift {
			t.Fatalf("expected retained InstanceID and PolicyDrift=true, got %+v", recOut.Record)
		}

		// Protective cleanup now completes cleanly on the recovered drifted instance.
		stopOut, stopErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: recOut.Record.InstanceID,
		})
		if stopErr != nil || stopOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("protective cleanup after lost Create drift got (%s, %v), want (REMOVED, nil)", stopOut.Kind, stopErr)
		}
	})
}

// ---- Review Finding 3 tests: terminal shortcuts validate receipts consistently ----

func TestTerminalShortcutsValidateReceiptsConsistently(t *testing.T) {
	t.Run("malformed_removed_record_rejected_by_reconcile_and_stop", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		_, _ = store.CompareAndSwap(context.Background(), 0, ce.AttemptRecord{
			Version:          1,
			Ownership:        validOwnership(),
			InstanceID:       "ctr-1",
			State:            ce.StateRemoved,
			TerminalProof:    true,
			CleanupVerified:  true,
			EvidenceRetained: true,
			CleanupReceipt:   "sha256:" + strings.Repeat("0", 64), // mismatched receipt
			DesiredPolicy:    validPolicy(),
		})

		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile on malformed REMOVED got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", out.Kind, err)
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: "ctr-1"}); !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("StopAndCleanup on malformed REMOVED got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", out.Kind, err)
		}
		if len(exec.callLog()) != 0 {
			t.Fatalf("malformed terminal record must not invoke executor: %v", exec.callLog())
		}
	})

	t.Run("malformed_no_launch_record_rejected_by_reconcile_and_stop", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		_, _ = store.CompareAndSwap(context.Background(), 0, ce.AttemptRecord{
			Version:       1,
			Ownership:     validOwnership(),
			InstanceID:    "ctr-stray", // contradicts NO_LAUNCH
			State:         ce.StateNoLaunch,
			NoLaunchProof: true,
			LastIntent:    ce.IntentCreate,
			LastDispatch:  ce.DispatchNotDispatched,
			DesiredPolicy: validPolicy(),
		})

		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile on malformed NO_LAUNCH got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership()}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("StopAndCleanup on malformed NO_LAUNCH got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
	})

	t.Run("valid_terminal_receipt_replays_cleanly_after_restart", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord1 := newTestCoordinator(t, exec, store, ev)

		launched, err := coord1.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		done, err := coord1.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		if err != nil || done.Kind != ce.OutcomeRemoved {
			t.Fatalf("StopAndCleanup got (%s, %v)", done.Kind, err)
		}

		// Fresh coordinator over same store replays valid receipt cleanly with zero executor calls.
		callsBefore := len(exec.callLog())
		coord2 := newTestCoordinator(t, exec, store, ev)
		if out, err := coord2.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); err != nil || out.Kind != ce.OutcomeRemoved {
			t.Fatalf("restart Reconcile got (%s, %v), want (REMOVED, nil)", out.Kind, err)
		}
		if out, err := coord2.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID}); err != nil || out.Kind != ce.OutcomeRemoved {
			t.Fatalf("restart StopAndCleanup got (%s, %v), want (REMOVED, nil)", out.Kind, err)
		}
		if len(exec.callLog()) != callsBefore {
			t.Fatalf("valid terminal replay must issue zero extra executor calls")
		}
	})
}

// ---- Review Finding 4 tests: unambiguous length-prefixed canonical encoding ----

func TestCanonicalEncodingPreventsDelimiterCollisionAndReceiptTransplant(t *testing.T) {
	runOne := func(t *testing.T, own ce.OwnershipBinding) ce.AttemptRecord {
		t.Helper()
		// Separate fakes so both attempts receive identical InstanceID ("ctr-1") and ProofRef ("ev-proof-1").
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)
		la, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: own, Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		ra, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: own, InstanceID: la.Record.InstanceID})
		if err != nil {
			t.Fatalf("Cleanup failed: %v", err)
		}
		return ra.Record
	}

	runPair := func(t *testing.T, ownA, ownB ce.OwnershipBinding) {
		t.Helper()
		ra := runOne(t, ownA)
		rb := runOne(t, ownB)

		if ra.EvidenceID == rb.EvidenceID {
			t.Fatalf("delimiter collision produced identical EvidenceID %q", ra.EvidenceID)
		}
		if ra.CleanupReceipt == rb.CleanupReceipt {
			t.Fatalf("delimiter collision produced identical CleanupReceipt %q", ra.CleanupReceipt)
		}
		transplanted := rb
		transplanted.CleanupReceipt = ra.CleanupReceipt
		if err := ce.CanAdmitRetry(transplanted); err == nil {
			t.Fatalf("transplanted CleanupReceipt must be rejected")
		}
	}

	own1 := validOwnership()
	own1.JobID = "job:a"
	own1.AttemptID = "b"
	own2 := validOwnership()
	own2.JobID = "job"
	own2.AttemptID = "a:b"
	runPair(t, own1, own2)

	own3 := validOwnership()
	own3.JobID = "job\nattempt=x"
	own3.AttemptID = "y"
	own4 := validOwnership()
	own4.JobID = "job"
	own4.AttemptID = "x\ny"
	runPair(t, own3, own4)
}

// ---- Review Finding 5 tests: trusted-boundary redaction before evidence & digest ----

func TestTrustedBoundaryRedactionBeforeEvidenceAndDigest(t *testing.T) {
	const canary = "SECRET_CANARY_TOKEN_999"

	t.Run("canary_redacted_before_sink_and_deterministic_replay", func(t *testing.T) {
		exec := newFakeExecutor()
		exec.waitOutput = []byte("line1 " + canary + " line2\n")
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}

		// Fail remove-intent CAS once so Retain replays deterministically.
		failedOnce := false
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateRemoving && !failedOnce {
				failedOnce = true
				return errors.New("transient journal error")
			}
			return nil
		}
		_, _ = coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		store.casHook = nil

		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		if err != nil || out.Kind != ce.OutcomeRemoved {
			t.Fatalf("StopAndCleanup got (%s, %v), want (REMOVED, nil)", out.Kind, err)
		}
		if len(ev.retained) != 1 {
			t.Fatalf("expected 1 logical sanitized evidence record, got %d", len(ev.retained))
		}
		gotPayload := string(ev.retained[0].Payload)
		if strings.Contains(gotPayload, canary) {
			t.Fatalf("raw sensitive canary leaked into retained evidence: %q", gotPayload)
		}
		if !strings.Contains(gotPayload, "[REDACTED]") || !ev.retained[0].Redacted {
			t.Fatalf("expected redacted payload with Redacted=true, got %q (redacted=%v)", gotPayload, ev.retained[0].Redacted)
		}
	})

	t.Run("redaction_failure_fails_closed_without_leaking_canary", func(t *testing.T) {
		exec := newFakeExecutor()
		exec.waitOutput = []byte("raw=" + canary)
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		redactor := &fakeRedactor{err: errors.New("redactor unavailable")}
		fixedNow := time.Date(2026, 11, 28, 2, 0, 0, 0, time.UTC)
		coord, err := ce.NewCoordinator(ce.CoordinatorConfig{
			Executor:  exec,
			Store:     store,
			Evidence:  ev,
			Redactor:  redactor,
			Now:       func() time.Time { return fixedNow },
			OpTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewCoordinator failed: %v", err)
		}

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		if !errors.Is(err, ce.ErrEvidenceRetentionFailed) || !errors.Is(err, ce.ErrRedactionFailed) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("redaction failure got (%s, %v), want (UNKNOWN, ErrEvidenceRetentionFailed+ErrRedactionFailed)", out.Kind, err)
		}
		if len(ev.retained) != 0 || exec.count("Remove") != 0 {
			t.Fatalf("redaction failure must block Retain and Remove: retained=%d calls=%v", len(ev.retained), exec.callLog())
		}
		if strings.Contains(err.Error(), canary) || strings.Contains(out.Record.LastError, canary) {
			t.Fatalf("raw canary leaked into error or record metadata")
		}
	})
}

// ---- Re-review Finding 1: affirmative no-effect settlement recovery ----

func noEffectSettlement(req ce.OwnershipBinding, opID string, intent ce.Intent, instanceID string) *ce.SettlementProof {
	return &ce.SettlementProof{Confirmed: true, OperationID: opID, Intent: intent, Ownership: req, InstanceID: instanceID, NoEffect: true}
}

func TestSettledNoEffectRecoveryForStartAndStop(t *testing.T) {
	t.Run("unknown_stop_settled_without_effect_recovers_running_and_allows_one_fresh_cleanup", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		var stopOp string
		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			stopOp = req.OperationID
			exec.mu.Lock()
			exec.instances[req.InstanceID].Settlement = noEffectSettlement(req.Ownership, req.OperationID, ce.IntentStop, req.InstanceID)
			exec.mu.Unlock()
			return ce.StopResult{}, errors.New("stop rejected")
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("rejected Stop got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		if rec := store.mustRecord(t, validOwnership().AttemptID); rec.State != ce.StateUnknown || rec.LastIntent != ce.IntentStop || rec.LastOperationID != stopOp {
			t.Fatalf("expected UNKNOWN/STOP bound to %q, got %+v", stopOp, rec)
		}

		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if recErr != nil || recOut.Kind != ce.OutcomeRunning {
			t.Fatalf("Reconcile with no-effect Stop settlement got (%s, %v), want (RUNNING, nil)", recOut.Kind, recErr)
		}
		if recOut.Record.State != ce.StateRunning || recOut.Record.LastOperationID != stopOp || !recOut.Record.LastSettledNoEffect || recOut.Record.LastDispatch != ce.DispatchSettled {
			t.Fatalf("expected RUNNING with settled no-effect Stop, got %+v", recOut.Record)
		}

		exec.onStop = nil
		okOut, okErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		if okErr != nil || okOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("fresh cleanup got (%s, %v), want (REMOVED, nil)", okOut.Kind, okErr)
		}
		if exec.count("Stop") != 2 || exec.count("Start") != 1 || exec.count("Remove") != 1 {
			t.Fatalf("expected 2 Stop (1 rejected + 1 fresh), 1 Start, 1 Remove, got %v", exec.callLog())
		}
	})

	t.Run("unknown_stop_pending_stale_or_contradictory_settlement_stays_unknown", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		var stopOp string
		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			stopOp = req.OperationID
			return ce.StopResult{}, context.DeadlineExceeded
		}
		_, _ = coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		id := launched.Record.InstanceID

		setSettlement := func(s *ce.SettlementProof) {
			exec.mu.Lock()
			exec.instances[id].Settlement = s
			exec.mu.Unlock()
		}
		cases := []struct {
			name string
			s    *ce.SettlementProof
		}{
			{"pending_settlement_still_start", nil},
			{"stale_operation_id", noEffectSettlement(validOwnership(), "att-1-op-stale", ce.IntentStop, id)},
			{"applied_stop_contradicts_running", &ce.SettlementProof{Confirmed: true, OperationID: stopOp, Intent: ce.IntentStop, Ownership: validOwnership(), InstanceID: id}},
			{"unconfirmed_no_effect", &ce.SettlementProof{OperationID: stopOp, Intent: ce.IntentStop, Ownership: validOwnership(), InstanceID: id, NoEffect: true}},
		}
		for _, tc := range cases {
			if tc.s != nil {
				setSettlement(tc.s)
			}
			out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
			if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
				t.Fatalf("%s: got (%s, %v), want (UNKNOWN, ErrUnknownState)", tc.name, out.Kind, err)
			}
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("StopAndCleanup on unresolved Stop got (%s, %v)", out.Kind, err)
		}
		if exec.count("Stop") != 1 || exec.count("Remove") != 0 || exec.count("Start") != 1 {
			t.Fatalf("expected zero additional mutations, got %v", exec.callLog())
		}
	})

	t.Run("stopping_in_flight_after_lost_proof_write_recovers_only_with_no_effect_settlement", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		var stopOp string
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStopping {
				stopOp = next.LastOperationID
				cancel()
				return nil
			}
			if next.NotDispatchedIntent == ce.IntentStop {
				return errors.New("proof write failed")
			}
			return nil
		}
		if out, err := coord.StopAndCleanup(ctx, ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("lost proof write got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		store.casHook = nil
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateStopping || rec.LastIntent != ce.IntentStop || rec.LastOperationID != stopOp || rec.LastDispatch != ce.DispatchInFlight || rec.NotDispatchedOperationID == stopOp {
			t.Fatalf("expected durable STOPPING fence for %q without non-dispatch fact, got %+v", stopOp, rec)
		}
		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); !errors.Is(err, ce.ErrConcurrentMutation) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile without settlement got (%s, %v), want (UNKNOWN, ErrConcurrentMutation)", out.Kind, err)
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID}); !errors.Is(err, ce.ErrConcurrentMutation) || out.Kind != ce.OutcomeDenied {
			t.Fatalf("StopAndCleanup while fenced got (%s, %v), want (DENIED, ErrConcurrentMutation)", out.Kind, err)
		}

		exec.mu.Lock()
		exec.instances[launched.Record.InstanceID].Settlement = noEffectSettlement(validOwnership(), stopOp, ce.IntentStop, launched.Record.InstanceID)
		exec.mu.Unlock()
		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); err != nil || out.Kind != ce.OutcomeRunning {
			t.Fatalf("Reconcile with no-effect settlement got (%s, %v), want (RUNNING, nil)", out.Kind, err)
		}
		okOut, okErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		if okErr != nil || okOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("fresh cleanup got (%s, %v), want (REMOVED, nil)", okOut.Kind, okErr)
		}
		if exec.count("Stop") != 1 || exec.count("Start") != 1 {
			t.Fatalf("expected exactly 1 Stop and 1 Start, got %v", exec.callLog())
		}
	})

	t.Run("drifted_running_with_no_effect_stop_is_cleanup_only", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			exec.mu.Lock()
			inst := exec.instances[req.InstanceID]
			inst.Policy.Privileged = true
			inst.Settlement = noEffectSettlement(req.Ownership, req.OperationID, ce.IntentStop, req.InstanceID)
			exec.mu.Unlock()
			return ce.StopResult{}, errors.New("stop rejected")
		}
		_, _ = coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(recErr, ce.ErrEffectivePolicyMismatch) || recOut.Kind != ce.OutcomeCleanupOnly || !recOut.Record.PolicyDrift {
			t.Fatalf("drifted no-effect Stop got (%s, %v, drift=%v), want (CLEANUP_ONLY, ErrEffectivePolicyMismatch, true)", recOut.Kind, recErr, recOut.Record.PolicyDrift)
		}
		exec.onStop = nil
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID}); err != nil || out.Kind != ce.OutcomeRemoved {
			t.Fatalf("protective cleanup got (%s, %v), want (REMOVED, nil)", out.Kind, err)
		}
		if exec.count("Start") != 1 {
			t.Fatalf("reconciliation must never issue Start: %v", exec.callLog())
		}
	})

	t.Run("unknown_start_settled_without_effect_recovers_created_without_start", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
			exec.mu.Lock()
			exec.instances[req.InstanceID].Settlement = noEffectSettlement(req.Ownership, req.OperationID, ce.IntentStart, req.InstanceID)
			exec.mu.Unlock()
			return ce.StartResult{}, errors.New("start rejected")
		}
		if out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("rejected Start got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if recErr != nil || recOut.Kind != ce.OutcomeCreated || recOut.Record.State != ce.StateCreated || !recOut.Record.LastSettledNoEffect {
			t.Fatalf("Reconcile with no-effect Start got (%s, %v, %+v), want (CREATED, nil)", recOut.Kind, recErr, recOut.Record)
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: recOut.Record.InstanceID}); err != nil || out.Kind != ce.OutcomeRemoved {
			t.Fatalf("protective cleanup got (%s, %v), want (REMOVED, nil)", out.Kind, err)
		}
		if exec.count("Start") != 1 || exec.count("Stop") != 1 || exec.count("Remove") != 1 {
			t.Fatalf("expected 1 Start, 1 Stop, 1 Remove, got %v", exec.callLog())
		}
	})

	t.Run("starting_in_flight_recovers_created_only_with_matching_no_effect_proof", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		var startOp string
		exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
			startOp = req.OperationID
			return ce.StartResult{}, errors.New("start rejected")
		}
		// The uncertainty write fails, so the durable record stays STARTING.
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateUnknown {
				return errors.New("uncertainty write failed")
			}
			return nil
		}
		_, _ = coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		store.casHook = nil
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateStarting || rec.LastOperationID != startOp {
			t.Fatalf("expected durable STARTING for %q, got %+v", startOp, rec)
		}
		// Stale proof keeps the fence.
		exec.mu.Lock()
		exec.instances[rec.InstanceID].Settlement = noEffectSettlement(validOwnership(), "att-1-op-stale", ce.IntentStart, rec.InstanceID)
		exec.mu.Unlock()
		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); !errors.Is(err, ce.ErrConcurrentMutation) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("stale Start proof got (%s, %v), want (UNKNOWN, ErrConcurrentMutation)", out.Kind, err)
		}
		exec.mu.Lock()
		exec.instances[rec.InstanceID].Settlement = noEffectSettlement(validOwnership(), startOp, ce.IntentStart, rec.InstanceID)
		exec.mu.Unlock()
		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); err != nil || out.Kind != ce.OutcomeCreated {
			t.Fatalf("matching no-effect Start proof got (%s, %v), want (CREATED, nil)", out.Kind, err)
		}
		if exec.count("Start") != 1 {
			t.Fatalf("reconciliation must never issue Start: %v", exec.callLog())
		}
	})
}

// ---- Re-review Finding 2: non-dispatch attributed to the cancelled operation ----

func TestUnsentAbortAttributesNonDispatchToCancelledOperation(t *testing.T) {
	t.Run("unsent_stop_from_running_preserves_settled_start", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		startOp := launched.Record.LastOperationID
		ctx, cancel := context.WithCancel(context.Background())
		var stopOp string
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStopping {
				stopOp = next.LastOperationID
				cancel()
			}
			return nil
		}
		_, _ = coord.StopAndCleanup(ctx, ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		store.casHook = nil
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateRunning || rec.LastIntent != ce.IntentStart || rec.LastOperationID != startOp || rec.LastDispatch != ce.DispatchSettled {
			t.Fatalf("prior settled Start %q must be preserved, got %+v", startOp, rec)
		}
		if stopOp == "" || stopOp == startOp || rec.NotDispatchedIntent != ce.IntentStop || rec.NotDispatchedOperationID != stopOp {
			t.Fatalf("non-dispatch must be bound to cancelled Stop %q, got %+v", stopOp, rec)
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID}); err != nil || out.Kind != ce.OutcomeRemoved {
			t.Fatalf("fresh cleanup got (%s, %v), want (REMOVED, nil)", out.Kind, err)
		}
		if exec.count("Stop") != 1 {
			t.Fatalf("expected exactly 1 Stop, got %v", exec.callLog())
		}
	})

	t.Run("unsent_start_preserves_settled_create", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		ctx, cancel := context.WithCancel(context.Background())
		var createOp, startOp string
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			switch next.State {
			case ce.StateCreated:
				if createOp == "" {
					createOp = next.LastOperationID
				}
			case ce.StateStarting:
				startOp = next.LastOperationID
				cancel()
			}
			return nil
		}
		_, _ = coord.Launch(ctx, ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		store.casHook = nil
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateCreated || rec.LastIntent != ce.IntentCreate || rec.LastOperationID != createOp || rec.LastDispatch != ce.DispatchSettled {
			t.Fatalf("prior settled Create %q must be preserved, got %+v", createOp, rec)
		}
		if startOp == "" || startOp == createOp || rec.NotDispatchedIntent != ce.IntentStart || rec.NotDispatchedOperationID != startOp {
			t.Fatalf("non-dispatch must be bound to cancelled Start %q, got %+v", startOp, rec)
		}
		if exec.count("Start") != 0 {
			t.Fatalf("unsent Start must issue zero Start calls: %v", exec.callLog())
		}
	})

	t.Run("unsent_remove_preserves_settled_stop", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		var stopOp, removeOp string
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			switch next.State {
			case ce.StateStopping:
				stopOp = next.LastOperationID
			case ce.StateRemoving:
				removeOp = next.LastOperationID
				cancel()
			}
			return nil
		}
		_, _ = coord.StopAndCleanup(ctx, ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		store.casHook = nil
		rec := store.mustRecord(t, validOwnership().AttemptID)
		if rec.State != ce.StateExited || rec.LastIntent != ce.IntentStop || rec.LastOperationID != stopOp || rec.LastDispatch != ce.DispatchSettled || !rec.EvidenceRetained {
			t.Fatalf("prior settled Stop %q must be preserved, got %+v", stopOp, rec)
		}
		if removeOp == "" || rec.NotDispatchedIntent != ce.IntentRemove || rec.NotDispatchedOperationID != removeOp {
			t.Fatalf("non-dispatch must be bound to cancelled Remove %q, got %+v", removeOp, rec)
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID}); err != nil || out.Kind != ce.OutcomeRemoved {
			t.Fatalf("fresh cleanup got (%s, %v), want (REMOVED, nil)", out.Kind, err)
		}
		if exec.count("Stop") != 1 || exec.count("Remove") != 1 || len(ev.retained) != 1 {
			t.Fatalf("expected 1 Stop, 1 Remove, 1 evidence; calls=%v retained=%d", exec.callLog(), len(ev.retained))
		}
	})
}

// ---- Re-review Finding 3: terminal read-back binds operation and proof ----

func TestTerminalReadBackBindsOperationAndProof(t *testing.T) {
	validRemoved := func(t *testing.T) ce.AttemptRecord {
		t.Helper()
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		if err != nil || out.Kind != ce.OutcomeRemoved {
			t.Fatalf("cleanup got (%s, %v)", out.Kind, err)
		}
		return store.mustRecord(t, validOwnership().AttemptID)
	}
	validNoLaunch := func(t *testing.T) ce.AttemptRecord {
		t.Helper()
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		ctx, cancel := context.WithCancel(context.Background())
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateCreating {
				cancel()
			}
			return nil
		}
		out, err := coord.Launch(ctx, ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err, ce.ErrNoLaunchRefused) || out.Kind != ce.OutcomeNoLaunch {
			t.Fatalf("unsent Create got (%s, %v)", out.Kind, err)
		}
		return store.mustRecord(t, validOwnership().AttemptID)
	}
	assertRejected := func(t *testing.T, rec ce.AttemptRecord, wantErr error) {
		t.Helper()
		exec := newFakeExecutor()
		store := newFakeStore()
		store.seed(rec)
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		if out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); !errors.Is(err, wantErr) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile got (%s, %v), want (UNKNOWN, %v)", out.Kind, err, wantErr)
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: rec.InstanceID}); !errors.Is(err, wantErr) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("StopAndCleanup got (%s, %v), want (UNKNOWN, %v)", out.Kind, err, wantErr)
		}
		if err := ce.CanAdmitRetry(rec); err == nil {
			t.Fatalf("tampered terminal record must not admit retry")
		}
		if len(exec.callLog()) != 0 {
			t.Fatalf("tampered terminal record must not invoke executor: %v", exec.callLog())
		}
	}

	t.Run("removed_receipt_tampering_rejected", func(t *testing.T) {
		valid := validRemoved(t)
		if err := ce.CanAdmitRetry(valid); err != nil {
			t.Fatalf("valid receipt must admit retry: %v", err)
		}
		tampers := map[string]func(*ce.AttemptRecord){
			"operation_id_changed":   func(r *ce.AttemptRecord) { r.LastOperationID = "att-1-op-999" },
			"operation_id_erased":    func(r *ce.AttemptRecord) { r.LastOperationID = "" },
			"intent_changed":         func(r *ce.AttemptRecord) { r.LastIntent = ce.IntentStop },
			"dispatch_unknown":       func(r *ce.AttemptRecord) { r.LastDispatch = ce.DispatchUnknown },
			"no_effect_flag":         func(r *ce.AttemptRecord) { r.LastSettledNoEffect = true },
			"evidence_proof_changed": func(r *ce.AttemptRecord) { r.EvidenceProofRef = "ev-proof-x" },
		}
		for name, mutate := range tampers {
			t.Run(name, func(t *testing.T) {
				rec := valid
				mutate(&rec)
				assertRejected(t, rec, ce.ErrCleanupUnverified)
			})
		}
	})

	t.Run("no_launch_operation_identity_tampering_rejected", func(t *testing.T) {
		valid := validNoLaunch(t)
		if err := ce.CanAdmitRetry(valid); err != nil {
			t.Fatalf("valid no-launch proof must admit retry: %v", err)
		}
		tampers := map[string]func(*ce.AttemptRecord){
			"operation_id_erased":           func(r *ce.AttemptRecord) { r.LastOperationID = ""; r.NotDispatchedOperationID = "" },
			"not_dispatched_operation_lost": func(r *ce.AttemptRecord) { r.NotDispatchedOperationID = "" },
			"not_dispatched_mismatch":       func(r *ce.AttemptRecord) { r.NotDispatchedOperationID = "att-1-op-7" },
			"receipt_changed":               func(r *ce.AttemptRecord) { r.NoLaunchReceipt = "sha256:" + strings.Repeat("0", 64) },
		}
		for name, mutate := range tampers {
			t.Run(name, func(t *testing.T) {
				rec := valid
				mutate(&rec)
				assertRejected(t, rec, ce.ErrUnknownState)
			})
		}
	})

	t.Run("removed_read_back_mismatch_blocks_success", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		store.readBackHook = func(r ce.AttemptRecord) ce.AttemptRecord {
			if r.State == ce.StateRemoved {
				r.LastOperationID = ""
			}
			return r
		}
		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
		if !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind == ce.OutcomeRemoved {
			t.Fatalf("invalid terminal read-back got (%s, %v), want non-REMOVED with ErrCleanupUnverified", out.Kind, err)
		}
	})

	t.Run("no_launch_read_back_mismatch_blocks_terminal_outcome", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		ctx, cancel := context.WithCancel(context.Background())
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateCreating {
				cancel()
			}
			return nil
		}
		store.readBackHook = func(r ce.AttemptRecord) ce.AttemptRecord {
			if r.State == ce.StateNoLaunch {
				r.NoLaunchReceipt = ""
			}
			return r
		}
		out, err := coord.Launch(ctx, ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err, ce.ErrUnknownState) || out.Kind == ce.OutcomeNoLaunch {
			t.Fatalf("invalid no-launch read-back got (%s, %v), want non-NO_LAUNCH with ErrUnknownState", out.Kind, err)
		}
	})
}

// ---- Re-review Finding 4: dependency error text never reaches durable or outward diagnostics ----

func TestDependencyErrorTextNeverReachesJournalOrDiagnostics(t *testing.T) {
	const canary = "SECRET_CANARY_TOKEN_999"
	leak := errors.New("backend says " + canary)

	assertNoLeak := func(t *testing.T, out ce.Outcome, err error, store *fakeStore) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected a failure")
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("canary leaked into returned error: %v", err)
		}
		if strings.Contains(fmt.Sprintf("%+v", out.Record), canary) {
			t.Fatalf("canary leaked into outcome record")
		}
		store.mu.Lock()
		defer store.mu.Unlock()
		for _, r := range store.records {
			if strings.Contains(fmt.Sprintf("%+v", r), canary) {
				t.Fatalf("canary leaked into journal record: %q", r.LastError)
			}
			if len(r.LastError) > 256 {
				t.Fatalf("journal LastError not bounded: %d bytes", len(r.LastError))
			}
		}
	}
	launch := func(t *testing.T, exec *fakeExecutor, store *fakeStore, ev *fakeEvidenceSink) (*ce.Coordinator, string) {
		t.Helper()
		coord := newTestCoordinator(t, exec, store, ev)
		out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		return coord, out.Record.InstanceID
	}

	t.Run("create_error", func(t *testing.T) {
		exec, store := newFakeExecutor(), newFakeStore()
		exec.onCreate = func(context.Context, ce.CreateRequest) (ce.CreateResult, error) { return ce.CreateResult{}, leak }
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err, ce.ErrUnknownState) {
			t.Fatalf("want ErrUnknownState, got %v", err)
		}
		assertNoLeak(t, out, err, store)
	})

	t.Run("inspect_error_after_start_flows_through_mark_unknown", func(t *testing.T) {
		exec, store := newFakeExecutor(), newFakeStore()
		n := 0
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			n++
			if n == 2 {
				return ce.InspectResult{}, leak
			}
			exec.mu.Lock()
			defer exec.mu.Unlock()
			return ce.InspectResult{Instances: []ce.ObservedInstance{*exec.instances[req.InstanceID]}}, nil
		}
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err, ce.ErrUnknownState) {
			t.Fatalf("want ErrUnknownState, got %v", err)
		}
		if rec := store.mustRecord(t, validOwnership().AttemptID); rec.State != ce.StateUnknown || rec.LastError == "" {
			t.Fatalf("expected UNKNOWN with a safe diagnostic, got %+v", rec)
		}
		assertNoLeak(t, out, err, store)
	})

	t.Run("start_error_preserves_typed_class", func(t *testing.T) {
		exec, store := newFakeExecutor(), newFakeStore()
		exec.onStart = func(context.Context, ce.StartRequest) (ce.StartResult, error) {
			return ce.StartResult{}, fmt.Errorf("%s: %w", canary, context.DeadlineExceeded)
		}
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err, ce.ErrUnknownState) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("want ErrUnknownState and DeadlineExceeded, got %v", err)
		}
		assertNoLeak(t, out, err, store)
	})

	t.Run("stop_wait_remove_errors", func(t *testing.T) {
		for _, op := range []string{"stop", "wait", "remove"} {
			t.Run(op, func(t *testing.T) {
				exec, store := newFakeExecutor(), newFakeStore()
				coord, id := launch(t, exec, store, &fakeEvidenceSink{})
				switch op {
				case "stop":
					exec.onStop = func(context.Context, ce.StopRequest) (ce.StopResult, error) { return ce.StopResult{}, leak }
				case "wait":
					exec.onWait = func(context.Context, ce.WaitRequest) (ce.WaitResult, error) { return ce.WaitResult{}, leak }
				case "remove":
					exec.onRemove = func(context.Context, ce.RemoveRequest) (ce.RemoveResult, error) { return ce.RemoveResult{}, leak }
				}
				out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
				assertNoLeak(t, out, err, store)
			})
		}
	})

	t.Run("journal_cas_error", func(t *testing.T) {
		exec, store := newFakeExecutor(), newFakeStore()
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateStarting {
				return leak
			}
			return nil
		}
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err, ce.ErrJournalWriteFailed) {
			t.Fatalf("want ErrJournalWriteFailed, got %v", err)
		}
		assertNoLeak(t, out, err, store)
	})

	t.Run("evidence_sink_error", func(t *testing.T) {
		exec, store := newFakeExecutor(), newFakeStore()
		ev := &fakeEvidenceSink{}
		coord, id := launch(t, exec, store, ev)
		ev.err = leak
		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if !errors.Is(err, ce.ErrEvidenceRetentionFailed) {
			t.Fatalf("want ErrEvidenceRetentionFailed, got %v", err)
		}
		assertNoLeak(t, out, err, store)
	})

	t.Run("backend_supplied_identifiers", func(t *testing.T) {
		exec, store := newFakeExecutor(), newFakeStore()
		coord, id := launch(t, exec, store, &fakeEvidenceSink{})
		exec.onInspect = func(ctx context.Context, req ce.InspectRequest) (ce.InspectResult, error) {
			exec.mu.Lock()
			inst := *exec.instances[id]
			exec.mu.Unlock()
			inst.InstanceID = "ctr-" + canary
			return ce.InspectResult{Instances: []ce.ObservedInstance{inst}}, nil
		}
		out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if !errors.Is(err, ce.ErrIdentityMismatch) {
			t.Fatalf("want ErrIdentityMismatch, got %v", err)
		}
		assertNoLeak(t, out, err, store)
	})
}

func TestClippedOutputRedactionAccountsForPartialTokens(t *testing.T) {
	const canary = "SECRET_CANARY_TOKEN_999"
	exec := newFakeExecutor()
	exec.waitOutput = []byte("ok " + canary)
	store := newFakeStore()
	ev := &fakeEvidenceSink{}
	redactor := &fakeRedactor{}
	fixedNow := time.Date(2026, 11, 28, 2, 0, 0, 0, time.UTC)
	coord, err := ce.NewCoordinator(ce.CoordinatorConfig{
		Executor: exec, Store: store, Evidence: ev, Redactor: redactor,
		Now: func() time.Time { return fixedNow }, OpTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewCoordinator failed: %v", err)
	}
	pol := validPolicy()
	pol.Limits.MaxOutputBytes = int64(len("ok SECRET_CAN"))
	launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: pol})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}
	out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})
	if err != nil || out.Kind != ce.OutcomeRemoved {
		t.Fatalf("StopAndCleanup got (%s, %v), want (REMOVED, nil)", out.Kind, err)
	}
	if !redactor.lastTruncated {
		t.Fatalf("redactor must be told the output was clipped")
	}
	if len(ev.retained) != 1 {
		t.Fatalf("expected 1 retained evidence record, got %d", len(ev.retained))
	}
	got := ev.retained[0]
	if strings.Contains(string(got.Payload), "SECRET_CAN") || !got.Truncated || !got.Redacted {
		t.Fatalf("partial token must be removed (payload=%q truncated=%v redacted=%v)", got.Payload, got.Truncated, got.Redacted)
	}
}

// ---- Review3 Finding 1: failed or substituted terminal read-back withholds proof ----

func TestTerminalReadBackWithholdsProofOnFailureAndRejectsSubstitutedRecords(t *testing.T) {
	t.Run("ordinary_remove_failed_or_corrupt_readback_withholds_retry_proof", func(t *testing.T) {
		for _, mode := range []string{"get_error", "corrupt_field"} {
			t.Run(mode, func(t *testing.T) {
				exec := newFakeExecutor()
				store := newFakeStore()
				coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
				launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
				if err != nil {
					t.Fatalf("Launch failed: %v", err)
				}
				sawRemovedCAS := false
				store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
					if next.State == ce.StateRemoved {
						sawRemovedCAS = true
					}
					return nil
				}
				if mode == "get_error" {
					store.getHook = func(ctx context.Context, _ string) error {
						if sawRemovedCAS {
							return errors.New("readback storage unavailable")
						}
						return nil
					}
				} else {
					store.readBackHook = func(r ce.AttemptRecord) ce.AttemptRecord {
						if r.State == ce.StateRemoved {
							r.LastOperationID = ""
						}
						return r
					}
				}

				out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
					Ownership:  validOwnership(),
					InstanceID: launched.Record.InstanceID,
				})
				if !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
					t.Fatalf("got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", out.Kind, err)
				}
				if out.Record.TerminalProof || out.Record.CleanupVerified || out.Record.CleanupReceipt != "" {
					t.Fatalf("failed read-back must strip terminal proof on returned record: %+v", out.Record)
				}
				if err := ce.CanAdmitRetry(out.Record); err == nil {
					t.Fatalf("returned record on failed read-back must NOT admit retry: %+v", out.Record)
				}
			})
		}
	})

	t.Run("lost_remove_reconcile_failed_readback_withholds_retry_proof_until_reconciled", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		exec.onRemove = func(ctx context.Context, req ce.RemoveRequest) (ce.RemoveResult, error) {
			exec.mu.Lock()
			if inst, ok := exec.instances[req.InstanceID]; ok {
				exec.removed[req.InstanceID] = removedEntry{ownership: inst.Ownership, operationID: req.OperationID}
				delete(exec.instances, req.InstanceID)
			}
			exec.mu.Unlock()
			return ce.RemoveResult{}, context.DeadlineExceeded
		}
		_, _ = coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: launched.Record.InstanceID})

		sawRemovedCAS := false
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateRemoved {
				sawRemovedCAS = true
			}
			return nil
		}
		store.getHook = func(ctx context.Context, _ string) error {
			if sawRemovedCAS {
				return errors.New("readback transient error")
			}
			return nil
		}

		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if !errors.Is(recErr, ce.ErrCleanupUnverified) || recOut.Kind != ce.OutcomeUnknown {
			t.Fatalf("Reconcile failed read-back got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", recOut.Kind, recErr)
		}
		if err := ce.CanAdmitRetry(recOut.Record); err == nil {
			t.Fatalf("returned record from failed Reconcile read-back must NOT admit retry: %+v", recOut.Record)
		}

		// Subsequent durable reconciliation succeeds once read-back recovers.
		store.getHook = nil
		store.casHook = nil
		okOut, okErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if okErr != nil || okOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("subsequent Reconcile got (%s, %v), want (REMOVED, nil)", okOut.Kind, okErr)
		}
		if err := ce.CanAdmitRetry(okOut.Record); err != nil {
			t.Fatalf("verified durable reconciliation must admit retry: %v", err)
		}
	})

	t.Run("substituted_valid_removed_record_at_same_version_rejected", func(t *testing.T) {
		buildValidRemovedFor := func(own ce.OwnershipBinding, extraStopBounce bool) ce.AttemptRecord {
			ex := newFakeExecutor()
			if extraStopBounce {
				ex.instances["ctr-pre"] = nil
				delete(ex.instances, "ctr-pre")
				ex.nextSeq = 99 // produces "ctr-100" with its own valid receipt
			}
			st := newFakeStore()
			co := newTestCoordinator(t, ex, st, &fakeEvidenceSink{})
			l, err := co.Launch(context.Background(), ce.LaunchRequest{Ownership: own, Policy: validPolicy()})
			if err != nil {
				t.Fatalf("helper Launch failed: %v", err)
			}
			r, err := co.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: own, InstanceID: l.Record.InstanceID})
			if err != nil || r.Kind != ce.OutcomeRemoved {
				t.Fatalf("helper StopAndCleanup failed: (%s, %v)", r.Kind, err)
			}
			return r.Record
		}

		foreignOwn := validOwnership()
		foreignOwn.JobID = "job-foreign-other"
		foreignValid := buildValidRemovedFor(foreignOwn, false)
		sameAttemptAltReceipt := buildValidRemovedFor(validOwnership(), true)

		for name, substitute := range map[string]ce.AttemptRecord{
			"different_ownership_same_version":     foreignValid,
			"same_attempt_different_valid_receipt": sameAttemptAltReceipt,
		} {
			t.Run(name, func(t *testing.T) {
				exec := newFakeExecutor()
				store := newFakeStore()
				coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
				launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
				if err != nil {
					t.Fatalf("Launch failed: %v", err)
				}
				sub := substitute
				store.readBackHook = func(r ce.AttemptRecord) ce.AttemptRecord {
					if r.State == ce.StateRemoved {
						s := sub
						s.Version = r.Version
						return s
					}
					return r
				}
				out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
					Ownership:  validOwnership(),
					InstanceID: launched.Record.InstanceID,
				})
				if !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
					t.Fatalf("%s: got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", name, out.Kind, err)
				}
				if err := ce.CanAdmitRetry(out.Record); err == nil {
					t.Fatalf("%s: substituted read-back must NOT admit retry", name)
				}
			})
		}
	})

	t.Run("substituted_or_failed_no_launch_readback_rejected_and_withholds_proof", func(t *testing.T) {
		buildValidNoLaunch := func(own ce.OwnershipBinding) ce.AttemptRecord {
			ex := newFakeExecutor()
			st := newFakeStore()
			co := newTestCoordinator(t, ex, st, &fakeEvidenceSink{})
			ctx, cancel := context.WithCancel(context.Background())
			st.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
				if next.State == ce.StateCreating {
					cancel()
				}
				return nil
			}
			out, err := co.Launch(ctx, ce.LaunchRequest{Ownership: own, Policy: validPolicy()})
			if !errors.Is(err, ce.ErrNoLaunchRefused) || out.Kind != ce.OutcomeNoLaunch {
				t.Fatalf("helper no-launch failed: (%s, %v)", out.Kind, err)
			}
			return out.Record
		}

		foreignOwn := validOwnership()
		foreignOwn.JobID = "job-foreign-nl"
		foreignNoLaunch := buildValidNoLaunch(foreignOwn)

		exec := newFakeExecutor()
		store := newFakeStore()
		coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		ctx, cancel := context.WithCancel(context.Background())
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateCreating {
				cancel()
			}
			return nil
		}
		store.readBackHook = func(r ce.AttemptRecord) ce.AttemptRecord {
			if r.State == ce.StateNoLaunch {
				s := foreignNoLaunch
				s.Version = r.Version
				return s
			}
			return r
		}
		out, err := coord.Launch(ctx, ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if !errors.Is(err, ce.ErrUnknownState) || errors.Is(err, ce.ErrNoLaunchRefused) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("substituted no-launch read-back got (%s, %v), want (UNKNOWN, ErrUnknownState without ErrNoLaunchRefused)", out.Kind, err)
		}
		if err := ce.CanAdmitRetry(out.Record); err == nil {
			t.Fatalf("substituted no-launch read-back must NOT admit retry")
		}
	})
}

// ---- Review3 Finding 2: proven no-effect Stop with natural exit recovers EXITED ----

func TestNoEffectStopWithNaturalExitRecoversExitedAndCompletesCleanup(t *testing.T) {
	t.Run("unknown_stop_no_effect_with_natural_exit_completes_cleanup_without_second_stop", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		id := launched.Record.InstanceID
		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			exec.mu.Lock()
			inst := exec.instances[req.InstanceID]
			// Backend conclusively rejected Stop without effect, and workload then exited naturally.
			inst.Settlement = noEffectSettlement(req.Ownership, req.OperationID, ce.IntentStop, req.InstanceID)
			inst.State = ce.StateExited
			inst.ExitCode = 0
			exec.mu.Unlock()
			return ce.StopResult{}, errors.New("stop rejected: already exiting")
		}
		if out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id}); !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
			t.Fatalf("rejected Stop got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
		}

		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if recErr != nil || recOut.Kind != ce.OutcomeExited {
			t.Fatalf("Reconcile no-effect Stop + natural exit got (%s, %v), want (EXITED, nil)", recOut.Kind, recErr)
		}
		if recOut.Record.State != ce.StateExited || !recOut.Record.LastSettledNoEffect || recOut.Record.LastIntent != ce.IntentStop {
			t.Fatalf("expected EXITED preserving LastSettledNoEffect=true for Stop, got %+v", recOut.Record)
		}
		if err := ce.CanAdmitRetry(recOut.Record); err == nil {
			t.Fatalf("EXITED before cleanup must not admit retry")
		}

		exec.onStop = nil
		cleanOut, cleanErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if cleanErr != nil || cleanOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("cleanup after EXITED recovery got (%s, %v), want (REMOVED, nil)", cleanOut.Kind, cleanErr)
		}
		if exec.count("Stop") != 1 || exec.count("Wait") != 1 || exec.count("Remove") != 1 || len(ev.retained) != 1 {
			t.Fatalf("expected 1 total Stop (no second Stop), 1 Wait, 1 Remove, 1 evidence; calls=%v retained=%d", exec.callLog(), len(ev.retained))
		}
		if err := ce.CanAdmitRetry(cleanOut.Record); err != nil {
			t.Fatalf("verified terminal cleanup must admit retry: %v", err)
		}
	})

	t.Run("stopping_in_flight_no_effect_with_natural_exit_and_negative_contrasts", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		coord := newTestCoordinator(t, exec, store, ev)

		launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		id := launched.Record.InstanceID
		var stopOp string
		exec.onStop = func(ctx context.Context, req ce.StopRequest) (ce.StopResult, error) {
			stopOp = req.OperationID
			return ce.StopResult{}, errors.New("stop rpc failed")
		}
		// Keep durable record in STOPPING by failing markUnknown CAS.
		store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
			if next.State == ce.StateUnknown {
				return errors.New("uncertainty write failed")
			}
			return nil
		}
		_, _ = coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		store.casHook = nil
		exec.onStop = nil

		// Workload exits naturally; test negative settlement cases first (must stay fenced).
		exec.mu.Lock()
		exec.exitCode = 7
		exec.instances[id].State = ce.StateExited
		exec.instances[id].ExitCode = 7
		exec.mu.Unlock()

		wrongGenOwn := validOwnership()
		wrongGenOwn.BackendGeneration++
		negatives := []struct {
			name string
			s    *ce.SettlementProof
		}{
			{"absent_settlement", nil},
			{"pending_unconfirmed_settlement", &ce.SettlementProof{Confirmed: false, OperationID: stopOp, Intent: ce.IntentStop, Ownership: validOwnership(), InstanceID: id, NoEffect: true}},
			{"wrong_operation_settlement", noEffectSettlement(validOwnership(), "att-1-op-1", ce.IntentStop, id)},
			{"wrong_generation_settlement", noEffectSettlement(wrongGenOwn, stopOp, ce.IntentStop, id)},
		}
		for _, tc := range negatives {
			exec.mu.Lock()
			exec.instances[id].Settlement = tc.s
			exec.mu.Unlock()
			out, err := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
			if !errors.Is(err, ce.ErrConcurrentMutation) || out.Kind != ce.OutcomeUnknown {
				t.Fatalf("%s: got (%s, %v), want (UNKNOWN, ErrConcurrentMutation)", tc.name, out.Kind, err)
			}
			if err := ce.CanAdmitRetry(out.Record); err == nil {
				t.Fatalf("%s: fenced record must not admit retry", tc.name)
			}
		}
		if exec.count("Stop") != 1 || exec.count("Remove") != 0 {
			t.Fatalf("negative cases must issue zero extra mutations: %v", exec.callLog())
		}

		// Authoritative no-effect settlement for exact stopOp unlocks EXITED -> cleanup without another Stop.
		exec.mu.Lock()
		exec.instances[id].Settlement = noEffectSettlement(validOwnership(), stopOp, ce.IntentStop, id)
		exec.mu.Unlock()
		recOut, recErr := coord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()})
		if recErr != nil || recOut.Kind != ce.OutcomeExited || !recOut.Record.LastSettledNoEffect || recOut.Record.ExitCode == nil || *recOut.Record.ExitCode != 7 {
			t.Fatalf("matching no-effect Stop + natural exit got (%s, %v, %+v)", recOut.Kind, recErr, recOut.Record)
		}
		cleanOut, cleanErr := coord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: id})
		if cleanErr != nil || cleanOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("cleanup got (%s, %v), want (REMOVED, nil)", cleanOut.Kind, cleanErr)
		}
		if exec.count("Stop") != 1 || exec.count("Remove") != 1 {
			t.Fatalf("expected 1 total Stop and 1 Remove, got %v", exec.callLog())
		}
	})
}

// ---- Review3 Finding 3: dependencies cannot forge proof-bearing ErrNoLaunchRefused ----

func TestDependenciesCannotForgeNoLaunchRefusal(t *testing.T) {
	forgedWrapped := fmt.Errorf("backend error: %w", ce.ErrNoLaunchRefused)
	forgedJoined := errors.Join(ce.ErrNoLaunchRefused, context.DeadlineExceeded)

	assertNotNoLaunch := func(t *testing.T, label string, out ce.Outcome, err error, wantDeadline bool) {
		t.Helper()
		if out.Kind == ce.OutcomeNoLaunch {
			t.Fatalf("%s: dependency forged OutcomeNoLaunch", label)
		}
		if errors.Is(err, ce.ErrNoLaunchRefused) {
			t.Fatalf("%s: dependency forged ErrNoLaunchRefused in returned error: %v", label, err)
		}
		if wantDeadline && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s: expected DeadlineExceeded diagnostic preserved, got %v", label, err)
		}
		if err := ce.CanAdmitRetry(out.Record); err == nil {
			t.Fatalf("%s: ambiguous outcome must NOT admit retry", label)
		}
	}

	for _, variant := range []struct {
		name         string
		err          error
		wantDeadline bool
	}{
		{"wrapped_no_launch", forgedWrapped, false},
		{"joined_no_launch_and_deadline", forgedJoined, true},
	} {
		t.Run("create_side_effect_"+variant.name, func(t *testing.T) {
			exec := newFakeExecutor()
			store := newFakeStore()
			coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
			exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
				exec.mu.Lock()
				exec.createLocal(req) // remote side effect occurred
				exec.mu.Unlock()
				return ce.CreateResult{}, variant.err
			}
			out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
			if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
				t.Fatalf("got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
			}
			assertNotNoLaunch(t, "create_"+variant.name, out, err, variant.wantDeadline)
		})

		t.Run("start_side_effect_"+variant.name, func(t *testing.T) {
			exec := newFakeExecutor()
			store := newFakeStore()
			coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
			exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
				exec.mu.Lock()
				exec.instances[req.InstanceID].State = ce.StateRunning
				exec.mu.Unlock()
				return ce.StartResult{}, variant.err
			}
			out, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
			if !errors.Is(err, ce.ErrUnknownState) || out.Kind != ce.OutcomeUnknown {
				t.Fatalf("got (%s, %v), want (UNKNOWN, ErrUnknownState)", out.Kind, err)
			}
			assertNotNoLaunch(t, "start_"+variant.name, out, err, variant.wantDeadline)
		})

		t.Run("inspect_stop_wait_remove_evidence_journal_"+variant.name, func(t *testing.T) {
			for _, op := range []string{"inspect", "stop", "wait", "remove", "evidence", "journal"} {
				t.Run(op, func(t *testing.T) {
					exec := newFakeExecutor()
					store := newFakeStore()
					ev := &fakeEvidenceSink{}
					coord := newTestCoordinator(t, exec, store, ev)
					launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
					if err != nil {
						t.Fatalf("Launch failed: %v", err)
					}
					switch op {
					case "inspect":
						exec.onInspect = func(context.Context, ce.InspectRequest) (ce.InspectResult, error) {
							return ce.InspectResult{}, variant.err
						}
					case "stop":
						exec.onStop = func(context.Context, ce.StopRequest) (ce.StopResult, error) { return ce.StopResult{}, variant.err }
					case "wait":
						exec.onWait = func(context.Context, ce.WaitRequest) (ce.WaitResult, error) { return ce.WaitResult{}, variant.err }
					case "remove":
						exec.onRemove = func(context.Context, ce.RemoveRequest) (ce.RemoveResult, error) {
							return ce.RemoveResult{}, variant.err
						}
					case "evidence":
						ev.err = variant.err
					case "journal":
						store.casHook = func(expectedVersion uint64, next ce.AttemptRecord) error {
							if next.State == ce.StateStopping {
								return variant.err
							}
							return nil
						}
					}
					out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
						Ownership:  validOwnership(),
						InstanceID: launched.Record.InstanceID,
					})
					assertNotNoLaunch(t, op+"_"+variant.name, out, err, variant.wantDeadline)
				})
			}
		})
	}
}

// ---- Review4 Finding: terminal cleanup receipt binds ExitCode presence and value ----

func TestTerminalCleanupReceiptBindsExitCodePresenceAndValue(t *testing.T) {
	t.Run("tampered_or_dropped_exit_code_on_replay_rejected_by_reconcile_stop_and_retry", func(t *testing.T) {
		exec := newFakeExecutor()
		exec.exitCode = 42
		store := newFakeStore()
		coord1 := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})

		launched, err := coord1.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		done, err := coord1.StopAndCleanup(context.Background(), ce.StopRequest{
			Ownership:  validOwnership(),
			InstanceID: launched.Record.InstanceID,
		})
		if err != nil || done.Kind != ce.OutcomeRemoved {
			t.Fatalf("StopAndCleanup got (%s, %v), want (REMOVED, nil)", done.Kind, err)
		}
		valid := store.mustRecord(t, validOwnership().AttemptID)
		if valid.ExitCode == nil || *valid.ExitCode != 42 {
			t.Fatalf("expected ExitCode=42 on valid terminal record, got %+v", valid.ExitCode)
		}

		// Valid unchanged result still recovers cleanly after restart.
		coord2 := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
		if out, err := coord2.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); err != nil || out.Kind != ce.OutcomeRemoved || out.Record.ExitCode == nil || *out.Record.ExitCode != 42 {
			t.Fatalf("valid restart Reconcile got (%s, %v, exit=%v), want (REMOVED, nil, 42)", out.Kind, err, out.Record.ExitCode)
		}
		if err := ce.CanAdmitRetry(valid); err != nil {
			t.Fatalf("valid unchanged terminal record must admit retry: %v", err)
		}

		zero := 0
		other := 7
		tampers := []struct {
			name string
			exit *int
		}{
			{"nonzero_changed_to_zero", &zero},
			{"nonzero_changed_to_other", &other},
			{"exit_code_dropped_nil", nil},
		}
		for _, tc := range tampers {
			t.Run(tc.name, func(t *testing.T) {
				tampered := valid
				tampered.ExitCode = tc.exit

				tExec := newFakeExecutor()
				tStore := newFakeStore()
				tStore.seed(tampered)
				tCoord := newTestCoordinator(t, tExec, tStore, &fakeEvidenceSink{})

				if out, err := tCoord.Reconcile(context.Background(), ce.ReconcileRequest{Ownership: validOwnership()}); !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
					t.Fatalf("Reconcile on tampered ExitCode got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", out.Kind, err)
				} else if err := ce.CanAdmitRetry(out.Record); err == nil {
					t.Fatalf("Reconcile returned retry-eligible record on tampered ExitCode")
				}
				if out, err := tCoord.StopAndCleanup(context.Background(), ce.StopRequest{Ownership: validOwnership(), InstanceID: valid.InstanceID}); !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
					t.Fatalf("StopAndCleanup on tampered ExitCode got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", out.Kind, err)
				} else if err := ce.CanAdmitRetry(out.Record); err == nil {
					t.Fatalf("StopAndCleanup returned retry-eligible record on tampered ExitCode")
				}
				if err := ce.CanAdmitRetry(tampered); err == nil {
					t.Fatalf("CanAdmitRetry accepted tampered ExitCode (%s)", tc.name)
				}
				if len(tExec.callLog()) != 0 {
					t.Fatalf("tampered replay must issue zero executor calls: %v", tExec.callLog())
				}
			})
		}
	})

	t.Run("immediate_readback_with_substituted_or_dropped_exit_code_rejected", func(t *testing.T) {
		zero := 0
		cases := []struct {
			name string
			exit *int
		}{
			{"substituted_zero_on_readback", &zero},
			{"dropped_nil_on_readback", nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				exec := newFakeExecutor()
				exec.exitCode = 13
				store := newFakeStore()
				coord := newTestCoordinator(t, exec, store, &fakeEvidenceSink{})
				launched, err := coord.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
				if err != nil {
					t.Fatalf("Launch failed: %v", err)
				}
				store.readBackHook = func(r ce.AttemptRecord) ce.AttemptRecord {
					if r.State == ce.StateRemoved {
						r.ExitCode = tc.exit
					}
					return r
				}
				out, err := coord.StopAndCleanup(context.Background(), ce.StopRequest{
					Ownership:  validOwnership(),
					InstanceID: launched.Record.InstanceID,
				})
				if !errors.Is(err, ce.ErrCleanupUnverified) || out.Kind != ce.OutcomeUnknown {
					t.Fatalf("%s: got (%s, %v), want (UNKNOWN, ErrCleanupUnverified)", tc.name, out.Kind, err)
				}
				if err := ce.CanAdmitRetry(out.Record); err == nil {
					t.Fatalf("%s: failed read-back must NOT admit retry", tc.name)
				}
			})
		}
	})
}
