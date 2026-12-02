package containerexecutor_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ce "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/containerexecutor"
)

func TestCoordinatorEgressLifecycleFailureOverlapAndCloseErrors(t *testing.T) {
	fixedNow := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)

	t.Run("launch_binds_egress_and_stop_closes_it", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		var createEgress, startEgress *ce.EgressBinding
		exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
			createEgress = req.Egress
			exec.mu.Lock()
			defer exec.mu.Unlock()
			return exec.createLocal(req), nil
		}
		exec.onStart = func(ctx context.Context, req ce.StartRequest) (ce.StartResult, error) {
			startEgress = req.Egress
			exec.mu.Lock()
			defer exec.mu.Unlock()
			inst := exec.instances[req.InstanceID]
			inst.State = ce.StateRunning
			inst.Settlement = &ce.SettlementProof{
				Confirmed: true, OperationID: req.OperationID, Intent: ce.IntentStart,
				Ownership: req.Ownership, InstanceID: req.InstanceID,
			}
			return ce.StartResult{InstanceID: req.InstanceID}, nil
		}
		var opened, closed atomic.Int32
		c, err := ce.NewCoordinator(ce.CoordinatorConfig{
			Executor: exec, Store: store, Evidence: ev, Redactor: &fakeRedactor{},
			Now: func() time.Time { return fixedNow }, OpTimeout: 5 * time.Second,
			OpenEgress: func(context.Context, ce.OwnershipBinding) (string, error) {
				opened.Add(1)
				return "/tmp/eg-1/egress.sock", nil
			},
			CloseEgress: func(context.Context, ce.OwnershipBinding) error {
				closed.Add(1)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewCoordinator: %v", err)
		}
		own := validOwnership()
		out, err := c.Launch(context.Background(), ce.LaunchRequest{Ownership: own, Policy: validPolicy()})
		if err != nil || out.Kind != ce.OutcomeRunning {
			t.Fatalf("Launch = (%v, %v), want OutcomeRunning", out.Kind, err)
		}
		if createEgress == nil || !createEgress.Required || createEgress.SocketPath != "/tmp/eg-1/egress.sock" || createEgress.AttemptID != own.AttemptID {
			t.Fatalf("Create egress binding = %+v", createEgress)
		}
		if startEgress == nil || *startEgress != *createEgress {
			t.Fatalf("Start egress binding = %+v, want %+v", startEgress, createEgress)
		}
		if opened.Load() != 1 || closed.Load() != 0 {
			t.Fatalf("after launch opened=%d closed=%d, want 1/0", opened.Load(), closed.Load())
		}
		stopOut, err := c.StopAndCleanup(context.Background(), ce.StopRequest{
			OperationID: "stop-1", Ownership: own, InstanceID: out.Record.InstanceID,
		})
		if err != nil || stopOut.Kind != ce.OutcomeRemoved {
			t.Fatalf("StopAndCleanup = (%v, %v), want OutcomeRemoved", stopOut.Kind, err)
		}
		if closed.Load() != 1 {
			t.Fatalf("after stop closed=%d, want 1", closed.Load())
		}
	})

	t.Run("launch_failure_closes_egress_and_propagates_close_error", func(t *testing.T) {
		for _, failClose := range []bool{false, true} {
			exec := newFakeExecutor()
			store := newFakeStore()
			ev := &fakeEvidenceSink{}
			now := fixedNow
			var closed atomic.Int32
			c, err := ce.NewCoordinator(ce.CoordinatorConfig{
				Executor: exec, Store: store, Evidence: ev, Redactor: &fakeRedactor{},
				Now: func() time.Time { return now }, OpTimeout: 5 * time.Second,
				OpenEgress: func(context.Context, ce.OwnershipBinding) (string, error) {
					// Advance clock past wall deadline after OpenEgress so Launch
					// fails before Create dispatch with OutcomeNoLaunch.
					now = now.Add(time.Hour)
					return "/tmp/eg-fail/egress.sock", nil
				},
				CloseEgress: func(context.Context, ce.OwnershipBinding) error {
					closed.Add(1)
					if failClose {
						return errors.New("socket close boom")
					}
					return nil
				},
			})
			if err != nil {
				t.Fatalf("NewCoordinator: %v", err)
			}
			out, err := c.Launch(context.Background(), ce.LaunchRequest{Ownership: validOwnership(), Policy: validPolicy()})
			if closed.Load() != 1 {
				t.Fatalf("failClose=%v: closed=%d, want 1", failClose, closed.Load())
			}
			if !failClose {
				if out.Kind != ce.OutcomeNoLaunch || !errors.Is(err, ce.ErrNoLaunchRefused) {
					t.Fatalf("failClose=false: got (%v, %v), want OutcomeNoLaunch", out.Kind, err)
				}
			} else {
				if out.Kind != ce.OutcomeUnknown || !errors.Is(err, ce.ErrCleanupUnverified) || out.Record.NoLaunchProof {
					t.Fatalf("failClose=true: got (%v, %v, proof=%v), want OutcomeUnknown + ErrCleanupUnverified + stripped proof", out.Kind, err, out.Record.NoLaunchProof)
				}
			}
		}
	})

	t.Run("stop_and_reconcile_fail_closed_on_close_egress_error", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		var closeErr atomic.Pointer[error]
		c, err := ce.NewCoordinator(ce.CoordinatorConfig{
			Executor: exec, Store: store, Evidence: ev, Redactor: &fakeRedactor{},
			Now: func() time.Time { return fixedNow }, OpTimeout: 5 * time.Second,
			OpenEgress: func(context.Context, ce.OwnershipBinding) (string, error) {
				return "/tmp/eg-err/egress.sock", nil
			},
			CloseEgress: func(context.Context, ce.OwnershipBinding) error {
				if p := closeErr.Load(); p != nil {
					return *p
				}
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewCoordinator: %v", err)
		}
		own := validOwnership()
		out, err := c.Launch(context.Background(), ce.LaunchRequest{Ownership: own, Policy: validPolicy()})
		if err != nil || out.Kind != ce.OutcomeRunning {
			t.Fatalf("Launch = (%v, %v)", out.Kind, err)
		}
		boom := errors.New("close failed")
		closeErr.Store(&boom)

		if stopOut, err := c.StopAndCleanup(context.Background(), ce.StopRequest{
			OperationID: "stop-err", Ownership: own, InstanceID: out.Record.InstanceID,
		}); stopOut.Kind != ce.OutcomeUnknown || !errors.Is(err, ce.ErrCleanupUnverified) {
			t.Fatalf("StopAndCleanup on close error = (%v, %v), want OutcomeUnknown + ErrCleanupUnverified", stopOut.Kind, err)
		}
		if recOut, err := c.Reconcile(context.Background(), ce.ReconcileRequest{
			Ownership: own, CloseEgress: true,
		}); recOut.Kind != ce.OutcomeUnknown || !errors.Is(err, ce.ErrCleanupUnverified) {
			t.Fatalf("Reconcile(CloseEgress:true) on close error = (%v, %v), want OutcomeUnknown + ErrCleanupUnverified", recOut.Kind, err)
		}
	})

	t.Run("overlapping_stop_during_in_flight_launch_closes_egress_and_fences_mutation", func(t *testing.T) {
		exec := newFakeExecutor()
		store := newFakeStore()
		ev := &fakeEvidenceSink{}
		inCreate := make(chan struct{})
		releaseCreate := make(chan struct{})
		exec.onCreate = func(ctx context.Context, req ce.CreateRequest) (ce.CreateResult, error) {
			close(inCreate)
			<-releaseCreate
			return ce.CreateResult{}, errors.New("create interrupted")
		}
		var closed atomic.Int32
		c, err := ce.NewCoordinator(ce.CoordinatorConfig{
			Executor: exec, Store: store, Evidence: ev, Redactor: &fakeRedactor{},
			Now: func() time.Time { return fixedNow }, OpTimeout: 5 * time.Second,
			OpenEgress: func(context.Context, ce.OwnershipBinding) (string, error) {
				return "/tmp/eg-overlap/egress.sock", nil
			},
			CloseEgress: func(context.Context, ce.OwnershipBinding) error {
				closed.Add(1)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewCoordinator: %v", err)
		}
		own := validOwnership()
		launchDone := make(chan ce.Outcome, 1)
		go func() {
			out, _ := c.Launch(context.Background(), ce.LaunchRequest{Ownership: own, Policy: validPolicy()})
			launchDone <- out
		}()
		<-inCreate
		stopOut, stopErr := c.StopAndCleanup(context.Background(), ce.StopRequest{OperationID: "stop-overlap", Ownership: own})
		if stopOut.Kind != ce.OutcomeDenied || !errors.Is(stopErr, ce.ErrConcurrentMutation) {
			t.Fatalf("overlapping StopAndCleanup = (%v, %v), want OutcomeDenied + ErrConcurrentMutation", stopOut.Kind, stopErr)
		}
		if closed.Load() < 1 {
			t.Fatalf("overlapping StopAndCleanup did not close egress (closed=%d)", closed.Load())
		}
		close(releaseCreate)
		if got := <-launchDone; got.Kind != ce.OutcomeUnknown {
			t.Fatalf("Launch after fenced overlap = %v, want OutcomeUnknown", got.Kind)
		}
	})
}
