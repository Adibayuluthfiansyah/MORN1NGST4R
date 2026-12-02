package sandboxrunner

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

var errWallDeadlineExceeded = errors.New("sandboxrunner: attempt wall deadline exceeded")

// CoordinatorOwnership mirrors the Stage 1 containerexecutor ownership tuple.
type CoordinatorOwnership struct {
	JobID             string
	AttemptID         string
	Epoch             int
	OperationDigest   string
	BackendID         string
	BackendGeneration uint64
}

// CoordinatorRecord mirrors the receipt-bound fields of a Stage 1 AttemptRecord.
type CoordinatorRecord struct {
	State            OutcomeKind
	Ownership        CoordinatorOwnership
	InstanceID       string
	LastOperationID  string
	ExitCode         *int
	TimedOut         bool
	RetryBlockReason job.RetryBlockReason
	Deadline         time.Time
	NoLaunchProof    bool
	NoLaunchReceipt  string
	EvidenceProofRef string
	CleanupVerified  bool
	CleanupReceipt   string
	TerminalProof    bool
}

// CoordinatorOutcome mirrors Stage 1 containerexecutor.Outcome.
type CoordinatorOutcome struct {
	Kind   OutcomeKind
	Record CoordinatorRecord
}

// InspectedInstance mirrors Stage 1 containerexecutor.ObservedInstance.
type InspectedInstance struct {
	InstanceID      string
	Ownership       CoordinatorOwnership
	OwnershipProved bool
	Policy          ObservedPolicy
}

// LifecycleCoordinator is the production-source contract matching frozen Stage 1
// containerexecutor.Coordinator (Launch, Reconcile, StopAndCleanup) plus
// read-only inspection, read-only journal lookup, and exit waiting.
type LifecycleCoordinator interface {
	Launch(ctx context.Context, own CoordinatorOwnership, policy HardenedPolicy, deadline time.Time) (CoordinatorOutcome, error)
	Reconcile(ctx context.Context, own CoordinatorOwnership) (CoordinatorOutcome, error)
	StopAndCleanup(ctx context.Context, opID string, own CoordinatorOwnership, instanceID string, timeoutDeadline time.Time) (CoordinatorOutcome, error)
	RecoverProtective(ctx context.Context, opID string, own CoordinatorOwnership, instanceID string) (CoordinatorOutcome, error)
	Inspect(ctx context.Context, own CoordinatorOwnership, instanceID string) ([]InspectedInstance, error)
	LookupRecord(ctx context.Context, own CoordinatorOwnership) (CoordinatorRecord, bool, error)
	WaitForExit(ctx context.Context, own CoordinatorOwnership, instanceID string) error
}

// CoordinatorAdapter is the reviewed production-source Controller translation
// over a LifecycleCoordinator. It validates inspected ownership independently,
// binds terminal exit codes and verified wall-clock timeout causes strictly
// from the coordinator's single settled terminal record, supports read-only
// journal lookup for terminal NO_LAUNCH/REMOVED recovery without repeating
// backend mutations, and refuses mismatched or ambiguous outcomes fail-closed.
type CoordinatorAdapter struct {
	coord LifecycleCoordinator
	now   func() time.Time
}

var _ Controller = (*CoordinatorAdapter)(nil)

// NewCoordinatorAdapter constructs a CoordinatorAdapter using time.Now, failing
// closed on nil coordinator.
func NewCoordinatorAdapter(coord LifecycleCoordinator) (*CoordinatorAdapter, error) {
	return NewCoordinatorAdapterWithClock(coord, time.Now)
}

// NewCoordinatorAdapterWithClock constructs a CoordinatorAdapter with an
// explicit clock, failing closed on nil dependencies.
func NewCoordinatorAdapterWithClock(coord LifecycleCoordinator, now func() time.Time) (*CoordinatorAdapter, error) {
	if coord == nil || now == nil {
		return nil, fmt.Errorf("%w: lifecycle coordinator and clock are required", ErrInvalidConfig)
	}
	return &CoordinatorAdapter{coord: coord, now: now}, nil
}

func coordinatorOwnershipOf(id AttemptIdentity) CoordinatorOwnership {
	return CoordinatorOwnership{
		JobID:             id.JobID,
		AttemptID:         id.AttemptID,
		Epoch:             id.ClaimEpoch,
		OperationDigest:   id.digestHex(),
		BackendID:         id.BackendID,
		BackendGeneration: id.BackendGeneration,
	}
}

func verifyInspectedOwnership(inst InspectedInstance, expected CoordinatorOwnership, expectedRef string) error {
	if !inst.OwnershipProved {
		return fmt.Errorf("%w: inspected instance ownership is not proved", ErrOwnershipMismatch)
	}
	if !isNonEmptyToken(inst.InstanceID) {
		return fmt.Errorf("%w: inspected instance id is empty", ErrOwnershipMismatch)
	}
	if expectedRef != "" && inst.InstanceID != expectedRef {
		return fmt.Errorf("%w: inspected instance %q disagrees with expected %q", ErrOwnershipMismatch, inst.InstanceID, expectedRef)
	}
	if inst.Ownership != expected {
		return fmt.Errorf("%w: inspected ownership disagrees with recorded attempt authority", ErrOwnershipMismatch)
	}
	return nil
}

func (a *CoordinatorAdapter) Launch(ctx context.Context, id AttemptIdentity, policy HardenedPolicy, deadline time.Time) (LaunchResult, error) {
	own := coordinatorOwnershipOf(id)
	out, err := a.coord.Launch(ctx, own, policy, deadline)
	if err != nil {
		if out.Kind == OutcomeNoLaunch && out.Record.NoLaunchProof &&
			out.Record.Ownership == own && out.Record.InstanceID == "" &&
			isNonEmptyToken(out.Record.NoLaunchReceipt) && isNonEmptyToken(out.Record.LastOperationID) {
			return LaunchResult{
				Kind:                OutcomeNoLaunch,
				OperationID:         out.Record.LastOperationID,
				NoLaunchProofRef:    out.Record.NoLaunchReceipt,
				NoEarlierSideEffect: true,
			}, err
		}
		return LaunchResult{Kind: OutcomeUnknown}, err
	}
	if out.Kind != OutcomeRunning || out.Record.Ownership != own || !isNonEmptyToken(out.Record.InstanceID) {
		return LaunchResult{Kind: OutcomeUnknown}, fmt.Errorf("%w: coordinator launch returned %q without verified running instance", ErrAttemptUnknown, out.Kind)
	}
	if out.Record.Deadline.IsZero() || out.Record.Deadline.After(deadline) {
		return LaunchResult{Kind: OutcomeUnknown}, fmt.Errorf("%w: coordinator launch deadline is absent or exceeds authorized budget", ErrAttemptUnknown)
	}
	instances, ierr := a.coord.Inspect(ctx, own, out.Record.InstanceID)
	if ierr != nil || len(instances) != 1 {
		return LaunchResult{Kind: OutcomeUnknown}, fmt.Errorf("%w: post-launch inspect returned %d instances: %v", ErrAttemptUnknown, len(instances), ierr)
	}
	if verr := verifyInspectedOwnership(instances[0], own, out.Record.InstanceID); verr != nil {
		return LaunchResult{Kind: OutcomeUnknown}, verr
	}
	return LaunchResult{
		Kind:               OutcomeRunning,
		InstanceID:         instances[0].InstanceID,
		InstanceBindingRef: "ce-bind-" + instances[0].InstanceID,
		ObservedPolicy:     instances[0].Policy,
		OperationID:        out.Record.LastOperationID,
		Deadline:           out.Record.Deadline,
	}, nil
}

func (a *CoordinatorAdapter) WaitAndCleanup(ctx context.Context, id AttemptIdentity, instanceID string, wallDeadline time.Time, cleanupBudget time.Duration) (WaitOutcome, error) {
	if wallDeadline.IsZero() || cleanupBudget <= 0 {
		return WaitOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: positive wall deadline and cleanup budget are required", ErrInvalidConfig)
	}
	own := coordinatorOwnershipOf(id)
	wctx, cancel := context.WithDeadlineCause(ctx, wallDeadline, errWallDeadlineExceeded)
	werr := a.coord.WaitForExit(wctx, own, instanceID)
	deadlineElapsed := !a.now().Before(wallDeadline)
	waitCause := context.Cause(wctx)
	cancel()

	if err := ctx.Err(); err != nil {
		return WaitOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: wait cancelled: %w", ErrAttemptUnknown, err)
	}
	// A late response cannot establish an on-time exit, even with a nil error.
	if werr == nil {
		werr = waitCause
	}
	timedOut := deadlineElapsed && (werr == nil || errors.Is(waitCause, errWallDeadlineExceeded))
	if werr != nil && !timedOut {
		return WaitOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: ambiguous wait error: %w", ErrAttemptUnknown, werr)
	}

	// Cleanup runs under its own separate finite budget so a wall-timed-out
	// container can still be stopped, evidence-retained, and removed cleanly.
	var timeoutDeadline time.Time
	if timedOut {
		timeoutDeadline = wallDeadline
	}
	cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupBudget)
	stopOut, serr := a.coord.StopAndCleanup(cctx, "stop-"+id.AttemptID, own, instanceID, timeoutDeadline)
	ccancel()
	if serr != nil || stopOut.Kind != OutcomeRemoved || !stopOut.Record.TerminalProof || !stopOut.Record.CleanupVerified ||
		stopOut.Record.Ownership != own || stopOut.Record.InstanceID != instanceID || stopOut.Record.ExitCode == nil {
		return WaitOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: wait cleanup did not settle with receipt-bound exit status", ErrCleanupUnverified)
	}
	if (timedOut && !stopOut.Record.TimedOut) ||
		(stopOut.Record.TimedOut && !stopOut.Record.Deadline.Equal(wallDeadline)) {
		return WaitOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: cleanup receipt disagrees with attempt timeout", ErrAttemptUnknown)
	}
	code := *stopOut.Record.ExitCode
	return WaitOutcome{
		Kind:                 OutcomeRemoved,
		InstanceID:           instanceID,
		InstanceBindingRef:   "ce-bind-" + instanceID,
		OperationID:          stopOut.Record.LastOperationID,
		ExitCode:             &code,
		TimedOut:             stopOut.Record.TimedOut,
		RetryBlockReason:     stopOut.Record.RetryBlockReason,
		TerminationConfirmed: true,
		CleanupVerified:      true,
		EvidenceRef:          stopOut.Record.EvidenceProofRef,
		ReceiptRef:           stopOut.Record.CleanupReceipt,
	}, nil
}

func (a *CoordinatorAdapter) StopAndCleanup(ctx context.Context, id AttemptIdentity, instanceID string) (CleanupOutcome, error) {
	own := coordinatorOwnershipOf(id)
	out, err := a.coord.StopAndCleanup(ctx, "stop-"+id.AttemptID, own, instanceID, time.Time{})
	if err != nil || out.Kind != OutcomeRemoved || !out.Record.TerminalProof || !out.Record.CleanupVerified ||
		out.Record.Ownership != own || out.Record.InstanceID != instanceID {
		return CleanupOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: stop cleanup did not settle", ErrCleanupUnverified)
	}
	return CleanupOutcome{
		Kind:                 OutcomeRemoved,
		InstanceID:           instanceID,
		InstanceBindingRef:   "ce-bind-" + instanceID,
		OperationID:          out.Record.LastOperationID,
		ExitCode:             out.Record.ExitCode,
		TimedOut:             out.Record.TimedOut,
		RetryBlockReason:     out.Record.RetryBlockReason,
		TerminationConfirmed: true,
		CleanupVerified:      true,
		EvidenceRef:          out.Record.EvidenceProofRef,
		ReceiptRef:           out.Record.CleanupReceipt,
	}, nil
}

func (a *CoordinatorAdapter) LookupOwned(ctx context.Context, id AttemptIdentity, processRef string) (outbound.AttemptOwnedInstance, error) {
	own := coordinatorOwnershipOf(id)
	instances, err := a.coord.Inspect(ctx, own, processRef)
	if err != nil {
		return outbound.AttemptOwnedInstance{}, err
	}
	if len(instances) > 1 {
		return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: duplicate owned instances observed (%d)", ErrOwnershipMismatch, len(instances))
	}
	if len(instances) == 1 {
		inst := instances[0]
		if verr := verifyInspectedOwnership(inst, own, processRef); verr != nil {
			return outbound.AttemptOwnedInstance{}, verr
		}
		// Cross-check read-only journal when present to detect contradictions
		// between a live container and a terminal NO_LAUNCH/REMOVED record.
		rec, found, jerr := a.coord.LookupRecord(ctx, own)
		if jerr != nil {
			return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: journal lookup failed: %v", ErrAttemptUnknown, jerr)
		}
		if found {
			if rec.Ownership != own {
				return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: journal ownership disagrees with inspected instance", ErrOwnershipMismatch)
			}
			if rec.State == OutcomeNoLaunch || rec.State == OutcomeRemoved {
				return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: live instance contradicts terminal journal state %q", ErrOwnershipMismatch, rec.State)
			}
		}
		return outbound.AttemptOwnedInstance{
			JobID:              inst.Ownership.JobID,
			AttemptID:          inst.Ownership.AttemptID,
			ClaimEpoch:         inst.Ownership.Epoch,
			Worker:             id.Worker,
			RecoveryGeneration: id.RecoveryGeneration,
			OperationDigest:    id.OperationDigest,
			BackendID:          inst.Ownership.BackendID,
			BackendGeneration:  inst.Ownership.BackendGeneration,
			InstanceID:         inst.InstanceID,
			InstanceBindingRef: "ce-bind-" + inst.InstanceID,
		}, nil
	}

	// Zero live instances: absence alone is ambiguous. Only a verified,
	// read-only terminal journal record (NO_LAUNCH or REMOVED) authorizes
	// recovery to proceed to ReconcileAndCleanup without backend mutation.
	rec, found, jerr := a.coord.LookupRecord(ctx, own)
	if jerr != nil {
		return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: journal lookup failed: %v", ErrAttemptUnknown, jerr)
	}
	if !found {
		return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: no owned instance and no journal record", ErrOwnershipMismatch)
	}
	if rec.Ownership != own {
		return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: journal ownership mismatch", ErrOwnershipMismatch)
	}
	switch rec.State {
	case OutcomeNoLaunch:
		if processRef != "" || !rec.NoLaunchProof || rec.InstanceID != "" ||
			!isNonEmptyToken(rec.NoLaunchReceipt) || !isNonEmptyToken(rec.LastOperationID) {
			return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: invalid terminal no-launch journal record", ErrOwnershipMismatch)
		}
		return outbound.AttemptOwnedInstance{
			JobID:               rec.Ownership.JobID,
			AttemptID:           rec.Ownership.AttemptID,
			ClaimEpoch:          rec.Ownership.Epoch,
			Worker:              id.Worker,
			RecoveryGeneration:  id.RecoveryGeneration,
			OperationDigest:     id.OperationDigest,
			BackendID:           rec.Ownership.BackendID,
			BackendGeneration:   rec.Ownership.BackendGeneration,
			NoLaunch:            true,
			NoEarlierSideEffect: true,
		}, nil
	case OutcomeRemoved:
		if rec.NoLaunchProof || !rec.TerminalProof || !rec.CleanupVerified ||
			!isNonEmptyToken(rec.InstanceID) || !isNonEmptyToken(rec.CleanupReceipt) ||
			!isNonEmptyToken(rec.EvidenceProofRef) || !isNonEmptyToken(rec.LastOperationID) {
			return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: invalid terminal removed journal record", ErrOwnershipMismatch)
		}
		if processRef != "" && rec.InstanceID != processRef {
			return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: removed journal instance %q disagrees with ProcessRef %q", ErrOwnershipMismatch, rec.InstanceID, processRef)
		}
		return outbound.AttemptOwnedInstance{
			JobID:              rec.Ownership.JobID,
			AttemptID:          rec.Ownership.AttemptID,
			ClaimEpoch:         rec.Ownership.Epoch,
			Worker:             id.Worker,
			RecoveryGeneration: id.RecoveryGeneration,
			OperationDigest:    id.OperationDigest,
			BackendID:          rec.Ownership.BackendID,
			BackendGeneration:  rec.Ownership.BackendGeneration,
			InstanceID:         rec.InstanceID,
			InstanceBindingRef: "ce-bind-" + rec.InstanceID,
		}, nil
	default:
		return outbound.AttemptOwnedInstance{}, fmt.Errorf("%w: absence of instance with non-terminal journal state %q remains unresolved", ErrOwnershipMismatch, rec.State)
	}
}

func (a *CoordinatorAdapter) ReconcileAndCleanup(ctx context.Context, id AttemptIdentity, processRef string) (CleanupOutcome, error) {
	own := coordinatorOwnershipOf(id)
	recOut, err := a.coord.Reconcile(ctx, own)
	if err != nil && recOut.Kind != OutcomeCleanupOnly {
		if recOut.Kind == OutcomeUnknown {
			protOut, perr := a.coord.RecoverProtective(ctx, "recover-"+id.AttemptID, own, processRef)
			if perr == nil && protOut.Kind == OutcomeRemoved && protOut.Record.TerminalProof && protOut.Record.CleanupVerified &&
				protOut.Record.Ownership == own && isNonEmptyToken(protOut.Record.InstanceID) &&
				isNonEmptyToken(protOut.Record.CleanupReceipt) && isNonEmptyToken(protOut.Record.EvidenceProofRef) &&
				isNonEmptyToken(protOut.Record.LastOperationID) &&
				(processRef == "" || protOut.Record.InstanceID == processRef) {
				return CleanupOutcome{
					Kind:                 OutcomeRemoved,
					InstanceID:           protOut.Record.InstanceID,
					InstanceBindingRef:   "ce-bind-" + protOut.Record.InstanceID,
					OperationID:          protOut.Record.LastOperationID,
					ExitCode:             protOut.Record.ExitCode,
					TimedOut:             protOut.Record.TimedOut,
					RetryBlockReason:     protOut.Record.RetryBlockReason,
					TerminationConfirmed: true,
					CleanupVerified:      true,
					EvidenceRef:          protOut.Record.EvidenceProofRef,
					ReceiptRef:           protOut.Record.CleanupReceipt,
				}, nil
			}
		}
		return CleanupOutcome{Kind: OutcomeUnknown}, err
	}
	if recOut.Record.Ownership != own {
		return CleanupOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: reconciled record ownership mismatch", ErrOwnershipMismatch)
	}
	switch recOut.Kind {
	case OutcomeNoLaunch:
		if !recOut.Record.NoLaunchProof || recOut.Record.InstanceID != "" || processRef != "" ||
			!isNonEmptyToken(recOut.Record.NoLaunchReceipt) || !isNonEmptyToken(recOut.Record.LastOperationID) {
			return CleanupOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: incomplete no-launch reconciliation", ErrCleanupUnverified)
		}
		return CleanupOutcome{
			Kind:                 OutcomeNoLaunch,
			NoLaunch:             true,
			NoEarlierSideEffect:  true,
			OperationID:          recOut.Record.LastOperationID,
			TerminationConfirmed: true,
			CleanupVerified:      true,
			ReceiptRef:           recOut.Record.NoLaunchReceipt,
		}, nil
	case OutcomeRemoved:
		if !recOut.Record.TerminalProof || !recOut.Record.CleanupVerified || !isNonEmptyToken(recOut.Record.InstanceID) ||
			!isNonEmptyToken(recOut.Record.CleanupReceipt) || !isNonEmptyToken(recOut.Record.EvidenceProofRef) || !isNonEmptyToken(recOut.Record.LastOperationID) {
			return CleanupOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: incomplete removed reconciliation", ErrCleanupUnverified)
		}
		if processRef != "" && recOut.Record.InstanceID != processRef {
			return CleanupOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: reconciled instance disagrees with ProcessRef", ErrOwnershipMismatch)
		}
		return CleanupOutcome{
			Kind:                 OutcomeRemoved,
			InstanceID:           recOut.Record.InstanceID,
			InstanceBindingRef:   "ce-bind-" + recOut.Record.InstanceID,
			OperationID:          recOut.Record.LastOperationID,
			ExitCode:             recOut.Record.ExitCode,
			TimedOut:             recOut.Record.TimedOut,
			RetryBlockReason:     recOut.Record.RetryBlockReason,
			TerminationConfirmed: true,
			CleanupVerified:      true,
			EvidenceRef:          recOut.Record.EvidenceProofRef,
			ReceiptRef:           recOut.Record.CleanupReceipt,
		}, nil
	case OutcomeUnknown, OutcomeDenied:
		return CleanupOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: reconcile returned %q", ErrAttemptUnknown, recOut.Kind)
	default:
		instID := recOut.Record.InstanceID
		if !isNonEmptyToken(instID) || (processRef != "" && instID != processRef) {
			return CleanupOutcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: reconciled instance mismatch", ErrOwnershipMismatch)
		}
		return a.StopAndCleanup(ctx, id, instID)
	}
}
