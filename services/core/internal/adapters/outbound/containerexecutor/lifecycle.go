package containerexecutor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
)

// CoordinatorConfig wires the injected dependencies for Coordinator.
type CoordinatorConfig struct {
	Executor  ContainerExecutor
	Store     AttemptStore
	Evidence  EvidenceSink
	Redactor  EvidenceRedactor
	Now       func() time.Time
	OpTimeout time.Duration
	// OpenEgress resolves authorization for this attempt and returns its socket.
	// An empty path permits only a network-disabled attempt. CloseEgress is
	// idempotent and only closes the socket belonging to the supplied attempt.
	OpenEgress  func(context.Context, OwnershipBinding) (string, error)
	CloseEgress func(context.Context, OwnershipBinding) error
}

// Coordinator owns fail-closed attempt lifecycle ordering and reconciliation.
//
// Timeout budget model:
//   - Launch wall deadline (policy.Limits.WallDeadline, stored in
//     AttemptRecord.Deadline): absolute ceiling for Launch operations from
//     initial Get through running verification.
//   - Bounded cleanup budget (min(OpTimeout, WallDeadline) in StopAndCleanup):
//     independent finite budget so a container whose launch wall deadline
//     expired can still be stopped and cleaned up without hanging unboundedly.
//   - Uncertainty-write budget (OpTimeout on context.WithoutCancel in
//     markUnknown and recordNotDispatched): finite journal-write budget
//     independent of caller cancellation so known non-dispatch or ambiguous
//     state can be durably recorded after cancellation or budget expiry.
type Coordinator struct {
	cfg CoordinatorConfig
}

type attemptAnchorProvisioner interface {
	PrepareAttemptAnchor(context.Context, OwnershipBinding) (string, error)
}

type attemptFenceController interface {
	VerifyAndFreezeAttemptFence(context.Context, FenceRequest) (FenceProof, error)
	VerifyAttemptFenceHeld(context.Context, FenceRequest) error
	ReleaseAttemptAnchor(context.Context, OwnershipBinding, string) error
}

// NewCoordinator constructs a Coordinator, failing closed on any nil dependency
// or non-positive operation timeout.
func NewCoordinator(cfg CoordinatorConfig) (*Coordinator, error) {
	if cfg.Executor == nil || cfg.Store == nil || cfg.Evidence == nil || cfg.Redactor == nil || cfg.Now == nil || cfg.OpTimeout <= 0 {
		return nil, fmt.Errorf("%w: executor, store, evidence, redactor, clock, and positive op timeout are required", ErrInvalidDependency)
	}
	if (cfg.OpenEgress == nil) != (cfg.CloseEgress == nil) {
		return nil, fmt.Errorf("%w: egress open and close must be configured together", ErrInvalidDependency)
	}
	return &Coordinator{cfg: cfg}, nil
}

// Launch validates policy and ownership, persists intent, creates, inspects,
// starts, and verifies running state within the composed attempt wall budget.
func (c *Coordinator) Launch(ctx context.Context, req LaunchRequest) (out Outcome, retErr error) {
	if c == nil || ctx == nil {
		return Outcome{Kind: OutcomeNoLaunch}, fmt.Errorf("%w: %w", ErrNoLaunchRefused, ErrInvalidDependency)
	}
	if err := ctx.Err(); err != nil {
		return Outcome{Kind: OutcomeNoLaunch}, fmt.Errorf("%w: %w", ErrNoLaunchRefused, safeContextErr(err))
	}
	if err := ValidateOwnership(req.Ownership); err != nil {
		return Outcome{Kind: OutcomeNoLaunch}, fmt.Errorf("%w: %w", ErrNoLaunchRefused, err)
	}
	if err := ValidatePolicy(req.Policy); err != nil {
		return Outcome{Kind: OutcomeNoLaunch}, fmt.Errorf("%w: %w", ErrNoLaunchRefused, err)
	}

	now := c.cfg.Now()
	attemptDeadline := now.Add(req.Policy.Limits.WallDeadline)
	if !req.Deadline.IsZero() && req.Deadline.Before(attemptDeadline) {
		attemptDeadline = req.Deadline
	}

	getCtx, cancelGet := c.boundedCtx(ctx, attemptDeadline)
	_, exists, err := c.cfg.Store.Get(getCtx, req.Ownership.AttemptID)
	cancelGet()
	if err != nil {
		return Outcome{Kind: OutcomeNoLaunch}, wrapSafe(ErrNoLaunchRefused, ErrJournalWriteFailed, err, "journal_get_failed")
	}
	if exists {
		return Outcome{Kind: OutcomeDenied}, ErrConcurrentMutation
	}

	policy := clonePolicy(req.Policy)
	rec := AttemptRecord{
		Version:         1,
		Ownership:       req.Ownership,
		State:           StateCreating,
		LastIntent:      IntentCreate,
		LastOperationID: nextOperationID(req.Ownership.AttemptID, 1),
		LastDispatch:    DispatchInFlight,
		DesiredPolicy:   policy,
		Deadline:        attemptDeadline,
		UpdatedAt:       c.cfg.Now(),
	}
	casCtx, cancelCAS := c.boundedCtx(ctx, attemptDeadline)
	swapped, err := c.cfg.Store.CompareAndSwap(casCtx, 0, rec)
	cancelCAS()
	if err != nil {
		return Outcome{Kind: OutcomeNoLaunch}, wrapSafe(ErrNoLaunchRefused, ErrJournalWriteFailed, err, "journal_cas_failed")
	}
	if !swapped {
		return Outcome{Kind: OutcomeDenied}, ErrConcurrentMutation
	}
	var egress *EgressBinding
	launched := false
	if c.cfg.OpenEgress != nil {
		defer func() {
			if !launched {
				if cerr := c.closeEgress(context.WithoutCancel(ctx), req.Ownership); cerr != nil {
					out = Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(out.Record)}
					retErr = errors.Join(retErr, wrapSafe(ErrCleanupUnverified, nil, cerr, "egress_close_failed"))
				}
			}
		}()
		egressCtx, cancelEgress := c.boundedCtx(ctx, attemptDeadline)
		path, egressErr := c.cfg.OpenEgress(egressCtx, req.Ownership)
		cancelEgress()
		if egressErr != nil {
			return c.failCreateNotDispatched(ctx, rec, egressErr)
		}
		if path != "" {
			egress = &EgressBinding{Required: true, JobID: req.Ownership.JobID, AttemptID: req.Ownership.AttemptID, SocketPath: path}
		}
	}

	if provisioner, ok := c.cfg.Executor.(attemptAnchorProvisioner); ok {
		anchorCtx, cancelAnchor := c.boundedCtx(ctx, attemptDeadline)
		anchor, prepareErr := provisioner.PrepareAttemptAnchor(anchorCtx, req.Ownership)
		cancelAnchor()
		if prepareErr != nil {
			rec = c.markUnknown(ctx, rec, "anchor_prepare_failed")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, prepareErr, "anchor_prepare_failed")
		}
		if anchor != "" {
			rec, err = c.advance(ctx, attemptDeadline, rec, func(next *AttemptRecord) {
				next.AnchorInvocationRef = anchor
			})
			if err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
			}
		}
	}

	if err := c.budgetErr(ctx, attemptDeadline); err != nil {
		if rec.AnchorInvocationRef != "" {
			rec = c.markUnknown(ctx, rec, "budget_expired_after_anchor_binding")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
		}
		return c.failCreateNotDispatched(ctx, rec, err)
	}
	createCtx, cancelCreate := c.boundedCtx(ctx, attemptDeadline)
	if err := createCtx.Err(); err != nil {
		cancelCreate()
		if rec.AnchorInvocationRef != "" {
			rec = c.markUnknown(ctx, rec, "budget_expired_after_anchor_binding")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
		}
		return c.failCreateNotDispatched(ctx, rec, err)
	}
	createRes, err := c.cfg.Executor.Create(createCtx, CreateRequest{
		OperationID:         rec.LastOperationID,
		Ownership:           req.Ownership,
		Policy:              clonePolicy(policy),
		AnchorInvocationRef: rec.AnchorInvocationRef,
		Egress:              egress,
	})
	cancelCreate()
	if err != nil {
		rec = c.markUnknown(ctx, rec, "create_failed")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, err, "create_failed")
	}
	if !isNonEmptyToken(createRes.InstanceID) || createRes.Ownership != req.Ownership {
		// Never adopt an InstanceID returned with missing or conflicting ownership.
		rec = c.markUnknown(ctx, rec, "create_invalid_identity")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, ErrIdentityMismatch)
	}

	rec, err = c.advance(ctx, attemptDeadline, rec, func(next *AttemptRecord) {
		next.InstanceID = createRes.InstanceID
		next.State = StateCreated
		next.LastDispatch = DispatchSettled
		next.LastSettledNoEffect = false
		next.LastError = ""
	})
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
	}

	obs, kind, err := c.inspectExact(ctx, attemptDeadline, rec)
	if err != nil {
		rec = c.markUnknown(ctx, rec, safeDiagnosticCode(err, "post_create_inspect_failed"))
		return Outcome{Kind: kind, Record: rec}, err
	}
	if obs.State != StateCreated {
		rec = c.markUnknown(ctx, rec, "unexpected_state_after_create")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: unexpected state after create", ErrUnknownState)
	}

	if err := c.budgetErr(ctx, attemptDeadline); err != nil {
		rec = c.markUnknown(ctx, rec, "budget_expired_before_start")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: context or wall budget ended before start: %w", ErrUnknownState, safeContextErr(err))
	}

	prev := savedOpContext(rec)
	rec, err = c.advance(ctx, attemptDeadline, rec, func(next *AttemptRecord) {
		next.State = StateStarting
		next.LastIntent = IntentStart
		next.LastOperationID = nextOperationID(rec.Ownership.AttemptID, next.Version)
		next.LastDispatch = DispatchInFlight
		next.LastSettledNoEffect = false
		next.LastError = ""
	})
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
	}

	if err := c.budgetErr(ctx, attemptDeadline); err != nil {
		return c.failStartNotDispatched(ctx, rec, prev, err)
	}
	startCtx, cancelStart := c.boundedCtx(ctx, attemptDeadline)
	if err := startCtx.Err(); err != nil {
		cancelStart()
		return c.failStartNotDispatched(ctx, rec, prev, err)
	}
	startRes, err := c.cfg.Executor.Start(startCtx, StartRequest{
		OperationID:         rec.LastOperationID,
		Ownership:           rec.Ownership,
		InstanceID:          rec.InstanceID,
		AnchorInvocationRef: rec.AnchorInvocationRef,
		Egress:              egress,
	})
	cancelStart()
	if err != nil {
		rec = c.markUnknown(ctx, rec, "start_failed")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, err, "start_failed")
	}
	if startRes.InstanceID != rec.InstanceID {
		rec = c.markUnknown(ctx, rec, "start_mismatched_instance_id")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, ErrIdentityMismatch)
	}

	obs, kind, err = c.inspectExact(ctx, attemptDeadline, rec)
	if err != nil {
		rec = c.markUnknown(ctx, rec, safeDiagnosticCode(err, "post_start_inspect_failed"))
		return Outcome{Kind: kind, Record: rec}, err
	}
	if obs.State != StateRunning {
		rec = c.markUnknown(ctx, rec, "unexpected_state_after_start")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: container not running after start", ErrUnknownState)
	}

	rec, err = c.advance(ctx, attemptDeadline, rec, func(next *AttemptRecord) {
		next.State = StateRunning
		next.LastDispatch = DispatchSettled
		next.LastSettledNoEffect = false
		next.LastError = ""
	})
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
	}
	launched = true
	return Outcome{Kind: OutcomeRunning, Record: rec}, nil
}

func (c *Coordinator) closeEgress(ctx context.Context, own OwnershipBinding) error {
	if c.cfg.CloseEgress == nil {
		return nil
	}
	closeCtx, cancel := c.opCtx(ctx)
	defer cancel()
	return c.cfg.CloseEgress(closeCtx, own)
}

type priorOpContext struct {
	state    AttemptState
	intent   Intent
	opID     string
	dispatch DispatchOutcome
	noEffect bool
}

func savedOpContext(rec AttemptRecord) priorOpContext {
	return priorOpContext{
		state:    rec.State,
		intent:   rec.LastIntent,
		opID:     rec.LastOperationID,
		dispatch: rec.LastDispatch,
		noEffect: rec.LastSettledNoEffect,
	}
}

func (c *Coordinator) failCreateNotDispatched(ctx context.Context, rec AttemptRecord, cause error) (Outcome, error) {
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.OpTimeout)
	defer cancel()

	next := rec
	next.Version = rec.Version + 1
	next.State = StateNoLaunch
	next.LastIntent = IntentCreate
	next.LastOperationID = rec.LastOperationID
	next.LastDispatch = DispatchNotDispatched
	next.LastSettledNoEffect = false
	next.NotDispatchedIntent = IntentCreate
	next.NotDispatchedOperationID = rec.LastOperationID
	next.NoLaunchProof = true
	next.NoLaunchReceipt = buildNoLaunchReceipt(next)
	next.LastError = "create_not_dispatched"
	next.UpdatedAt = c.cfg.Now()

	if err := validateTransition(rec, next); err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: non-dispatch proof write failed: %w", ErrUnknownState, safeContextErr(cause))
	}
	swapped, err := c.cfg.Store.CompareAndSwap(persistCtx, rec.Version, next)
	if err != nil || !swapped {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: non-dispatch proof write failed: %w", ErrUnknownState, safeContextErr(cause))
	}
	readBack, ok, err := c.cfg.Store.Get(persistCtx, next.Ownership.AttemptID)
	if err != nil || !ok || !matchesCommittedNoLaunch(next, readBack) {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, fmt.Errorf("%w: no-launch durable read-back verification failed", ErrUnknownState)
	}
	return Outcome{Kind: OutcomeNoLaunch, Record: readBack}, fmt.Errorf("%w: %w", ErrNoLaunchRefused, safeContextErr(cause))
}

func (c *Coordinator) failStartNotDispatched(ctx context.Context, rec AttemptRecord, prev priorOpContext, cause error) (Outcome, error) {
	next, ok := c.recordNotDispatched(ctx, rec, prev, IntentStart, rec.LastOperationID, "start_not_dispatched")
	if !ok {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: non-dispatch proof write failed: %w", ErrUnknownState, safeContextErr(cause))
	}
	return Outcome{Kind: OutcomeCreated, Record: next}, fmt.Errorf("%w: start not dispatched: %w", ErrUnknownState, safeContextErr(cause))
}

// Reconcile resolves an attempt's state from durable intent using scoped
// operation-bound backend settlement proof without blind retry, and never
// issues Start. Active in-flight and unknown mutations remain fenced until
// backend observation positively proves settlement of the recorded operation
// (including affirmative no-effect settlement).
func (c *Coordinator) Reconcile(ctx context.Context, req ReconcileRequest) (Outcome, error) {
	if c == nil || ctx == nil {
		return Outcome{Kind: OutcomeDenied}, ErrInvalidDependency
	}
	if err := ctx.Err(); err != nil {
		return Outcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
	}
	if err := ValidateOwnership(req.Ownership); err != nil {
		return Outcome{Kind: OutcomeDenied}, err
	}

	reconcileDeadline := c.cfg.Now().Add(c.cfg.OpTimeout)

	getCtx, cancelGet := c.boundedCtx(ctx, reconcileDeadline)
	rec, exists, err := c.cfg.Store.Get(getCtx, req.Ownership.AttemptID)
	cancelGet()
	if err != nil {
		return Outcome{Kind: OutcomeUnknown}, wrapSafe(ErrJournalWriteFailed, nil, err, "journal_get_failed")
	}
	if !exists || rec.Version == 0 {
		return Outcome{Kind: OutcomeDenied}, ErrStaleState
	}
	if rec.Ownership != req.Ownership {
		return Outcome{Kind: OutcomeDenied, Record: rec}, ErrIdentityMismatch
	}
	if req.CloseEgress {
		if err := c.closeEgress(ctx, rec.Ownership); err != nil {
			return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, wrapSafe(ErrCleanupUnverified, nil, err, "egress_close_failed")
		}
	}
	if rec.State == StateNoLaunch {
		if hasValidNoLaunchProof(rec) {
			return Outcome{Kind: OutcomeNoLaunch, Record: rec}, nil
		}
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, fmt.Errorf("%w: invalid durable no-launch proof", ErrUnknownState)
	}
	if rec.State == StateRemoved {
		if hasValidCleanupReceipt(rec) {
			if err := c.releaseAnchorAfterTerminal(ctx, reconcileDeadline, rec); err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, wrapSafe(ErrCleanupUnverified, nil, err, "anchor_release_failed")
			}
			return Outcome{Kind: OutcomeRemoved, Record: rec}, nil
		}
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, fmt.Errorf("%w: invalid or mismatched durable cleanup receipt", ErrCleanupUnverified)
	}

	// Proof-based recovery for durable REMOVING or lost Remove reply: require
	// authoritative operation-bound absence proof and never blindly reissue Remove.
	if rec.State == StateRemoving || (rec.State == StateUnknown && rec.LastIntent == IntentRemove) {
		return c.reconcileRemove(ctx, reconcileDeadline, rec)
	}

	// Verify exact ownership and backend generation independently of policy
	// health so settled owned instances with policy drift can still enter
	// protective cleanup.
	obs, kind, err := c.inspectOwned(ctx, reconcileDeadline, rec)
	if err != nil {
		return Outcome{Kind: kind, Record: rec}, err
	}
	policyErr := VerifyEffectivePolicy(rec.DesiredPolicy, rec.Ownership.OperationDigest, obs.Policy)
	needsSettlement := isInFlightState(rec.State) || rec.State == StateUnknown

	switch obs.State {
	case StateCreated:
		isPriorPhaseAfterStartOrStop := rec.State == StateStarting || rec.State == StateStopping ||
			(rec.State == StateUnknown && (rec.LastIntent == IntentStart || rec.LastIntent == IntentStop))
		noEffect := false
		if isPriorPhaseAfterStartOrStop {
			if err := verifySettlementProof(rec, obs, true); err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: rec}, settlementErrForState(rec.State, err)
			}
			noEffect = true
		} else if needsSettlement {
			if err := verifySettlementProof(rec, obs, false); err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: rec}, settlementErrForState(rec.State, err)
			}
		}

		if policyErr != nil {
			if rec.State == StateCreated && rec.InstanceID == obs.InstanceID && rec.PolicyDrift {
				return Outcome{Kind: OutcomeCleanupOnly, Record: rec}, policyErr
			}
			// Retain the exact owned InstanceID binding so protective cleanup
			// can terminate and remove the drifted created instance.
			rec, err = c.advance(ctx, reconcileDeadline, rec, func(next *AttemptRecord) {
				next.InstanceID = obs.InstanceID
				next.State = StateCreated
				next.LastDispatch = DispatchSettled
				next.LastSettledNoEffect = noEffect
				next.PolicyDrift = true
				next.LastError = "effective_policy_mismatch"
			})
			if err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
			}
			return Outcome{Kind: OutcomeCleanupOnly, Record: rec}, policyErr
		}
		if rec.State == StateCreated && rec.InstanceID == obs.InstanceID && !rec.PolicyDrift {
			return Outcome{Kind: OutcomeCreated, Record: rec}, nil
		}
		rec, err = c.advance(ctx, reconcileDeadline, rec, func(next *AttemptRecord) {
			next.InstanceID = obs.InstanceID
			next.State = StateCreated
			next.LastDispatch = DispatchSettled
			next.LastSettledNoEffect = noEffect
			next.PolicyDrift = false
			next.LastError = ""
		})
		if err != nil {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
		}
		return Outcome{Kind: OutcomeCreated, Record: rec}, nil

	case StateRunning:
		isPriorPhaseAfterStop := rec.State == StateStopping || (rec.State == StateUnknown && rec.LastIntent == IntentStop)
		noEffect := false
		if isPriorPhaseAfterStop {
			if err := verifySettlementProof(rec, obs, true); err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: rec}, settlementErrForState(rec.State, err)
			}
			noEffect = true
		} else if needsSettlement {
			if err := verifySettlementProof(rec, obs, false); err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: rec}, settlementErrForState(rec.State, err)
			}
		}

		if policyErr != nil {
			if rec.State == StateRunning && rec.InstanceID == obs.InstanceID && rec.PolicyDrift {
				return Outcome{Kind: OutcomeCleanupOnly, Record: rec}, policyErr
			}
			rec, err = c.advance(ctx, reconcileDeadline, rec, func(next *AttemptRecord) {
				next.InstanceID = obs.InstanceID
				next.State = StateRunning
				next.LastDispatch = DispatchSettled
				next.LastSettledNoEffect = noEffect
				next.PolicyDrift = true
				next.LastError = "effective_policy_mismatch"
			})
			if err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
			}
			return Outcome{Kind: OutcomeCleanupOnly, Record: rec}, policyErr
		}
		if rec.State == StateRunning && rec.InstanceID == obs.InstanceID && !rec.PolicyDrift {
			return Outcome{Kind: OutcomeRunning, Record: rec}, nil
		}
		rec, err = c.advance(ctx, reconcileDeadline, rec, func(next *AttemptRecord) {
			next.InstanceID = obs.InstanceID
			next.State = StateRunning
			next.LastDispatch = DispatchSettled
			next.LastSettledNoEffect = noEffect
			next.PolicyDrift = false
			next.LastError = ""
		})
		if err != nil {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
		}
		return Outcome{Kind: OutcomeRunning, Record: rec}, nil

	case StateExited:
		noEffect := false
		if needsSettlement {
			var err error
			noEffect, err = verifyExitedSettlementProof(rec, obs)
			if err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: rec}, settlementErrForState(rec.State, err)
			}
		}
		if rec.State == StateExited && rec.InstanceID == obs.InstanceID && rec.ExitCode != nil && *rec.ExitCode == obs.ExitCode {
			return Outcome{Kind: OutcomeExited, Record: rec}, nil
		}
		exitCode := obs.ExitCode
		rec, err = c.advance(ctx, reconcileDeadline, rec, func(next *AttemptRecord) {
			next.InstanceID = obs.InstanceID
			next.State = StateExited
			next.ExitCode = &exitCode
			next.LastDispatch = DispatchSettled
			next.LastSettledNoEffect = noEffect
			next.PolicyDrift = policyErr != nil
			next.LastError = ""
		})
		if err != nil {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
		}
		return Outcome{Kind: OutcomeExited, Record: rec}, nil

	default:
		if isInFlightState(rec.State) {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: in-flight %s mutation not settled", ErrConcurrentMutation, rec.State)
		}
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: unresolved observed state", ErrUnknownState)
	}
}

func (c *Coordinator) reconcileRemove(ctx context.Context, deadline time.Time, rec AttemptRecord) (Outcome, error) {
	if !hasCompleteEvidenceProof(rec) || !isNonEmptyToken(rec.InstanceID) {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: remove intent missing durable evidence proof or instance id", ErrCleanupUnverified)
	}
	ictx, cancel := c.boundedCtx(ctx, deadline)
	res, err := c.cfg.Executor.Inspect(ictx, InspectRequest{
		OperationID: rec.LastOperationID,
		Ownership:   rec.Ownership,
		InstanceID:  rec.InstanceID,
	})
	cancel()
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrCleanupUnverified, nil, err, "reconcile_remove_inspect_failed")
	}
	if err := verifyAbsenceProof(rec, res); err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, err
	}
	if err := c.verifyFenceHeldIfProtective(ctx, deadline, rec); err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrCleanupUnverified, nil, err, "fence_not_held_before_terminal")
	}
	preTerminal := rec
	committed, err := c.advance(ctx, deadline, preTerminal, func(next *AttemptRecord) {
		next.State = StateRemoved
		next.LastDispatch = DispatchSettled
		next.LastSettledNoEffect = false
		next.CleanupVerified = true
		next.TerminalProof = true
		next.CleanupReceipt = buildCleanupReceipt(*next)
		next.LastError = ""
	})
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(preTerminal)}, fmt.Errorf("%w: %w", ErrJournalWriteFailed, err)
	}
	verified, err := c.verifyRemovedReadBack(ctx, deadline, committed)
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(preTerminal)}, err
	}
	if err := c.releaseAnchorAfterTerminal(ctx, deadline, verified); err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(preTerminal)}, wrapSafe(ErrCleanupUnverified, nil, err, "anchor_release_failed")
	}
	return Outcome{Kind: OutcomeRemoved, Record: verified}, nil
}

// StopAndCleanup verifies current backend ownership independently of policy
// health, stops non-exited settled instances, waits, validates terminal exit,
// redacts and retains one idempotent bounded evidence record, removes only the
// proven owned ID, verifies operation-bound absence, and persists and reads
// back a matching terminal cleanup receipt within a bounded cleanup budget.
func (c *Coordinator) StopAndCleanup(ctx context.Context, req StopRequest) (Outcome, error) {
	if c == nil || ctx == nil {
		return Outcome{Kind: OutcomeDenied}, ErrInvalidDependency
	}
	if err := ctx.Err(); err != nil {
		return Outcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
	}
	if err := ValidateOwnership(req.Ownership); err != nil {
		return Outcome{Kind: OutcomeDenied}, err
	}

	getCtx, cancelGet := c.opCtx(ctx)
	rec, exists, err := c.cfg.Store.Get(getCtx, req.Ownership.AttemptID)
	cancelGet()
	if err != nil {
		return Outcome{Kind: OutcomeUnknown}, wrapSafe(ErrJournalWriteFailed, nil, err, "journal_get_failed")
	}
	if !exists || rec.Version == 0 {
		return Outcome{Kind: OutcomeDenied}, ErrStaleState
	}
	if rec.Ownership != req.Ownership {
		return Outcome{Kind: OutcomeDenied, Record: rec}, ErrIdentityMismatch
	}
	wallTimeout := !req.TimeoutDeadline.IsZero()
	if wallTimeout && (!req.TimeoutDeadline.Equal(rec.Deadline) || c.cfg.Now().Before(rec.Deadline)) {
		return Outcome{Kind: OutcomeDenied, Record: rec}, fmt.Errorf("%w: timeout request does not match expired attempt deadline", ErrStaleState)
	}
	if req.InstanceID != "" && req.InstanceID != rec.InstanceID {
		return Outcome{Kind: OutcomeDenied, Record: rec}, ErrIdentityMismatch
	}
	if err := c.closeEgress(ctx, rec.Ownership); err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, wrapSafe(ErrCleanupUnverified, nil, err, "egress_close_failed")
	}
	if rec.State == StateNoLaunch {
		if hasValidNoLaunchProof(rec) {
			return Outcome{Kind: OutcomeNoLaunch, Record: rec}, nil
		}
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, fmt.Errorf("%w: invalid durable no-launch proof", ErrUnknownState)
	}
	if rec.State == StateRemoved {
		if hasValidCleanupReceipt(rec) {
			if err := c.releaseAnchorAfterTerminal(ctx, c.cfg.Now().Add(c.cfg.OpTimeout), rec); err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, wrapSafe(ErrCleanupUnverified, nil, err, "anchor_release_failed")
			}
			return Outcome{Kind: OutcomeRemoved, Record: rec}, nil
		}
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, fmt.Errorf("%w: invalid or mismatched durable cleanup receipt", ErrCleanupUnverified)
	}
	if isInFlightState(rec.State) {
		return Outcome{Kind: OutcomeDenied, Record: rec}, fmt.Errorf("%w: in-flight %s mutation is fenced", ErrConcurrentMutation, rec.State)
	}
	if rec.State == StateUnknown {
		switch rec.LastIntent {
		case IntentRemove:
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: remove intent unresolved; reconcile instead", ErrCleanupUnverified)
		case IntentStart, IntentStop:
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: unresolved %s intent must settle via reconcile before stop", ErrUnknownState, rec.LastIntent)
		}
	}
	if !isNonEmptyToken(rec.InstanceID) {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: owned instance id unknown; reconcile first", ErrUnknownState)
	}
	// Cleanup uses its own bounded budget so an attempt whose launch wall
	// deadline already expired can still be terminated and cleaned up safely.
	cleanupBudget := c.cfg.OpTimeout
	if rec.DesiredPolicy.Limits.WallDeadline > 0 && rec.DesiredPolicy.Limits.WallDeadline < cleanupBudget {
		cleanupBudget = rec.DesiredPolicy.Limits.WallDeadline
	}
	cleanupDeadline := c.cfg.Now().Add(cleanupBudget)

	// Positively bind current backend observation to exact ID, ownership, and
	// backend generation before any destructive action. Ownership checks stay
	// independent of effective policy health so unsafe owned instances can still
	// be stopped.
	preObs, kind, err := c.inspectOwned(ctx, cleanupDeadline, rec)
	if err != nil {
		return Outcome{Kind: kind, Record: rec}, err
	}

	var (
		exitCode int
		waitRes  WaitResult
	)
	if rec.State == StateExited {
		// Already exited: verify backend agreement and skip redundant Stop.
		if preObs.State != StateExited {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: stored EXITED contradicts observed state", ErrUnknownState)
		}
		if rec.ExitCode != nil && *rec.ExitCode != preObs.ExitCode {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: stored exit code %d != observed %d", ErrUnknownState, *rec.ExitCode, preObs.ExitCode)
		}
		if err := c.budgetErr(ctx, cleanupDeadline); err != nil {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
		}
		waitCtx, cancelWait := c.boundedCtx(ctx, cleanupDeadline)
		if err := waitCtx.Err(); err != nil {
			cancelWait()
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
		}
		waitRes, err = c.cfg.Executor.Wait(waitCtx, WaitRequest{
			Ownership:      rec.Ownership,
			InstanceID:     rec.InstanceID,
			MaxOutputBytes: rec.DesiredPolicy.Limits.MaxOutputBytes,
		})
		cancelWait()
		if err != nil {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, err, "wait_failed")
		}
		if waitRes.InstanceID != rec.InstanceID {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, ErrIdentityMismatch)
		}
		if waitRes.OutputBytes < 0 {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: negative wait output bytes %d", ErrUnknownState, waitRes.OutputBytes)
		}
		if waitRes.ExitCode != preObs.ExitCode {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: wait exit code %d != inspect exit code %d", ErrUnknownState, waitRes.ExitCode, preObs.ExitCode)
		}
		exitCode = preObs.ExitCode
	} else {
		// For UNKNOWN/CREATE (e.g., policy refusal after Create), require
		// observed CREATED to prove the prior Create settled cleanly.
		if rec.State == StateUnknown && preObs.State != StateCreated {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: unresolved create state mismatch", ErrUnknownState)
		}

		prev := savedOpContext(rec)
		rec, err = c.advance(ctx, cleanupDeadline, rec, func(next *AttemptRecord) {
			next.State = StateStopping
			next.TimedOut = next.TimedOut || wallTimeout
			next.LastIntent = IntentStop
			next.LastOperationID = nextOperationID(rec.Ownership.AttemptID, next.Version)
			next.LastDispatch = DispatchInFlight
			next.LastSettledNoEffect = false
			next.LastError = ""
		})
		if err != nil {
			if errors.Is(err, ErrStaleState) || errors.Is(err, ErrConcurrentMutation) {
				return Outcome{Kind: OutcomeDenied, Record: rec}, ErrConcurrentMutation
			}
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
		}

		if err := c.budgetErr(ctx, cleanupDeadline); err != nil {
			return c.failStopNotDispatched(ctx, rec, prev, err)
		}
		stopCtx, cancelStop := c.boundedCtx(ctx, cleanupDeadline)
		if err := stopCtx.Err(); err != nil {
			cancelStop()
			return c.failStopNotDispatched(ctx, rec, prev, err)
		}
		stopRes, err := c.cfg.Executor.Stop(stopCtx, StopRequest{
			OperationID: rec.LastOperationID,
			Ownership:   rec.Ownership,
			InstanceID:  rec.InstanceID,
		})
		cancelStop()
		if err != nil {
			rec = c.markUnknown(ctx, rec, "stop_failed")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, err, "stop_failed")
		}
		if stopRes.InstanceID != rec.InstanceID {
			rec = c.markUnknown(ctx, rec, "stop_mismatched_instance_id")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, ErrIdentityMismatch)
		}

		waitCtx, cancelWait := c.boundedCtx(ctx, cleanupDeadline)
		if err := waitCtx.Err(); err != nil {
			cancelWait()
			rec = c.markUnknown(ctx, rec, "budget_expired_before_wait")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
		}
		waitRes, err = c.cfg.Executor.Wait(waitCtx, WaitRequest{
			Ownership:      rec.Ownership,
			InstanceID:     rec.InstanceID,
			MaxOutputBytes: rec.DesiredPolicy.Limits.MaxOutputBytes,
		})
		cancelWait()
		if err != nil {
			rec = c.markUnknown(ctx, rec, "wait_failed")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, err, "wait_failed")
		}
		if waitRes.InstanceID != rec.InstanceID {
			rec = c.markUnknown(ctx, rec, "wait_mismatched_instance_id")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, ErrIdentityMismatch)
		}
		if waitRes.OutputBytes < 0 {
			rec = c.markUnknown(ctx, rec, "wait_negative_output_bytes")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: negative wait output bytes %d", ErrUnknownState, waitRes.OutputBytes)
		}

		obs, kind, err := c.inspectOwned(ctx, cleanupDeadline, rec)
		if err != nil {
			rec = c.markUnknown(ctx, rec, safeDiagnosticCode(err, "post_wait_inspect_failed"))
			return Outcome{Kind: kind, Record: rec}, err
		}
		if obs.State != StateExited {
			rec = c.markUnknown(ctx, rec, "container_not_exited_after_wait")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: container not exited after wait", ErrUnknownState)
		}
		if waitRes.ExitCode != obs.ExitCode {
			rec = c.markUnknown(ctx, rec, "contradictory_exit_code")
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: wait exit code %d != inspect exit code %d", ErrUnknownState, waitRes.ExitCode, obs.ExitCode)
		}

		exitCode = obs.ExitCode
		rec, err = c.advance(ctx, cleanupDeadline, rec, func(next *AttemptRecord) {
			next.State = StateExited
			next.ExitCode = &exitCode
			next.LastDispatch = DispatchSettled
			next.LastSettledNoEffect = false
			next.LastError = ""
		})
		if err != nil {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
		}
	}

	return c.retainRemoveAndFinalize(ctx, cleanupDeadline, rec, exitCode, waitRes, wallTimeout)
}

func (c *Coordinator) retainRemoveAndFinalize(
	ctx context.Context,
	cleanupDeadline time.Time,
	rec AttemptRecord,
	exitCode int,
	waitRes WaitResult,
	wallTimeout bool,
) (Outcome, error) {
	if err := c.verifyFenceHeldIfProtective(ctx, cleanupDeadline, rec); err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrCleanupUnverified, nil, err, "fence_not_held_before_evidence")
	}
	evCtx, cancelEv := c.boundedCtx(ctx, cleanupDeadline)
	if err := evCtx.Err(); err != nil {
		cancelEv()
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrEvidenceRetentionFailed, safeContextErr(err))
	}
	ev, err := c.buildRedactedEvidence(evCtx, rec, exitCode, waitRes)
	if err != nil {
		cancelEv()
		// Never leak raw output in error text or durable metadata; fail closed.
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrEvidenceRetentionFailed, ErrRedactionFailed)
	}
	receipt, err := c.cfg.Evidence.Retain(evCtx, ev)
	cancelEv()
	if err != nil {
		// Leave rec at StateExited so exact replay cleanup can be safely
		// retried without issuing a redundant Stop.
		if errors.Is(err, ErrEvidenceConflict) {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrEvidenceRetentionFailed, ErrEvidenceConflict, err, "evidence_retain_conflict")
		}
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrEvidenceRetentionFailed, nil, err, "evidence_retain_failed")
	}
	if !receipt.Durable || !isNonEmptyToken(receipt.ProofRef) || receipt.EvidenceID != ev.EvidenceID || receipt.ContentDigest != ev.ContentDigest {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: non-durable or mismatched evidence receipt", ErrEvidenceRetentionFailed)
	}
	if rec.EvidenceRetained && (rec.EvidenceID != receipt.EvidenceID || rec.EvidenceDigest != receipt.ContentDigest || rec.EvidenceProofRef != receipt.ProofRef) {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrEvidenceRetentionFailed, ErrEvidenceConflict)
	}

	prevBeforeRemove := savedOpContext(rec)
	ec := exitCode
	rec, err = c.advance(ctx, cleanupDeadline, rec, func(next *AttemptRecord) {
		next.State = StateRemoving
		next.TimedOut = next.TimedOut || wallTimeout
		next.ExitCode = &ec
		next.LastIntent = IntentRemove
		next.LastOperationID = nextOperationID(rec.Ownership.AttemptID, next.Version)
		next.LastDispatch = DispatchInFlight
		next.LastSettledNoEffect = false
		next.EvidenceRetained = true
		next.EvidenceID = receipt.EvidenceID
		next.EvidenceDigest = receipt.ContentDigest
		next.EvidenceProofRef = receipt.ProofRef
		next.LastError = ""
	})
	if err != nil {
		if errors.Is(err, ErrStaleState) || errors.Is(err, ErrConcurrentMutation) {
			return Outcome{Kind: OutcomeDenied, Record: rec}, ErrConcurrentMutation
		}
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
	}

	if err := c.budgetErr(ctx, cleanupDeadline); err != nil {
		return c.failRemoveNotDispatched(ctx, rec, prevBeforeRemove, err)
	}
	if err := c.verifyFenceHeldIfProtective(ctx, cleanupDeadline, rec); err != nil {
		return c.failRemoveNotDispatched(ctx, rec, prevBeforeRemove, err)
	}
	rmCtx, cancelRm := c.boundedCtx(ctx, cleanupDeadline)
	if err := rmCtx.Err(); err != nil {
		cancelRm()
		return c.failRemoveNotDispatched(ctx, rec, prevBeforeRemove, err)
	}
	rmRes, err := c.cfg.Executor.Remove(rmCtx, RemoveRequest{
		OperationID: rec.LastOperationID,
		Ownership:   rec.Ownership,
		InstanceID:  rec.InstanceID,
	})
	cancelRm()
	if err != nil {
		rec = c.markUnknown(ctx, rec, "remove_failed")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrCleanupUnverified, nil, err, "remove_failed")
	}
	if rmRes.InstanceID != rec.InstanceID {
		rec = c.markUnknown(ctx, rec, "remove_mismatched_instance_id")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrCleanupUnverified, ErrIdentityMismatch)
	}

	verifyCtx, cancelVerify := c.boundedCtx(ctx, cleanupDeadline)
	verifyRes, err := c.cfg.Executor.Inspect(verifyCtx, InspectRequest{
		OperationID: rec.LastOperationID,
		Ownership:   rec.Ownership,
		InstanceID:  rec.InstanceID,
	})
	cancelVerify()
	if err != nil {
		rec = c.markUnknown(ctx, rec, "post_remove_inspect_failed")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrCleanupUnverified, nil, err, "post_remove_inspect_failed")
	}
	if err := verifyAbsenceProof(rec, verifyRes); err != nil {
		rec = c.markUnknown(ctx, rec, "absence_proof_unverified")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, err
	}
	if err := c.verifyFenceHeldIfProtective(ctx, cleanupDeadline, rec); err != nil {
		rec = c.markUnknown(ctx, rec, "fence_not_held_before_terminal")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrCleanupUnverified, nil, err, "fence_not_held_before_terminal")
	}

	preTerminal := rec
	committed, err := c.advance(ctx, cleanupDeadline, preTerminal, func(next *AttemptRecord) {
		next.State = StateRemoved
		next.LastDispatch = DispatchSettled
		next.LastSettledNoEffect = false
		next.CleanupVerified = true
		next.TerminalProof = true
		next.CleanupReceipt = buildCleanupReceipt(*next)
		next.LastError = ""
	})
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(preTerminal)}, fmt.Errorf("%w: %w", ErrJournalWriteFailed, err)
	}
	verified, err := c.verifyRemovedReadBack(ctx, cleanupDeadline, committed)
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(preTerminal)}, err
	}
	if err := c.releaseAnchorAfterTerminal(ctx, cleanupDeadline, verified); err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(preTerminal)}, wrapSafe(ErrCleanupUnverified, nil, err, "anchor_release_failed")
	}
	return Outcome{Kind: OutcomeRemoved, Record: verified}, nil
}

// RecoverProtective implements the narrow DEC-5 Option 5A protective recovery
// path for an unresolved Start/Stop (lost reply or dead worker) whose attempt
// is bound to an attempt-exclusive slice anchor. It verifies the original
// anchor invocation, ownership, backend generation, workload scope, and conmon
// placement outside the slice, freezes the slice, records the sticky 5A
// RetryBlockReason via CAS before dispatching Stop, holds the fence through
// durable evidence retention, verified Remove, absence proof, and terminal
// receipt read-back, and releases the anchor only after terminal commit.
func (c *Coordinator) RecoverProtective(ctx context.Context, req StopRequest) (Outcome, error) {
	if c == nil || ctx == nil {
		return Outcome{Kind: OutcomeDenied}, ErrInvalidDependency
	}
	if err := ctx.Err(); err != nil {
		return Outcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
	}
	if err := ValidateOwnership(req.Ownership); err != nil {
		return Outcome{Kind: OutcomeDenied}, err
	}
	fenceCtrl, ok := c.cfg.Executor.(attemptFenceController)
	if !ok {
		return Outcome{Kind: OutcomeUnknown}, fmt.Errorf("%w: runtime fence controller unavailable", ErrUnknownState)
	}

	getCtx, cancelGet := c.opCtx(ctx)
	rec, exists, err := c.cfg.Store.Get(getCtx, req.Ownership.AttemptID)
	cancelGet()
	if err != nil {
		return Outcome{Kind: OutcomeUnknown}, wrapSafe(ErrJournalWriteFailed, nil, err, "journal_get_failed")
	}
	if !exists || rec.Version == 0 {
		return Outcome{Kind: OutcomeDenied}, ErrStaleState
	}
	if rec.Ownership != req.Ownership {
		return Outcome{Kind: OutcomeDenied, Record: rec}, ErrIdentityMismatch
	}
	if err := c.closeEgress(ctx, rec.Ownership); err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, wrapSafe(ErrCleanupUnverified, nil, err, "egress_close_failed")
	}
	cleanupBudget := c.cfg.OpTimeout
	if rec.DesiredPolicy.Limits.WallDeadline > 0 && rec.DesiredPolicy.Limits.WallDeadline < cleanupBudget {
		cleanupBudget = rec.DesiredPolicy.Limits.WallDeadline
	}
	cleanupDeadline := c.cfg.Now().Add(cleanupBudget)

	if rec.State == StateNoLaunch {
		if hasValidNoLaunchProof(rec) {
			return Outcome{Kind: OutcomeNoLaunch, Record: rec}, nil
		}
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, fmt.Errorf("%w: invalid durable no-launch proof", ErrUnknownState)
	}
	if rec.State == StateRemoved {
		if hasValidCleanupReceipt(rec) {
			if err := c.releaseAnchorAfterTerminal(ctx, cleanupDeadline, rec); err != nil {
				return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, wrapSafe(ErrCleanupUnverified, nil, err, "anchor_release_failed")
			}
			return Outcome{Kind: OutcomeRemoved, Record: rec}, nil
		}
		return Outcome{Kind: OutcomeUnknown, Record: stripTerminalProof(rec)}, fmt.Errorf("%w: invalid or mismatched durable cleanup receipt", ErrCleanupUnverified)
	}
	if !isNonEmptyToken(rec.AnchorInvocationRef) || !isNonEmptyToken(rec.InstanceID) {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: protective recovery requires durable anchor binding and instance id", ErrUnknownState)
	}
	if req.InstanceID != "" && req.InstanceID != rec.InstanceID {
		return Outcome{Kind: OutcomeDenied, Record: rec}, ErrIdentityMismatch
	}

	// Resume crash-interrupted protective cleanup without re-issuing Stop.
	if rec.State == StateExited && rec.RetryBlockReason != "" {
		return c.StopAndCleanup(ctx, StopRequest{
			OperationID: req.OperationID,
			Ownership:   req.Ownership,
			InstanceID:  rec.InstanceID,
		})
	}
	if rec.State == StateRemoving || (rec.State == StateUnknown && rec.LastIntent == IntentRemove) {
		return c.reconcileRemove(ctx, cleanupDeadline, rec)
	}

	// Only unresolved Start or Stop (UNKNOWN or dead-worker in-flight) may enter
	// protective recovery.
	var reason job.RetryBlockReason
	switch {
	case (rec.State == StateUnknown || rec.State == StateStarting) && rec.LastIntent == IntentStart:
		reason = job.RetryBlockAmbiguousStart
	case (rec.State == StateUnknown || rec.State == StateStopping) && rec.LastIntent == IntentStop:
		reason = job.RetryBlockAmbiguousStop
	default:
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: state %s (intent %s) not eligible for protective recovery", ErrUnknownState, rec.State, rec.LastIntent)
	}

	// If a previous worker/reaper left an in-flight STARTING/STOPPING record,
	// refuse takeover while its bounded OpTimeout window is still active so a
	// second reaper cannot hijack an in-progress Start or Stop.
	if rec.State == StateStarting || rec.State == StateStopping {
		if !rec.UpdatedAt.IsZero() && c.cfg.Now().Sub(rec.UpdatedAt) < c.cfg.OpTimeout {
			return Outcome{Kind: OutcomeDenied, Record: rec}, fmt.Errorf("%w: previous %s operation window still active", ErrConcurrentMutation, rec.State)
		}
	}

	// Stage 1 proof: verify original anchor invocation, ownership, backend
	// generation, workload scope, conmon outside slice, and engage kernel freeze
	// BEFORE any CAS transition or Stop mutation.
	fenceCtx, cancelFence := c.boundedCtx(ctx, cleanupDeadline)
	proof, ferr := fenceCtrl.VerifyAndFreezeAttemptFence(fenceCtx, FenceRequest{
		Ownership:           rec.Ownership,
		InstanceID:          rec.InstanceID,
		AnchorInvocationRef: rec.AnchorInvocationRef,
		OperationID:         rec.LastOperationID,
		Intent:              rec.LastIntent,
	})
	cancelFence()
	if ferr != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, ferr, "protective_fence_failed")
	}
	if !proof.Confirmed || !proof.Frozen || !proof.ConmonOutsideSlice ||
		proof.Ownership != rec.Ownership || proof.InstanceID != rec.InstanceID ||
		proof.AnchorInvocationRef != rec.AnchorInvocationRef {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, ErrIdentityMismatch)
	}

	// Containment keeps the workload frozen but cannot settle an earlier Stop.
	// Reconcile handles a proved exit. A new Stop requires a proved no-effect
	// settlement for the earlier operation and an instance that still needs it.
	if rec.LastIntent == IntentStop {
		obs, _, inspectErr := c.inspectOwned(ctx, cleanupDeadline, rec)
		if inspectErr != nil {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, inspectErr, "protective_stop_inspect_failed")
		}
		if (obs.State != StateCreated && obs.State != StateRunning) || verifySettlementProof(rec, obs, true) != nil {
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: previous Stop needs settlement before another dispatch", ErrUnknownState)
		}
	}

	// If worker died while in-flight (STARTING/STOPPING), move to UNKNOWN first
	// via CAS so concurrent reapers serialize cleanly.
	if rec.State == StateStarting || rec.State == StateStopping {
		rec, err = c.advance(ctx, cleanupDeadline, rec, func(next *AttemptRecord) {
			next.State = StateUnknown
			next.LastDispatch = DispatchUnknown
			next.LastError = "worker_lost_in_flight"
		})
		if err != nil {
			if errors.Is(err, ErrStaleState) || errors.Is(err, ErrConcurrentMutation) {
				return Outcome{Kind: OutcomeDenied, Record: rec}, ErrConcurrentMutation
			}
			return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
		}
	}

	// Stage 2 CAS: claim the single protective STOPPING intent with sticky 5A
	// RetryBlockReason. Concurrent reapers collide here and dispatch zero Stops.
	prev := savedOpContext(rec)
	rec, err = c.advance(ctx, cleanupDeadline, rec, func(next *AttemptRecord) {
		next.State = StateStopping
		next.LastIntent = IntentStop
		next.LastOperationID = nextOperationID(rec.Ownership.AttemptID, next.Version)
		next.LastDispatch = DispatchInFlight
		next.LastSettledNoEffect = false
		if next.RetryBlockReason == "" {
			next.RetryBlockReason = reason
		}
		next.LastError = ""
	})
	if err != nil {
		if errors.Is(err, ErrStaleState) || errors.Is(err, ErrConcurrentMutation) {
			return Outcome{Kind: OutcomeDenied, Record: rec}, ErrConcurrentMutation
		}
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
	}

	if err := c.budgetErr(ctx, cleanupDeadline); err != nil {
		return c.failStopNotDispatched(ctx, rec, prev, err)
	}
	stopCtx, cancelStop := c.boundedCtx(ctx, cleanupDeadline)
	if err := stopCtx.Err(); err != nil {
		cancelStop()
		return c.failStopNotDispatched(ctx, rec, prev, err)
	}
	stopRes, err := c.cfg.Executor.Stop(stopCtx, StopRequest{
		OperationID: rec.LastOperationID,
		Ownership:   rec.Ownership,
		InstanceID:  rec.InstanceID,
	})
	cancelStop()
	if err != nil {
		rec = c.markUnknown(ctx, rec, "protective_stop_failed")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, err, "protective_stop_failed")
	}
	if stopRes.InstanceID != rec.InstanceID {
		rec = c.markUnknown(ctx, rec, "stop_mismatched_instance_id")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, ErrIdentityMismatch)
	}

	waitCtx, cancelWait := c.boundedCtx(ctx, cleanupDeadline)
	if err := waitCtx.Err(); err != nil {
		cancelWait()
		rec = c.markUnknown(ctx, rec, "budget_expired_before_wait")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, safeContextErr(err))
	}
	waitRes, err := c.cfg.Executor.Wait(waitCtx, WaitRequest{
		Ownership:      rec.Ownership,
		InstanceID:     rec.InstanceID,
		MaxOutputBytes: rec.DesiredPolicy.Limits.MaxOutputBytes,
	})
	cancelWait()
	if err != nil {
		rec = c.markUnknown(ctx, rec, "wait_failed")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, wrapSafe(ErrUnknownState, nil, err, "wait_failed")
	}
	if waitRes.InstanceID != rec.InstanceID {
		rec = c.markUnknown(ctx, rec, "wait_mismatched_instance_id")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, ErrIdentityMismatch)
	}
	if waitRes.OutputBytes < 0 {
		rec = c.markUnknown(ctx, rec, "wait_negative_output_bytes")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: negative wait output bytes %d", ErrUnknownState, waitRes.OutputBytes)
	}

	obs, kind, err := c.inspectOwned(ctx, cleanupDeadline, rec)
	if err != nil {
		rec = c.markUnknown(ctx, rec, safeDiagnosticCode(err, "post_wait_inspect_failed"))
		return Outcome{Kind: kind, Record: rec}, err
	}
	if obs.State != StateExited {
		rec = c.markUnknown(ctx, rec, "container_not_exited_after_wait")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: container not exited after wait", ErrUnknownState)
	}
	if waitRes.ExitCode != obs.ExitCode {
		rec = c.markUnknown(ctx, rec, "contradictory_exit_code")
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: wait exit code %d != inspect exit code %d", ErrUnknownState, waitRes.ExitCode, obs.ExitCode)
	}

	exitCode := obs.ExitCode
	rec, err = c.advance(ctx, cleanupDeadline, rec, func(next *AttemptRecord) {
		next.State = StateExited
		next.ExitCode = &exitCode
		next.LastDispatch = DispatchSettled
		next.LastSettledNoEffect = false
		next.LastError = ""
	})
	if err != nil {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: %w", ErrUnknownState, err)
	}

	return c.retainRemoveAndFinalize(ctx, cleanupDeadline, rec, exitCode, waitRes, false)
}

func (c *Coordinator) verifyFenceHeldIfProtective(ctx context.Context, deadline time.Time, rec AttemptRecord) error {
	if rec.RetryBlockReason == "" || rec.AnchorInvocationRef == "" {
		return nil
	}
	fenceCtrl, ok := c.cfg.Executor.(attemptFenceController)
	if !ok {
		return fmt.Errorf("%w: runtime fence controller unavailable", ErrCleanupUnverified)
	}
	fctx, cancel := c.boundedCtx(ctx, deadline)
	defer cancel()
	return fenceCtrl.VerifyAttemptFenceHeld(fctx, FenceRequest{
		Ownership:           rec.Ownership,
		InstanceID:          rec.InstanceID,
		AnchorInvocationRef: rec.AnchorInvocationRef,
		OperationID:         rec.LastOperationID,
		Intent:              rec.LastIntent,
	})
}

func (c *Coordinator) releaseAnchorAfterTerminal(ctx context.Context, deadline time.Time, rec AttemptRecord) error {
	if rec.AnchorInvocationRef == "" {
		return nil
	}
	fenceCtrl, ok := c.cfg.Executor.(attemptFenceController)
	if !ok {
		return nil
	}
	rctx, cancel := c.boundedCtx(ctx, deadline)
	defer cancel()
	return fenceCtrl.ReleaseAttemptAnchor(rctx, rec.Ownership, rec.AnchorInvocationRef)
}

func (c *Coordinator) verifyRemovedReadBack(ctx context.Context, deadline time.Time, committed AttemptRecord) (AttemptRecord, error) {
	rctx, cancel := c.boundedCtx(ctx, deadline)
	readBack, ok, err := c.cfg.Store.Get(rctx, committed.Ownership.AttemptID)
	cancel()
	if err != nil {
		return stripTerminalProof(committed), wrapSafe(ErrCleanupUnverified, ErrJournalWriteFailed, err, "terminal_readback_failed")
	}
	if !ok || !matchesCommittedRemoved(committed, readBack) {
		return stripTerminalProof(committed), fmt.Errorf("%w: terminal cleanup receipt read-back verification failed", ErrCleanupUnverified)
	}
	return readBack, nil
}

func stripTerminalProof(rec AttemptRecord) AttemptRecord {
	cp := rec
	if cp.State == StateRemoved || cp.State == StateNoLaunch {
		cp.State = StateUnknown
	}
	cp.NoLaunchProof = false
	cp.NoLaunchReceipt = ""
	cp.CleanupVerified = false
	cp.CleanupReceipt = ""
	cp.TerminalProof = false
	return cp
}

func matchesCommittedNoLaunch(committed, readBack AttemptRecord) bool {
	return hasValidNoLaunchProof(readBack) &&
		readBack.Version == committed.Version &&
		readBack.Ownership == committed.Ownership &&
		readBack.LastIntent == committed.LastIntent &&
		readBack.LastOperationID == committed.LastOperationID &&
		readBack.LastDispatch == committed.LastDispatch &&
		readBack.NotDispatchedIntent == committed.NotDispatchedIntent &&
		readBack.NotDispatchedOperationID == committed.NotDispatchedOperationID &&
		readBack.NoLaunchReceipt == committed.NoLaunchReceipt
}

func matchesCommittedRemoved(committed, readBack AttemptRecord) bool {
	return hasValidCleanupReceipt(readBack) &&
		committed.TimedOut == readBack.TimedOut &&
		committed.RetryBlockReason == readBack.RetryBlockReason &&
		committed.Deadline.Equal(readBack.Deadline) &&
		committed.ExitCode != nil &&
		readBack.ExitCode != nil &&
		*committed.ExitCode == *readBack.ExitCode &&
		readBack.Version == committed.Version &&
		readBack.Ownership == committed.Ownership &&
		readBack.InstanceID == committed.InstanceID &&
		readBack.LastIntent == committed.LastIntent &&
		readBack.LastOperationID == committed.LastOperationID &&
		readBack.LastDispatch == committed.LastDispatch &&
		readBack.LastSettledNoEffect == committed.LastSettledNoEffect &&
		readBack.EvidenceID == committed.EvidenceID &&
		readBack.EvidenceDigest == committed.EvidenceDigest &&
		readBack.EvidenceProofRef == committed.EvidenceProofRef &&
		readBack.CleanupReceipt == committed.CleanupReceipt
}

func (c *Coordinator) failStopNotDispatched(ctx context.Context, rec AttemptRecord, prev priorOpContext, cause error) (Outcome, error) {
	next, ok := c.recordNotDispatched(ctx, rec, prev, IntentStop, rec.LastOperationID, "stop_not_dispatched")
	if !ok {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: non-dispatch proof write failed: %w", ErrUnknownState, safeContextErr(cause))
	}
	return Outcome{Kind: outcomeForState(prev.state), Record: next}, fmt.Errorf("%w: stop not dispatched: %w", ErrUnknownState, safeContextErr(cause))
}

func (c *Coordinator) failRemoveNotDispatched(ctx context.Context, rec AttemptRecord, prev priorOpContext, cause error) (Outcome, error) {
	prev.state = StateExited
	next, ok := c.recordNotDispatched(ctx, rec, prev, IntentRemove, rec.LastOperationID, "remove_not_dispatched")
	if !ok {
		return Outcome{Kind: OutcomeUnknown, Record: rec}, fmt.Errorf("%w: non-dispatch proof write failed: %w", ErrCleanupUnverified, safeContextErr(cause))
	}
	return Outcome{Kind: OutcomeExited, Record: next}, fmt.Errorf("%w: remove not dispatched: %w", ErrCleanupUnverified, safeContextErr(cause))
}

func outcomeForState(s AttemptState) OutcomeKind {
	switch s {
	case StateNoLaunch:
		return OutcomeNoLaunch
	case StateCreated:
		return OutcomeCreated
	case StateRunning:
		return OutcomeRunning
	case StateExited:
		return OutcomeExited
	case StateRemoved:
		return OutcomeRemoved
	default:
		return OutcomeUnknown
	}
}

func (c *Coordinator) inspectOwned(ctx context.Context, deadline time.Time, rec AttemptRecord) (ObservedInstance, OutcomeKind, error) {
	ictx, cancel := c.boundedCtx(ctx, deadline)
	defer cancel()

	res, err := c.cfg.Executor.Inspect(ictx, InspectRequest{
		OperationID: rec.LastOperationID,
		Ownership:   rec.Ownership,
		InstanceID:  rec.InstanceID,
	})
	if err != nil {
		return ObservedInstance{}, OutcomeUnknown, wrapSafe(ErrUnknownState, nil, err, "inspect_failed")
	}
	if len(res.Instances) == 0 {
		return ObservedInstance{}, OutcomeUnknown, fmt.Errorf("%w: instance not found during unresolved state", ErrUnknownState)
	}
	if len(res.Instances) > 1 {
		return ObservedInstance{}, OutcomeDenied, fmt.Errorf("%w: %d candidates returned", ErrDuplicateIdentity, len(res.Instances))
	}

	obs := res.Instances[0]
	if !isNonEmptyToken(obs.InstanceID) {
		return ObservedInstance{}, OutcomeDenied, fmt.Errorf("%w: observed empty instance id", ErrIdentityMismatch)
	}
	if rec.InstanceID != "" && obs.InstanceID != rec.InstanceID {
		return ObservedInstance{}, OutcomeDenied, fmt.Errorf("%w: observed instance id mismatch", ErrIdentityMismatch)
	}
	if !obs.OwnershipProved || obs.Ownership != rec.Ownership {
		return ObservedInstance{}, OutcomeDenied, fmt.Errorf("%w: ownership binding not proved or mismatched", ErrIdentityMismatch)
	}
	return obs, OutcomeRunning, nil
}

func (c *Coordinator) inspectExact(ctx context.Context, deadline time.Time, rec AttemptRecord) (ObservedInstance, OutcomeKind, error) {
	obs, kind, err := c.inspectOwned(ctx, deadline, rec)
	if err != nil {
		return ObservedInstance{}, kind, err
	}
	if err := VerifyEffectivePolicy(rec.DesiredPolicy, rec.Ownership.OperationDigest, obs.Policy); err != nil {
		return ObservedInstance{}, OutcomeDenied, err
	}
	return obs, OutcomeRunning, nil
}

func verifyExitedSettlementProof(rec AttemptRecord, obs ObservedInstance) (bool, error) {
	allowNoEffectStop := rec.State == StateStopping || (rec.State == StateUnknown && rec.LastIntent == IntentStop)
	if allowNoEffectStop && obs.Settlement != nil && obs.Settlement.NoEffect {
		if err := verifySettlementProof(rec, obs, true); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := verifySettlementProof(rec, obs, false); err != nil {
		return false, err
	}
	return false, nil
}

func verifySettlementProof(rec AttemptRecord, obs ObservedInstance, wantNoEffect bool) error {
	if !isNonEmptyToken(rec.LastOperationID) {
		return fmt.Errorf("missing recorded operation id for %s", rec.LastIntent)
	}
	if obs.Settlement == nil || !obs.Settlement.Confirmed {
		return fmt.Errorf("settlement proof absent")
	}
	if obs.Settlement.OperationID != rec.LastOperationID || obs.Settlement.Intent != rec.LastIntent {
		return fmt.Errorf("settlement proof operation or intent mismatch")
	}
	if obs.Settlement.Ownership != rec.Ownership || obs.Settlement.InstanceID != obs.InstanceID {
		return fmt.Errorf("settlement proof ownership or instance mismatch")
	}
	if obs.Settlement.NoEffect != wantNoEffect {
		return fmt.Errorf("settlement proof effect contradicts observed state")
	}
	return nil
}

func settlementErrForState(s AttemptState, cause error) error {
	if isInFlightState(s) {
		return fmt.Errorf("%w: in-flight %s mutation not settled: %w", ErrConcurrentMutation, s, cause)
	}
	return fmt.Errorf("%w: %w", ErrUnknownState, cause)
}

func verifyAbsenceProof(rec AttemptRecord, res InspectResult) error {
	if len(res.Instances) != 0 {
		return fmt.Errorf("%w: instance still present", ErrCleanupUnverified)
	}
	if res.Absence == nil || !res.Absence.Confirmed {
		return fmt.Errorf("%w: authoritative absence proof missing", ErrCleanupUnverified)
	}
	if !isNonEmptyToken(rec.LastOperationID) || res.Absence.OperationID != rec.LastOperationID {
		return fmt.Errorf("%w: absence proof operation id mismatch", ErrCleanupUnverified)
	}
	if !isNonEmptyToken(res.Absence.InstanceID) || res.Absence.InstanceID != rec.InstanceID {
		return fmt.Errorf("%w: absence proof instance id mismatch", ErrCleanupUnverified)
	}
	if res.Absence.Ownership != rec.Ownership {
		return fmt.Errorf("%w: absence proof ownership or backend generation mismatch", ErrCleanupUnverified)
	}
	return nil
}

func isInFlightState(s AttemptState) bool {
	switch s {
	case StateCreating, StateStarting, StateStopping, StateRemoving:
		return true
	default:
		return false
	}
}

func hasCompleteEvidenceProof(r AttemptRecord) bool {
	return r.EvidenceRetained &&
		isNonEmptyToken(r.EvidenceID) &&
		isNonEmptyToken(r.EvidenceDigest) &&
		isNonEmptyToken(r.EvidenceProofRef)
}

func hasValidNoLaunchProof(r AttemptRecord) bool {
	return r.Version > 0 &&
		r.State == StateNoLaunch &&
		r.AnchorInvocationRef == "" &&
		r.RetryBlockReason == "" &&
		r.NoLaunchProof &&
		r.InstanceID == "" &&
		r.LastIntent == IntentCreate &&
		isNonEmptyToken(r.LastOperationID) &&
		r.LastDispatch == DispatchNotDispatched &&
		!r.LastSettledNoEffect &&
		r.NotDispatchedIntent == IntentCreate &&
		r.NotDispatchedOperationID == r.LastOperationID &&
		!r.TerminalProof &&
		!r.CleanupVerified &&
		isNonEmptyToken(r.NoLaunchReceipt) &&
		r.NoLaunchReceipt == buildNoLaunchReceipt(r)
}

func hasValidCleanupReceipt(r AttemptRecord) bool {
	if !r.RetryBlockReason.Valid() {
		return false
	}
	return r.Version > 0 &&
		r.State == StateRemoved &&
		r.ExitCode != nil &&
		hasCompleteEvidenceProof(r) &&
		r.CleanupVerified &&
		r.TerminalProof &&
		!r.NoLaunchProof &&
		isNonEmptyToken(r.InstanceID) &&
		r.LastIntent == IntentRemove &&
		isNonEmptyToken(r.LastOperationID) &&
		r.LastDispatch == DispatchSettled &&
		!r.LastSettledNoEffect &&
		isNonEmptyToken(r.CleanupReceipt) &&
		r.CleanupReceipt == buildCleanupReceipt(r)
}

// CanAdmitRetry models the Stage 1 retry-admission predicate: retry requires
// either an attempt-wide durable no-launch proof or a matching durable cleanup
// receipt bound to the attempt, terminal operation, instance, and retained
// evidence proof.
func CanAdmitRetry(rec AttemptRecord) error {
	if rec.RetryBlockReason != "" {
		return ErrUnknownState
	}
	if rec.Version == 0 {
		return ErrStaleState
	}
	if hasValidNoLaunchProof(rec) || (hasValidCleanupReceipt(rec) && !rec.TimedOut) {
		return nil
	}
	return fmt.Errorf("%w: retry blocked without durable no-launch proof or valid cleanup receipt", ErrUnknownState)
}

func validateTransition(from, next AttemptRecord) error {
	if next.AnchorInvocationRef != from.AnchorInvocationRef {
		raw, err := hex.DecodeString(next.AnchorInvocationRef)
		if from.AnchorInvocationRef != "" || from.Version != 1 || from.State != StateCreating ||
			next.State != StateCreating || from.InstanceID != "" || err != nil ||
			len(raw) != 16 || hex.EncodeToString(raw) != next.AnchorInvocationRef ||
			next.AnchorInvocationRef == "00000000000000000000000000000000" {
			return fmt.Errorf("%w: invalid anchor binding", ErrStaleState)
		}
		return nil
	}
	if !next.RetryBlockReason.Valid() ||
		(from.RetryBlockReason != "" && next.RetryBlockReason != from.RetryBlockReason) ||
		(next.RetryBlockReason != "" && (next.InstanceID == "" || next.State == StateNoLaunch || next.State == StateCreating)) {
		return fmt.Errorf("%w: invalid retry block transition", ErrStaleState)
	}
	if from.Version == 0 {
		return ErrStaleState
	}
	switch from.State {
	case StateNoLaunch, StateRemoved:
		return fmt.Errorf("%w: terminal state %s cannot transition", ErrStaleState, from.State)
	case StateCreating:
		if next.State == StateCreated || next.State == StateUnknown {
			return nil
		}
		if hasValidNoLaunchProof(next) {
			return nil
		}
	case StateCreated:
		if next.State == StateStarting || next.State == StateStopping || next.State == StateUnknown {
			return nil
		}
	case StateStarting:
		if next.State == StateRunning || next.State == StateExited || next.State == StateUnknown {
			return nil
		}
		if next.State == StateCreated && ((next.NotDispatchedIntent == IntentStart && next.NotDispatchedOperationID == from.LastOperationID) || (next.LastDispatch == DispatchSettled && next.LastSettledNoEffect)) {
			return nil
		}
	case StateRunning:
		if next.State == StateStopping || next.State == StateExited || next.State == StateUnknown {
			return nil
		}
	case StateStopping:
		if next.State == StateExited || next.State == StateUnknown {
			return nil
		}
		if (next.State == StateRunning || next.State == StateCreated) && ((next.NotDispatchedIntent == IntentStop && next.NotDispatchedOperationID == from.LastOperationID) || (next.LastDispatch == DispatchSettled && next.LastSettledNoEffect)) {
			return nil
		}
	case StateExited:
		if (next.State == StateRemoving && hasCompleteEvidenceProof(next)) || next.State == StateUnknown {
			return nil
		}
	case StateRemoving:
		if (next.State == StateRemoved && hasValidCleanupReceipt(next)) || next.State == StateUnknown {
			return nil
		}
		if next.State == StateExited && next.NotDispatchedIntent == IntentRemove && next.NotDispatchedOperationID == from.LastOperationID && hasCompleteEvidenceProof(next) {
			return nil
		}
	case StateUnknown:
		switch next.State {
		case StateCreated:
			if from.LastIntent == IntentCreate || ((from.LastIntent == IntentStart || from.LastIntent == IntentStop) && next.LastDispatch == DispatchSettled && next.LastSettledNoEffect) {
				return nil
			}
		case StateRunning:
			if from.LastIntent == IntentStart || (from.LastIntent == IntentStop && next.LastDispatch == DispatchSettled && next.LastSettledNoEffect) {
				return nil
			}
		case StateExited:
			if from.LastIntent == IntentStart || from.LastIntent == IntentStop {
				return nil
			}
		case StateStopping:
			if isNonEmptyToken(from.InstanceID) && from.LastIntent == IntentCreate {
				return nil
			}
			if isNonEmptyToken(from.InstanceID) && isNonEmptyToken(from.AnchorInvocationRef) {
				if from.LastIntent == IntentStart && next.RetryBlockReason == job.RetryBlockAmbiguousStart {
					return nil
				}
				if from.LastIntent == IntentStop {
					if from.RetryBlockReason == "" && next.RetryBlockReason == job.RetryBlockAmbiguousStop {
						return nil
					}
					if from.RetryBlockReason != "" && next.RetryBlockReason == from.RetryBlockReason {
						return nil
					}
				}
			}
		case StateRemoved:
			if from.LastIntent == IntentRemove && hasValidCleanupReceipt(next) {
				return nil
			}
		case StateUnknown:
			return nil
		}
	}
	return fmt.Errorf("%w: invalid transition %s (intent %s) -> %s", ErrStaleState, from.State, from.LastIntent, next.State)
}

func (c *Coordinator) advance(ctx context.Context, deadline time.Time, rec AttemptRecord, mutate func(*AttemptRecord)) (AttemptRecord, error) {
	next := rec
	next.Version = rec.Version + 1
	next.UpdatedAt = c.cfg.Now()
	mutate(&next)
	if err := validateTransition(rec, next); err != nil {
		return rec, err
	}
	casCtx, cancel := c.boundedCtx(ctx, deadline)
	defer cancel()
	swapped, err := c.cfg.Store.CompareAndSwap(casCtx, rec.Version, next)
	if err != nil {
		return rec, wrapSafe(ErrJournalWriteFailed, nil, err, "journal_cas_failed")
	}
	if !swapped {
		return rec, ErrStaleState
	}
	return next, nil
}

// recordNotDispatched persists a known non-dispatch fact for the aborted
// operation under an independent bounded uncertainty-write budget, while
// preserving the prior operation's intent, identity, and outcome.
func (c *Coordinator) recordNotDispatched(ctx context.Context, rec AttemptRecord, prev priorOpContext, abortedIntent Intent, abortedOpID string, causeCode string) (AttemptRecord, bool) {
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.OpTimeout)
	defer cancel()

	next := rec
	next.Version = rec.Version + 1
	next.State = prev.state
	next.LastIntent = prev.intent
	next.LastOperationID = prev.opID
	next.LastDispatch = prev.dispatch
	next.LastSettledNoEffect = prev.noEffect
	next.NotDispatchedIntent = abortedIntent
	next.NotDispatchedOperationID = abortedOpID
	next.NoLaunchProof = false
	next.LastError = causeCode
	next.UpdatedAt = c.cfg.Now()
	if err := validateTransition(rec, next); err != nil {
		return rec, false
	}
	swapped, err := c.cfg.Store.CompareAndSwap(persistCtx, rec.Version, next)
	if err != nil || !swapped {
		return rec, false
	}
	return next, true
}

// markUnknown uses an independent bounded uncertainty-write budget so failure
// state can be persisted even after caller cancellation or wall/cleanup expiry.
// causeCode must be a bounded static diagnostic code, never raw backend text.
func (c *Coordinator) markUnknown(ctx context.Context, rec AttemptRecord, causeCode string) AttemptRecord {
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.OpTimeout)
	defer cancel()

	next := rec
	next.Version = rec.Version + 1
	next.State = StateUnknown
	next.LastDispatch = DispatchUnknown
	next.LastError = causeCode
	next.UpdatedAt = c.cfg.Now()
	if err := validateTransition(rec, next); err != nil {
		return rec
	}
	swapped, err := c.cfg.Store.CompareAndSwap(persistCtx, rec.Version, next)
	if err != nil || !swapped {
		return rec
	}
	return next
}

func (c *Coordinator) opCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.cfg.OpTimeout)
}

func (c *Coordinator) boundedCtx(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	limit := c.cfg.OpTimeout
	if !deadline.IsZero() {
		rem := deadline.Sub(c.cfg.Now())
		if rem <= 0 {
			expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
			return expired, cancel
		}
		if rem < limit {
			limit = rem
		}
	}
	return context.WithTimeout(ctx, limit)
}

func (c *Coordinator) budgetErr(ctx context.Context, deadline time.Time) error {
	if err := ctx.Err(); err != nil {
		return safeContextErr(err)
	}
	if !deadline.IsZero() && !c.cfg.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// safeContextErr strips any non-standard wrapper text from context errors.
func safeContextErr(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		return context.Canceled
	default:
		return ErrUnknownState
	}
}

// extractTypedSentinel preserves only non-authority context diagnostics
// (DeadlineExceeded, Canceled) from dependency errors. Dependencies can never
// inject coordinator proof or refusal sentinels such as ErrNoLaunchRefused.
func extractTypedSentinel(err error) error {
	for _, s := range []error{
		context.DeadlineExceeded,
		context.Canceled,
	} {
		if errors.Is(err, s) {
			return s
		}
	}
	return nil
}

func wrapSafe(primary, secondary, depErr error, code string) error {
	typed := extractTypedSentinel(depErr)
	switch {
	case secondary != nil && typed != nil && typed != primary && typed != secondary:
		return fmt.Errorf("%w: %w: %w (%s)", primary, secondary, typed, code)
	case secondary != nil:
		return fmt.Errorf("%w: %w (%s)", primary, secondary, code)
	case typed != nil && typed != primary:
		return fmt.Errorf("%w: %w (%s)", primary, typed, code)
	default:
		return fmt.Errorf("%w: %s", primary, code)
	}
}

func safeDiagnosticCode(err error, fallback string) string {
	switch {
	case errors.Is(err, ErrEffectivePolicyMismatch):
		return "effective_policy_mismatch"
	case errors.Is(err, ErrDuplicateIdentity):
		return "duplicate_identity"
	case errors.Is(err, ErrIdentityMismatch):
		return "identity_mismatch"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	default:
		return fallback
	}
}

func nextOperationID(attemptID string, version uint64) string {
	return fmt.Sprintf("%s-op-%d", attemptID, version)
}

func writeCanonicalField(w io.Writer, tag, val string) {
	_, _ = fmt.Fprintf(w, "%d:%s=%d:%s;", len(tag), tag, len(val), val)
}

func writeCanonicalBytes(w io.Writer, tag string, val []byte) {
	_, _ = fmt.Fprintf(w, "%d:%s=%d:", len(tag), tag, len(val))
	_, _ = w.Write(val)
	_, _ = io.WriteString(w, ";")
}

func evidenceIdentity(own OwnershipBinding, instanceID string) string {
	h := sha256.New()
	writeCanonicalField(h, "job", own.JobID)
	writeCanonicalField(h, "attempt", own.AttemptID)
	writeCanonicalField(h, "epoch", strconv.Itoa(own.Epoch))
	writeCanonicalField(h, "op", own.OperationDigest)
	writeCanonicalField(h, "backend", own.BackendID)
	writeCanonicalField(h, "gen", strconv.FormatUint(own.BackendGeneration, 10))
	writeCanonicalField(h, "instance", instanceID)
	return "evid:sha256:" + hex.EncodeToString(h.Sum(nil))
}

func evidenceContentDigest(ev BoundedEvidence) string {
	h := sha256.New()
	writeCanonicalField(h, "id", ev.EvidenceID)
	writeCanonicalField(h, "exit", strconv.Itoa(ev.ExitCode))
	writeCanonicalField(h, "bytes", strconv.FormatInt(ev.OutputBytes, 10))
	writeCanonicalField(h, "truncated", strconv.FormatBool(ev.Truncated))
	writeCanonicalField(h, "redacted", strconv.FormatBool(ev.Redacted))
	writeCanonicalBytes(h, "payload", ev.Payload)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func buildNoLaunchReceipt(rec AttemptRecord) string {
	h := sha256.New()
	writeCanonicalField(h, "kind", "no_launch")
	writeCanonicalField(h, "job", rec.Ownership.JobID)
	writeCanonicalField(h, "attempt", rec.Ownership.AttemptID)
	writeCanonicalField(h, "epoch", strconv.Itoa(rec.Ownership.Epoch))
	writeCanonicalField(h, "op", rec.Ownership.OperationDigest)
	writeCanonicalField(h, "backend", rec.Ownership.BackendID)
	writeCanonicalField(h, "gen", strconv.FormatUint(rec.Ownership.BackendGeneration, 10))
	writeCanonicalField(h, "last_intent", string(rec.LastIntent))
	writeCanonicalField(h, "last_op", rec.LastOperationID)
	writeCanonicalField(h, "last_dispatch", string(rec.LastDispatch))
	writeCanonicalField(h, "nd_intent", string(rec.NotDispatchedIntent))
	writeCanonicalField(h, "nd_op", rec.NotDispatchedOperationID)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func buildCleanupReceipt(rec AttemptRecord) string {
	h := sha256.New()
	writeCanonicalField(h, "kind", "cleanup")
	writeCanonicalField(h, "job", rec.Ownership.JobID)
	writeCanonicalField(h, "attempt", rec.Ownership.AttemptID)
	writeCanonicalField(h, "epoch", strconv.Itoa(rec.Ownership.Epoch))
	writeCanonicalField(h, "op", rec.Ownership.OperationDigest)
	writeCanonicalField(h, "backend", rec.Ownership.BackendID)
	writeCanonicalField(h, "gen", strconv.FormatUint(rec.Ownership.BackendGeneration, 10))
	writeCanonicalField(h, "instance", rec.InstanceID)
	if rec.AnchorInvocationRef != "" {
		writeCanonicalField(h, "anchor_invocation_ref", rec.AnchorInvocationRef)
	}
	writeCanonicalField(h, "last_intent", string(rec.LastIntent))
	writeCanonicalField(h, "last_op", rec.LastOperationID)
	writeCanonicalField(h, "last_dispatch", string(rec.LastDispatch))
	writeCanonicalField(h, "no_effect", strconv.FormatBool(rec.LastSettledNoEffect))
	writeCanonicalField(h, "wall_deadline", rec.Deadline.UTC().Format(time.RFC3339Nano))
	writeCanonicalField(h, "timed_out", strconv.FormatBool(rec.TimedOut))
	if rec.RetryBlockReason != "" {
		writeCanonicalField(h, "retry_block_reason", string(rec.RetryBlockReason))
	}
	writeCanonicalField(h, "exit_present", strconv.FormatBool(rec.ExitCode != nil))
	if rec.ExitCode != nil {
		writeCanonicalField(h, "exit_code", strconv.Itoa(*rec.ExitCode))
	}
	writeCanonicalField(h, "evid", rec.EvidenceID)
	writeCanonicalField(h, "digest", rec.EvidenceDigest)
	writeCanonicalField(h, "proof", rec.EvidenceProofRef)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func (c *Coordinator) buildRedactedEvidence(ctx context.Context, rec AttemptRecord, exitCode int, waitRes WaitResult) (BoundedEvidence, error) {
	maxOut := rec.DesiredPolicy.Limits.MaxOutputBytes
	rawLen := int64(len(waitRes.Output))
	reported := waitRes.OutputBytes
	if reported < rawLen {
		reported = rawLen
	}
	copyLen := rawLen
	truncated := reported > maxOut
	if copyLen > maxOut {
		copyLen = maxOut
		truncated = true
	}
	if copyLen < 0 {
		copyLen = 0
	}
	var capped []byte
	if copyLen > 0 {
		capped = make([]byte, copyLen)
		copy(capped, waitRes.Output[:copyLen])
	}

	sanitized, redacted, err := c.cfg.Redactor.Redact(ctx, capped, truncated)
	if err != nil {
		return BoundedEvidence{}, err
	}
	if int64(len(sanitized)) > maxOut {
		return BoundedEvidence{}, errors.New("redacted output exceeded max output bound")
	}
	var payload []byte
	if len(sanitized) > 0 {
		payload = make([]byte, len(sanitized))
		copy(payload, sanitized)
	}

	ev := BoundedEvidence{
		EvidenceID:  evidenceIdentity(rec.Ownership, rec.InstanceID),
		Ownership:   rec.Ownership,
		InstanceID:  rec.InstanceID,
		ExitCode:    exitCode,
		OutputBytes: reported,
		Truncated:   truncated,
		Redacted:    redacted,
		Payload:     payload,
	}
	ev.ContentDigest = evidenceContentDigest(ev)
	return ev, nil
}
