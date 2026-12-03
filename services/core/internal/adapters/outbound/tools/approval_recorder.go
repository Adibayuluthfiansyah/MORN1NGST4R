package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/approval"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/job"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// TransactionalRecorderDeps supplies the outbound ports required to durably
// record approval-backed launch evidence in one database transaction before
// Runner.Start is invoked (TD-M2-10, D-55, G-consume).
type TransactionalRecorderDeps struct {
	Tx      outbound.Transactor
	Jobs    outbound.JobStore
	Uses    outbound.ApprovalUses
	Proofs  outbound.AttemptProofStore
	Audit   outbound.AuditSink
	Backend outbound.BackendIdentity
	NewID   func() string
}

// NewTransactionalLaunchRecorder returns a Launcher.RecordApprovalLaunch
// function backed by the repository's transaction, approval-use check, attempt
// authority, and fail-closed audit sink. Every write commits before Runner.Start
// is dispatched, and any write or validation failure rolls back atomically.
func NewTransactionalLaunchRecorder(deps TransactionalRecorderDeps) (func(ctx context.Context, spec outbound.LaunchSpec, next approval.Approval) error, error) {
	if deps.Tx == nil || deps.Jobs == nil || deps.Uses == nil || deps.Proofs == nil || deps.Audit == nil || deps.NewID == nil {
		return nil, errors.New("tools: transactional launch recorder missing required dependency")
	}
	if strings.TrimSpace(deps.Backend.ID) == "" || deps.Backend.Generation == 0 {
		return nil, errors.New("tools: transactional launch recorder requires backend identity and positive generation")
	}
	committedReader, ok := deps.Proofs.(outbound.CommittedAttemptProofReader)
	if !ok {
		return nil, errors.New("tools: transactional launch recorder requires CommittedAttemptProofReader")
	}

	return func(ctx context.Context, spec outbound.LaunchSpec, next approval.Approval) error {
		if err := deps.Audit.Gate(ctx); err != nil {
			return fmt.Errorf("audit gate refused launch: %w", err)
		}
		if spec.AttemptID == "" || spec.JobID == "" || spec.OperationID == "" || spec.Epoch < 1 || spec.RecoveryGeneration == 0 {
			return errors.New("incomplete launch spec for durable approval recording")
		}
		decisionID := spec.Authorized.DecisionID()
		if decisionID == "" || next.ID() == "" {
			return errors.New("missing E3 decision id or approval id")
		}
		workerActor, err := audit.Worker(spec.Worker)
		if err != nil {
			return fmt.Errorf("invalid worker identity: %w", err)
		}

		err = deps.Tx.InTx(ctx, func(txCtx context.Context) error {
			cur, lerr := deps.Jobs.Lock(txCtx, spec.JobID)
			if lerr != nil {
				return lerr
			}
			if cur.State != job.Running || cur.ClaimEpoch != spec.Epoch || cur.LeaseOwner != spec.Worker || cur.Control != job.ControlNone {
				return outbound.ErrStaleClaim
			}
			if cur.OperationID != spec.OperationID || cur.ApprovalID != next.ID() {
				return errors.New("job binding disagrees with launch operation or approval")
			}
			if cur.ApprovalUseID == "" {
				return &approval.DenialError{Reason: approval.ReasonUseNotClaimed}
			}

			if cerr := deps.Uses.CheckLaunch(txCtx, outbound.LaunchCheck{
				ApprovalID: next.ID(),
				JobID:      spec.JobID,
				Generation: spec.RecoveryGeneration,
				ClaimEpoch: spec.Epoch,
				Binding:    next.Binding(),
				Operation:  spec.OperationDigest,
			}); cerr != nil {
				return cerr
			}

			fence := outbound.Fence{JobID: spec.JobID, Epoch: spec.Epoch, Worker: spec.Worker}
			att, aerr := deps.Jobs.AddAttempt(txCtx, outbound.NewAttempt{
				ID:         spec.AttemptID,
				Fence:      fence,
				DecisionID: decisionID,
				UseID:      cur.ApprovalUseID,
			})
			if aerr != nil {
				return aerr
			}

			if perr := deps.Proofs.RecordAttemptAuthority(txCtx, outbound.AttemptAuthorityRecord{
				JobID:              spec.JobID,
				AttemptID:          att.ID,
				ClaimEpoch:         spec.Epoch,
				Worker:             spec.Worker,
				RecoveryGeneration: spec.RecoveryGeneration,
				OperationDigest:    spec.OperationDigest,
				BackendID:          deps.Backend.ID,
				BackendGeneration:  deps.Backend.Generation,
			}); perr != nil {
				return perr
			}

			ev, eerr := audit.New(deps.NewID(), audit.Input{
				Actor:   workerActor,
				Action:  "job.launched",
				Outcome: audit.Success,
				Subject: audit.Subject{
					ProgramID:      cur.ProgramID,
					AssessmentID:   cur.AssessmentID,
					JobID:          cur.ID,
					EntityType:     "job",
					EntityID:       cur.ID,
					ScopeVersionID: cur.ScopeVersionID,
					ApprovalID:     cur.ApprovalID,
					DecisionID:     decisionID,
				},
				Detail: map[string]any{
					"attempt":      att.No,
					"attempt_id":   att.ID,
					"epoch":        spec.Epoch,
					"operation_id": spec.OperationID,
					"use_id":       cur.ApprovalUseID,
				},
			})
			if eerr != nil {
				return eerr
			}
			return deps.Audit.Require(txCtx, ev)
		})
		if err != nil {
			return err
		}

		// Confirm committed durability on a separate non-transactional connection
		// (READ COMMITTED) before Runner.Start. If ctx carries an uncommitted outer
		// transaction, the row is not visible outside that transaction and launch
		// fails closed with 0 Runner.Start calls.
		auth, found, err := committedReader.CommittedAttemptAuthority(ctx, spec.AttemptID)
		if err != nil {
			return fmt.Errorf("verify committed attempt authority: %w", err)
		}
		if !found || auth.JobID != spec.JobID || auth.AttemptID != spec.AttemptID || auth.OperationDigest != spec.OperationDigest {
			return errors.New("committed attempt authority missing or uncommitted")
		}
		return nil
	}, nil
}
