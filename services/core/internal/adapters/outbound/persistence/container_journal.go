package persistence

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/audit"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// ContainerJournal implements outbound.ContainerJournalStore and
// outbound.ContainerEvidenceStore over PostgreSQL (migration 00021).
type ContainerJournal struct{ base }

var (
	_ outbound.ContainerJournalStore  = ContainerJournal{}
	_ outbound.ContainerEvidenceStore = ContainerJournal{}
)

// NewContainerJournal returns the PostgreSQL container attempt journal and
// evidence metadata adapter over pool.
func NewContainerJournal(pool *pgxpool.Pool) ContainerJournal {
	return ContainerJournal{base{pool}}
}

// ContainerJournal returns the container journal adapter for d.
func (d *DB) ContainerJournal() ContainerJournal { return NewContainerJournal(d.pool) }

func (s ContainerJournal) GetContainerJournal(ctx context.Context, attemptID string) (outbound.ContainerJournalRecord, bool, error) {
	if inTx(ctx) {
		return outbound.ContainerJournalRecord{}, false, outbound.ErrContainerJournalRejected
	}
	aid, err := uuidOf(attemptID)
	if err != nil {
		return outbound.ContainerJournalRecord{}, false, nil
	}
	const q = `
SELECT attempt_id, job_id, claim_epoch, operation_digest, backend_key, backend_generation,
       version, state, instance_ref, last_intent, last_operation_key, last_dispatch,
       last_settled_no_effect, not_dispatched_intent, not_dispatched_operation_key,
       desired_policy_json, exit_code, timed_out, no_launch_proof, no_launch_receipt,
       policy_drift, evidence_retained, evidence_key, evidence_digest, evidence_proof_ref,
       cleanup_verified, cleanup_receipt, terminal_proof, last_error,
       wall_deadline_rfc3339_nano, updated_at, coalesce(retry_block_reason, ''), coalesce(anchor_invocation_ref, '')
  FROM morningstar.container_attempt_journals
 WHERE attempt_id = $1`
	var (
		rec             outbound.ContainerJournalRecord
		aidOut, jidOut  pgtype.UUID
		opDigest        []byte
		backendGen      int64
		ver             int64
		instRef         *string
		exitCode        *int32
		nlReceipt       *string
		evKey, evDigest *string
		evProof         *string
		clReceipt       *string
		lastErr         *string
		deadlineNano    *string
		updatedAt       pgtype.Timestamptz
	)
	err = Querier(ctx, s.pool).QueryRow(ctx, q, aid).Scan(
		&aidOut, &jidOut, &rec.ClaimEpoch, &opDigest, &rec.BackendKey, &backendGen,
		&ver, &rec.State, &instRef, &rec.LastIntent, &rec.LastOperationKey, &rec.LastDispatch,
		&rec.LastSettledNoEffect, &rec.NotDispatchedIntent, &rec.NotDispatchedOperationKey,
		&rec.DesiredPolicyJSON, &exitCode, &rec.TimedOut, &rec.NoLaunchProof, &nlReceipt,
		&rec.PolicyDrift, &rec.EvidenceRetained, &evKey, &evDigest, &evProof,
		&rec.CleanupVerified, &clReceipt, &rec.TerminalProof, &lastErr,
		&deadlineNano, &updatedAt, &rec.RetryBlockReason, &rec.AnchorInvocationRef,
	)
	if noRows(err) {
		return outbound.ContainerJournalRecord{}, false, nil
	}
	if err != nil {
		return outbound.ContainerJournalRecord{}, false, wrap("read container attempt journal", err)
	}
	if len(opDigest) != 32 || backendGen < 1 || ver < 1 {
		return outbound.ContainerJournalRecord{}, false, fmt.Errorf("%w: invalid stored container journal row", outbound.ErrContainerJournalRejected)
	}
	rec.AttemptID = aidOut.String()
	rec.JobID = jidOut.String()
	copy(rec.OperationDigest[:], opDigest)
	rec.BackendGeneration = uint64(backendGen)
	rec.Version = uint64(ver)
	if instRef != nil {
		rec.InstanceRef = *instRef
	}
	if exitCode != nil {
		c := int(*exitCode)
		rec.ExitCode = &c
	}
	if nlReceipt != nil {
		rec.NoLaunchReceipt = *nlReceipt
	}
	if evKey != nil {
		rec.EvidenceKey = *evKey
	}
	if evDigest != nil {
		rec.EvidenceDigest = *evDigest
	}
	if evProof != nil {
		rec.EvidenceProofRef = *evProof
	}
	if clReceipt != nil {
		rec.CleanupReceipt = *clReceipt
	}
	if lastErr != nil {
		rec.LastError = *lastErr
	}
	if deadlineNano != nil {
		rec.WallDeadlineRFC3339Nano = *deadlineNano
	}
	rec.UpdatedAt = pgTime(updatedAt)
	return rec, true, nil
}

func (s ContainerJournal) CompareAndSwapContainerJournal(ctx context.Context, expectedVersion uint64, next outbound.ContainerJournalRecord) (bool, error) {
	if inTx(ctx) {
		return false, fmt.Errorf("%w: journal writes require their own commit", outbound.ErrContainerJournalRejected)
	}
	aid, err := uuidOf(next.AttemptID)
	if err != nil {
		return false, fmt.Errorf("%w: invalid attempt id", outbound.ErrContainerJournalRejected)
	}
	jid, err := uuidOf(next.JobID)
	if err != nil {
		return false, fmt.Errorf("%w: invalid job id", outbound.ErrContainerJournalRejected)
	}
	if next.ClaimEpoch < 1 || next.BackendGeneration < 1 || next.Version != expectedVersion+1 {
		return false, fmt.Errorf("%w: invalid epoch, generation, or version progression", outbound.ErrContainerJournalRejected)
	}
	var exitCode *int32
	if next.ExitCode != nil {
		c := int32(*next.ExitCode)
		exitCode = &c
	}

	var swapped bool
	run := func(ctx context.Context) error {
		q := Querier(ctx, s.pool)
		// Preserve 00020 cycle-free lock order: lock parent morningstar.jobs
		// row FOR NO KEY UPDATE before mutating any child attempt journal row.
		if _, err := q.Exec(ctx, `SELECT 1 FROM morningstar.jobs WHERE id = $1 FOR NO KEY UPDATE`, jid); err != nil {
			return wrap("lock parent job for container journal CAS", err)
		}
		if expectedVersion == 0 {
			const ins = `
INSERT INTO morningstar.container_attempt_journals (
    attempt_id, job_id, claim_epoch, operation_digest, backend_key, backend_generation,
    version, state, instance_ref, last_intent, last_operation_key, last_dispatch,
    last_settled_no_effect, not_dispatched_intent, not_dispatched_operation_key,
    desired_policy_json, exit_code, timed_out, no_launch_proof, no_launch_receipt,
    policy_drift, evidence_retained, evidence_key, evidence_digest, evidence_proof_ref,
    cleanup_verified, cleanup_receipt, terminal_proof, last_error,
    wall_deadline_rfc3339_nano, updated_at, retry_block_reason, anchor_invocation_ref
) VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8, $9, $10, $11, $12,
    $13, $14, $15,
    $16, $17, $18, $19, $20,
    $21, $22, $23, $24, $25,
    $26, $27, $28, $29,
    $30, $31, $32, $33
) ON CONFLICT (attempt_id) DO NOTHING`
			tag, err := q.Exec(ctx, ins,
				aid, jid, next.ClaimEpoch, next.OperationDigest[:], next.BackendKey, int64(next.BackendGeneration),
				int64(next.Version), next.State, nullText(next.InstanceRef), next.LastIntent, next.LastOperationKey, next.LastDispatch,
				next.LastSettledNoEffect, next.NotDispatchedIntent, next.NotDispatchedOperationKey,
				next.DesiredPolicyJSON, exitCode, next.TimedOut, next.NoLaunchProof, nullText(next.NoLaunchReceipt),
				next.PolicyDrift, next.EvidenceRetained, nullText(next.EvidenceKey), nullText(next.EvidenceDigest), nullText(next.EvidenceProofRef),
				next.CleanupVerified, nullText(next.CleanupReceipt), next.TerminalProof, nullText(next.LastError),
				nullText(next.WallDeadlineRFC3339Nano), tsParam(next.UpdatedAt), nullText(string(next.RetryBlockReason)), nullText(next.AnchorInvocationRef),
			)
			if err != nil {
				return mapJournalWriteErr("insert container attempt journal", err)
			}
			swapped = tag.RowsAffected() == 1
			return nil
		}

		const upd = `
UPDATE morningstar.container_attempt_journals
   SET version = $2,
       state = $3,
       instance_ref = $4,
       last_intent = $5,
       last_operation_key = $6,
       last_dispatch = $7,
       last_settled_no_effect = $8,
       not_dispatched_intent = $9,
       not_dispatched_operation_key = $10,
       desired_policy_json = $11,
       exit_code = $12,
       timed_out = $13,
       no_launch_proof = $14,
       no_launch_receipt = $15,
       policy_drift = $16,
       evidence_retained = $17,
       evidence_key = $18,
       evidence_digest = $19,
       evidence_proof_ref = $20,
       cleanup_verified = $21,
       cleanup_receipt = $22,
       terminal_proof = $23,
       last_error = $24,
       wall_deadline_rfc3339_nano = $25,
       updated_at = $26,
       retry_block_reason = $33,
       anchor_invocation_ref = $34
 WHERE attempt_id = $1
   AND job_id = $27
   AND claim_epoch = $28
   AND operation_digest = $29
   AND backend_key = $30
   AND backend_generation = $31
   AND version = $32`
		tag, err := q.Exec(ctx, upd,
			aid, int64(next.Version), next.State, nullText(next.InstanceRef), next.LastIntent, next.LastOperationKey, next.LastDispatch,
			next.LastSettledNoEffect, next.NotDispatchedIntent, next.NotDispatchedOperationKey,
			next.DesiredPolicyJSON, exitCode, next.TimedOut, next.NoLaunchProof, nullText(next.NoLaunchReceipt),
			next.PolicyDrift, next.EvidenceRetained, nullText(next.EvidenceKey), nullText(next.EvidenceDigest), nullText(next.EvidenceProofRef),
			next.CleanupVerified, nullText(next.CleanupReceipt), next.TerminalProof, nullText(next.LastError),
			nullText(next.WallDeadlineRFC3339Nano), tsParam(next.UpdatedAt),
			jid, next.ClaimEpoch, next.OperationDigest[:], next.BackendKey, int64(next.BackendGeneration), int64(expectedVersion), nullText(string(next.RetryBlockReason)), nullText(next.AnchorInvocationRef),
		)
		if err != nil {
			return mapJournalWriteErr("update container attempt journal", err)
		}
		swapped = tag.RowsAffected() == 1
		return nil
	}

	if err := NewTransactor(s.pool).InTx(ctx, run); err != nil {
		return false, err
	}
	return swapped, nil
}

func (s ContainerJournal) GetContainerEvidence(ctx context.Context, evidenceKey string) (outbound.ContainerEvidenceRecord, bool, error) {
	if inTx(ctx) {
		return outbound.ContainerEvidenceRecord{}, false, fmt.Errorf("%w: evidence read-back requires committed metadata", outbound.ErrContainerEvidenceConflict)
	}
	const q = `
SELECT e.evidence_key, e.evidence_item_id, e.attempt_id, e.job_id, e.claim_epoch,
       e.operation_digest, e.backend_key, e.backend_generation, e.instance_ref,
       e.exit_code, e.output_bytes, e.truncated, e.redacted, e.content_digest,
       e.payload_sha256, i.size_bytes, e.storage_key, e.proof_ref, i.captured_at, s.retention_state, s.integrity_state
  FROM morningstar.container_attempt_evidence e
  JOIN morningstar.evidence_items i ON i.id = e.evidence_item_id
  JOIN morningstar.evidence_status s ON s.evidence_id = i.id
 WHERE e.evidence_key = $1`
	var (
		rec                  outbound.ContainerEvidenceRecord
		itemID, attID, jID   pgtype.UUID
		opDigest, paySHA     []byte
		backendGen           int64
		capturedAt           pgtype.Timestamptz
		retention, integrity string
	)
	err := Querier(ctx, s.pool).QueryRow(ctx, q, evidenceKey).Scan(
		&rec.EvidenceKey, &itemID, &attID, &jID, &rec.ClaimEpoch,
		&opDigest, &rec.BackendKey, &backendGen, &rec.InstanceRef,
		&rec.ExitCode, &rec.OutputBytes, &rec.Truncated, &rec.Redacted, &rec.ContentDigest,
		&paySHA, &rec.PayloadSizeBytes, &rec.StorageKey, &rec.ProofRef, &capturedAt, &retention, &integrity,
	)
	if noRows(err) {
		return outbound.ContainerEvidenceRecord{}, false, nil
	}
	if err != nil {
		return outbound.ContainerEvidenceRecord{}, false, wrap("read container attempt evidence", err)
	}
	if len(opDigest) != 32 || len(paySHA) != 32 || backendGen < 1 {
		return outbound.ContainerEvidenceRecord{}, false, fmt.Errorf("%w: corrupt stored container evidence row", outbound.ErrContainerEvidenceConflict)
	}
	if retention != "active" || integrity == "compromised" || integrity == "missing" {
		return outbound.ContainerEvidenceRecord{}, false, outbound.ErrContainerEvidenceConflict
	}
	rec.EvidenceItemID = itemID.String()
	rec.AttemptID = attID.String()
	rec.JobID = jID.String()
	copy(rec.OperationDigest[:], opDigest)
	copy(rec.PayloadSHA256[:], paySHA)
	rec.BackendGeneration = uint64(backendGen)
	rec.CapturedAt = pgTime(capturedAt)
	return rec, true, nil
}

func (s ContainerJournal) ResolveContainerEvidenceContext(ctx context.Context, attemptID string) (outbound.ContainerEvidenceContext, error) {
	aid, err := uuidOf(attemptID)
	if err != nil {
		return outbound.ContainerEvidenceContext{}, outbound.ErrEvidenceNotFound
	}
	const q = `
SELECT j.program_id, j.assessment_id, j.id, a.id, a.decision_id, o.tool_key
  FROM morningstar.job_attempts a
  JOIN morningstar.jobs j ON j.id = a.job_id
  LEFT JOIN morningstar.operations o ON o.id = j.operation_id
 WHERE a.id = $1`
	var (
		progID, assessID, jobID, attID pgtype.UUID
		decisionID                     pgtype.UUID
		toolKey                        *string
	)
	err = Querier(ctx, s.pool).QueryRow(ctx, q, aid).Scan(&progID, &assessID, &jobID, &attID, &decisionID, &toolKey)
	if noRows(err) {
		return outbound.ContainerEvidenceContext{}, outbound.ErrEvidenceNotFound
	}
	if err != nil {
		return outbound.ContainerEvidenceContext{}, wrap("resolve container evidence context", err)
	}
	out := outbound.ContainerEvidenceContext{
		ProgramID:    progID.String(),
		AssessmentID: assessID.String(),
		JobID:        jobID.String(),
		AttemptID:    attID.String(),
		DecisionID:   uuidString(decisionID),
	}
	if toolKey != nil {
		out.ToolKey = *toolKey
	}
	return out, nil
}

func (s ContainerJournal) RecordContainerEvidence(ctx context.Context, rec outbound.ContainerEvidenceRecord, ctxInfo outbound.ContainerEvidenceContext) error {
	if inTx(ctx) {
		return fmt.Errorf("%w: evidence retention requires its own commit", outbound.ErrContainerEvidenceConflict)
	}
	itemID, err := uuidOf(rec.EvidenceItemID)
	if err != nil {
		return err
	}
	progID, err := uuidOf(ctxInfo.ProgramID)
	if err != nil {
		return err
	}
	assessID, err := uuidOf(ctxInfo.AssessmentID)
	if err != nil {
		return err
	}
	jobID, err := uuidOf(rec.JobID)
	if err != nil {
		return err
	}
	attID, err := uuidOf(rec.AttemptID)
	if err != nil {
		return err
	}
	targetID, err := uuidOrNull(ctxInfo.TargetID)
	if err != nil {
		return err
	}
	decisionID, err := uuidOrNull(ctxInfo.DecisionID)
	if err != nil {
		return err
	}

	run := func(ctx context.Context) error {
		q := Querier(ctx, s.pool)
		if _, err := q.Exec(ctx, `SELECT 1 FROM morningstar.jobs WHERE id = $1 FOR NO KEY UPDATE`, jobID); err != nil {
			return wrap("lock parent job for container evidence", err)
		}
		verifiedContext, err := s.ResolveContainerEvidenceContext(ctx, rec.AttemptID)
		if err != nil {
			return err
		}
		if verifiedContext != ctxInfo || verifiedContext.AttemptID != rec.AttemptID || verifiedContext.JobID != rec.JobID {
			return outbound.ErrContainerEvidenceConflict
		}
		const insItem = `
INSERT INTO morningstar.evidence_items (
    id, program_id, assessment_id, job_id, attempt_id, target_id,
    kind, store_backend, storage_key, sha256, size_bytes, content_type,
    redaction_state, sensitivity, captured_at, origin, tool_key, operation_hash, decision_id
) VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8, $9, $10, $11, $12,
    $13, $14, $15, $16, $17, $18, $19
)`
		if _, err := q.Exec(ctx, insItem,
			itemID, progID, assessID, jobID, attID, targetID,
			string(evidence.KindToolOutput), evidence.StoreBackend, rec.StorageKey, rec.PayloadSHA256[:], rec.PayloadSizeBytes, "text/plain; charset=utf-8",
			string(evidence.Redacted), string(evidence.Sensitive), tsParam(rec.CapturedAt), string(evidence.Observed), nullText(ctxInfo.ToolKey), rec.OperationDigest[:], decisionID,
		); err != nil {
			return mapEvidenceWriteErr("insert evidence item", err)
		}
		if _, err := q.Exec(ctx, `INSERT INTO morningstar.evidence_status (evidence_id) VALUES ($1)`, itemID); err != nil {
			return mapEvidenceWriteErr("insert evidence status", err)
		}
		const insMeta = `
INSERT INTO morningstar.container_attempt_evidence (
    evidence_key, evidence_item_id, attempt_id, job_id, claim_epoch,
    operation_digest, backend_key, backend_generation, instance_ref,
    exit_code, output_bytes, truncated, redacted, content_digest,
    payload_sha256, storage_key, proof_ref
) VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9,
    $10, $11, $12, $13, $14,
    $15, $16, $17
)`
		if _, err := q.Exec(ctx, insMeta,
			rec.EvidenceKey, itemID, attID, jobID, rec.ClaimEpoch,
			rec.OperationDigest[:], rec.BackendKey, int64(rec.BackendGeneration), rec.InstanceRef,
			rec.ExitCode, rec.OutputBytes, rec.Truncated, rec.Redacted, rec.ContentDigest,
			rec.PayloadSHA256[:], rec.StorageKey, rec.ProofRef,
		); err != nil {
			return mapEvidenceWriteErr("insert container attempt evidence", err)
		}
		return appendEvent(ctx, q, audit.Input{
			Actor: audit.System(), Action: "evidence.captured", Outcome: audit.Success,
			Subject: audit.Subject{
				ProgramID: ctxInfo.ProgramID, AssessmentID: ctxInfo.AssessmentID, JobID: rec.JobID,
				DecisionID: ctxInfo.DecisionID, EntityType: "evidence", EntityID: rec.EvidenceItemID,
			},
			Detail: map[string]any{
				"attemptId": rec.AttemptID, "kind": string(evidence.KindToolOutput), "origin": string(evidence.Observed),
				"redaction": string(evidence.Redacted), "sha256": fmt.Sprintf("%x", rec.PayloadSHA256), "sizeBytes": rec.PayloadSizeBytes,
			},
		})
	}
	return NewTransactor(s.pool).InTx(ctx, run)
}

func mapJournalWriteErr(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23001", "23503", "23514":
			return fmt.Errorf("%w: %s: %s", outbound.ErrContainerJournalRejected, op, pgErr.Message)
		}
	}
	return wrap(op, err)
}

func mapEvidenceWriteErr(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return outbound.ErrEvidenceExists
		case "23001", "23503", "23514":
			return fmt.Errorf("%w: %s: %s", outbound.ErrContainerEvidenceConflict, op, pgErr.Message)
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return outbound.ErrEvidenceNotFound
	}
	return wrap(op, err)
}
