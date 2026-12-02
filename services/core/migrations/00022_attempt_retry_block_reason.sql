-- +goose Up
ALTER TABLE morningstar.container_attempt_journals
    ADD COLUMN retry_block_reason text,
    ADD CONSTRAINT container_attempt_journals_ck_c11 CHECK (
        retry_block_reason IS NULL OR (
            retry_block_reason IN ('ambiguous_start', 'ambiguous_stop', 'cpu_limit')
            AND instance_ref IS NOT NULL AND state NOT IN ('CREATING', 'NO_LAUNCH')
        )
    );

ALTER TABLE morningstar.job_attempt_proofs
    ADD COLUMN retry_block_reason text,
    ADD CONSTRAINT job_attempt_proofs_ck_c5 CHECK (
        retry_block_reason IS NULL OR (
            retry_block_reason IN ('ambiguous_start', 'ambiguous_stop', 'cpu_limit')
            AND NOT no_launch
        )
    );

-- These triggers run after the existing guards, which acquire the parent row
-- and per-attempt advisory locks. Cross-table reads use that same serialization.
-- +goose StatementBegin
CREATE FUNCTION morningstar.container_attempt_journal_retry_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF OLD.retry_block_reason IS NOT NULL
       AND NEW.retry_block_reason IS DISTINCT FROM OLD.retry_block_reason THEN
        RAISE EXCEPTION 'attempt retry block reason is immutable' USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.retry_block_reason IS NULL AND NEW.retry_block_reason IS NOT NULL AND EXISTS (
        SELECT 1 FROM morningstar.job_attempt_proofs WHERE attempt_id = NEW.attempt_id
    ) THEN
        RAISE EXCEPTION 'cannot add a retry block after proof publication' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION morningstar.job_attempt_proof_retry_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    journal record;
BEGIN
    SELECT retry_block_reason, state, cleanup_receipt, last_operation_key,
           instance_ref, evidence_proof_ref, exit_code, timed_out INTO journal
      FROM morningstar.container_attempt_journals
     WHERE attempt_id = NEW.attempt_id;
    IF NEW.retry_block_reason IS DISTINCT FROM journal.retry_block_reason
       OR (NEW.retry_block_reason IS NOT NULL AND (
           journal.state <> 'REMOVED'
           OR NEW.receipt_ref IS DISTINCT FROM journal.cleanup_receipt
           OR NEW.operation_key IS DISTINCT FROM journal.last_operation_key
           OR NEW.instance_ref IS DISTINCT FROM journal.instance_ref
           OR NEW.evidence_ref IS DISTINCT FROM journal.evidence_proof_ref
           OR NEW.exit_code IS DISTINCT FROM journal.exit_code
           OR NEW.timed_out IS DISTINCT FROM journal.timed_out
       )) THEN
        RAISE EXCEPTION 'retry block reason requires the matching terminal journal receipt' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER container_attempt_journals_retry_guard
BEFORE UPDATE ON morningstar.container_attempt_journals
FOR EACH ROW EXECUTE FUNCTION morningstar.container_attempt_journal_retry_guard();

CREATE TRIGGER job_attempt_proofs_retry_guard
BEFORE INSERT ON morningstar.job_attempt_proofs
FOR EACH ROW EXECUTE FUNCTION morningstar.job_attempt_proof_retry_guard();

REVOKE ALL ON FUNCTION morningstar.container_attempt_journal_retry_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION morningstar.job_attempt_proof_retry_guard() FROM PUBLIC;
