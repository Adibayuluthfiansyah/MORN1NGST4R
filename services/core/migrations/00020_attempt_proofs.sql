-- +goose Up
-- Slice 00020 attempt_proofs (milestone M8 Stage 2B): durable attempt authority
-- bindings, append-only terminal/no-launch cleanup receipts, and database-level
-- proof enforcement for job_attempts termination confirmation (D-80 forward-only).

CREATE TABLE morningstar.job_attempt_authorities (
    attempt_id uuid NOT NULL,
    job_id uuid NOT NULL,
    claim_epoch integer NOT NULL,
    worker_instance text NOT NULL,
    recovery_generation bigint NOT NULL,
    operation_digest bytea NOT NULL,
    backend_key text NOT NULL,
    backend_generation bigint NOT NULL,
    instance_ref text,
    created_at timestamptz NOT NULL DEFAULT now(),
    bound_at timestamptz,
    CONSTRAINT job_attempt_authorities_pk PRIMARY KEY (attempt_id),
    CONSTRAINT job_attempt_authorities_fk_attempt_id FOREIGN KEY (attempt_id) REFERENCES morningstar.job_attempts (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT job_attempt_authorities_fk_job_id FOREIGN KEY (job_id) REFERENCES morningstar.jobs (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT job_attempt_authorities_ck_c1 CHECK (claim_epoch >= 1),
    CONSTRAINT job_attempt_authorities_ck_c2 CHECK (btrim(worker_instance) <> ''),
    CONSTRAINT job_attempt_authorities_ck_c3 CHECK (recovery_generation >= 1),
    CONSTRAINT job_attempt_authorities_ck_c4 CHECK (octet_length(operation_digest) = 32),
    CONSTRAINT job_attempt_authorities_ck_c5 CHECK (btrim(backend_key) <> '' AND backend_generation >= 1),
    CONSTRAINT job_attempt_authorities_ck_c6 CHECK (instance_ref IS NULL OR btrim(instance_ref) <> ''),
    CONSTRAINT job_attempt_authorities_ck_c7 CHECK ((instance_ref IS NULL) = (bound_at IS NULL))
);

CREATE TABLE morningstar.job_attempt_proofs (
    attempt_id uuid NOT NULL,
    job_id uuid NOT NULL,
    claim_epoch integer NOT NULL,
    worker_instance text NOT NULL,
    recovery_generation bigint NOT NULL,
    operation_digest bytea NOT NULL,
    backend_key text NOT NULL,
    backend_generation bigint NOT NULL,
    instance_ref text,
    instance_binding_ref text,
    no_launch boolean NOT NULL,
    no_earlier_side_effect boolean NOT NULL,
    operation_key text NOT NULL,
    evidence_ref text,
    receipt_ref text NOT NULL,
    exit_code integer,
    timed_out boolean NOT NULL DEFAULT false,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT job_attempt_proofs_pk PRIMARY KEY (attempt_id),
    CONSTRAINT job_attempt_proofs_fk_attempt_id FOREIGN KEY (attempt_id) REFERENCES morningstar.job_attempt_authorities (attempt_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT job_attempt_proofs_fk_job_id FOREIGN KEY (job_id) REFERENCES morningstar.jobs (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT job_attempt_proofs_ck_c1 CHECK (claim_epoch >= 1 AND recovery_generation >= 1 AND backend_generation >= 1),
    CONSTRAINT job_attempt_proofs_ck_c2 CHECK (btrim(worker_instance) <> '' AND btrim(backend_key) <> '' AND btrim(operation_key) <> '' AND btrim(receipt_ref) <> ''),
    CONSTRAINT job_attempt_proofs_ck_c3 CHECK (octet_length(operation_digest) = 32),
    CONSTRAINT job_attempt_proofs_ck_c4 CHECK (
        (no_launch AND no_earlier_side_effect AND instance_ref IS NULL AND instance_binding_ref IS NULL)
        OR (NOT no_launch AND instance_ref IS NOT NULL AND btrim(instance_ref) <> '' AND instance_binding_ref IS NOT NULL AND btrim(instance_binding_ref) <> '' AND evidence_ref IS NOT NULL AND btrim(evidence_ref) <> '')
    )
);

CREATE INDEX job_attempt_authorities_job_idx ON morningstar.job_attempt_authorities (job_id, claim_epoch);
CREATE INDEX job_attempt_proofs_job_idx ON morningstar.job_attempt_proofs (job_id, claim_epoch);

-- Complete cycle-free lock acquisition protocol (2B-02 / 2B-04):
-- Canonical global lock order across all supported writers:
--   Level 1: Parent job row lock on morningstar.jobs (id = job_id):
--            - Worker transactions acquire FOR UPDATE via LockJob / ListExpiredLeases first.
--            - Adapter persistence.Jobs standalone child updates open/join a transaction
--              and acquire FOR NO KEY UPDATE on morningstar.jobs BEFORE touching child rows.
--            - Direct SQL INSERTs (authorities, proofs) hold no child row lock prior to
--              BEFORE INSERT, so BEFORE INSERT acquires blocking FOR NO KEY UPDATE on jobs.
--            - Direct SQL UPDATEs (job_attempts, job_attempt_authorities) already hold the
--              child tuple FOR NO KEY UPDATE from the PostgreSQL executor before BEFORE ROW
--              runs; therefore BEFORE UPDATE enforces Level 1 with FOR NO KEY UPDATE NOWAIT
--              (succeeds immediately when Level 1 is already held or free; fails fast with
--              bounded SQLSTATE 55P03 lock_not_available instead of waiting child->parent).
--   Level 2: Child tuple lock (FOR NO KEY UPDATE on job_attempts / job_attempt_authorities;
--            compatible with Level 4 FK FOR KEY SHARE).
--   Level 3: Per-attempt advisory lock pg_advisory_xact_lock(key(attempt_id)) (blocking on
--            INSERT; non-blocking pg_try_advisory_xact_lock -> 55P03 on UPDATE).
--   Level 4: Plain cross-table SELECTs under READ COMMITTED + implicit AFTER-INSERT FK
--            FOR KEY SHARE locks (already satisfied on jobs by Level 1; compatible with
--            Level 2 FOR NO KEY UPDATE on job_attempts / job_attempt_authorities).
-- Because no transaction ever blocks while holding a Level 2/3 lock waiting for Level 1,
-- no cycle can form in the lock graph.

-- +goose StatementBegin
CREATE FUNCTION morningstar.job_attempt_authorities_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    p record;
    att_ref text;
    lock_key bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'job_attempt_authorities is append-only: DELETE is refused' USING ERRCODE = 'restrict_violation';
    END IF;
    lock_key := ('x' || pg_catalog.left(pg_catalog.md5('morningstar.attempt_proof:' || NEW.attempt_id::text), 16))::bit(64)::bigint;
    IF TG_OP = 'INSERT' THEN
        PERFORM 1 FROM morningstar.jobs WHERE id = NEW.job_id FOR NO KEY UPDATE;
        PERFORM pg_catalog.pg_advisory_xact_lock(lock_key);
        SELECT a.process_group_ref INTO att_ref
          FROM morningstar.job_attempts a
         WHERE a.id = NEW.attempt_id
           AND a.job_id = NEW.job_id
           AND a.claim_epoch = NEW.claim_epoch
           AND a.worker_instance = NEW.worker_instance;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'attempt authority does not match its job_attempts row' USING ERRCODE = 'restrict_violation';
        END IF;
        IF att_ref IS NOT NULL AND NEW.instance_ref IS NOT NULL AND att_ref <> NEW.instance_ref THEN
            RAISE EXCEPTION 'attempt authority instance disagrees with job_attempts process_group_ref' USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    -- UPDATE already holds the child tuple lock; enforce parent-first protocol via NOWAIT.
    PERFORM 1 FROM morningstar.jobs WHERE id = NEW.job_id FOR NO KEY UPDATE NOWAIT;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(lock_key) THEN
        RAISE EXCEPTION 'out-of-order authority update refused while attempt lock is held; lock morningstar.jobs first' USING ERRCODE = 'lock_not_available';
    END IF;

    -- UPDATE may only bind instance_ref and bound_at once when previously NULL.
    IF OLD.instance_ref IS NOT NULL
       OR NEW.instance_ref IS NULL
       OR NEW.attempt_id IS DISTINCT FROM OLD.attempt_id
       OR NEW.job_id IS DISTINCT FROM OLD.job_id
       OR NEW.claim_epoch IS DISTINCT FROM OLD.claim_epoch
       OR NEW.worker_instance IS DISTINCT FROM OLD.worker_instance
       OR NEW.recovery_generation IS DISTINCT FROM OLD.recovery_generation
       OR NEW.operation_digest IS DISTINCT FROM OLD.operation_digest
       OR NEW.backend_key IS DISTINCT FROM OLD.backend_key
       OR NEW.backend_generation IS DISTINCT FROM OLD.backend_generation
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'job_attempt_authorities may only bind instance_ref once' USING ERRCODE = 'restrict_violation';
    END IF;
    -- Bound instance cannot contradict an existing durable proof or process_group_ref.
    SELECT no_launch, instance_ref INTO p
      FROM morningstar.job_attempt_proofs
     WHERE attempt_id = NEW.attempt_id;
    IF FOUND AND (p.no_launch OR p.instance_ref IS DISTINCT FROM NEW.instance_ref) THEN
        RAISE EXCEPTION 'attempt authority binding contradicts existing durable proof' USING ERRCODE = 'restrict_violation';
    END IF;
    SELECT process_group_ref INTO att_ref
      FROM morningstar.job_attempts
     WHERE id = NEW.attempt_id;
    IF att_ref IS NOT NULL AND att_ref <> NEW.instance_ref THEN
        RAISE EXCEPTION 'attempt authority binding disagrees with job_attempts process_group_ref' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION morningstar.job_attempt_proofs_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    a record;
    att_ref text;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'job_attempt_proofs is append-only: % is refused', TG_OP USING ERRCODE = 'restrict_violation';
    END IF;
    PERFORM 1 FROM morningstar.jobs WHERE id = NEW.job_id FOR NO KEY UPDATE;
    PERFORM pg_catalog.pg_advisory_xact_lock(('x' || pg_catalog.left(pg_catalog.md5('morningstar.attempt_proof:' || NEW.attempt_id::text), 16))::bit(64)::bigint);
    SELECT job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, instance_ref
      INTO a
      FROM morningstar.job_attempt_authorities
     WHERE attempt_id = NEW.attempt_id;
    IF NOT FOUND
       OR NEW.job_id <> a.job_id
       OR NEW.claim_epoch <> a.claim_epoch
       OR NEW.worker_instance <> a.worker_instance
       OR NEW.recovery_generation <> a.recovery_generation
       OR NEW.operation_digest <> a.operation_digest
       OR NEW.backend_key <> a.backend_key
       OR NEW.backend_generation <> a.backend_generation THEN
        RAISE EXCEPTION 'attempt proof does not match recorded attempt authority' USING ERRCODE = 'restrict_violation';
    END IF;
    SELECT process_group_ref INTO att_ref
      FROM morningstar.job_attempts
     WHERE id = NEW.attempt_id;
    IF NEW.no_launch THEN
        IF a.instance_ref IS NOT NULL OR att_ref IS NOT NULL OR NEW.instance_ref IS NOT NULL OR NEW.instance_binding_ref IS NOT NULL OR NOT NEW.no_earlier_side_effect THEN
            RAISE EXCEPTION 'no-launch proof contradicts bound instance or process_group_ref' USING ERRCODE = 'restrict_violation';
        END IF;
    ELSE
        IF a.instance_ref IS NULL OR NEW.instance_ref IS DISTINCT FROM a.instance_ref THEN
            RAISE EXCEPTION 'launched-instance proof requires matching bound authority instance' USING ERRCODE = 'restrict_violation';
        END IF;
        IF att_ref IS NOT NULL AND att_ref <> a.instance_ref THEN
            RAISE EXCEPTION 'launched-instance proof disagrees with job_attempts process_group_ref' USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION morningstar.job_attempts_proof_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    a record;
    p record;
    lock_key bigint;
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- Enforce safe initial attempt state at the database boundary (2B-01):
        -- no pre-set terminal state, ended_at, exit_code, or termination_confirmed_at.
        IF NEW.state <> 'launching'
           OR NEW.ended_at IS NOT NULL
           OR NEW.termination_confirmed_at IS NOT NULL
           OR NEW.exit_code IS NOT NULL THEN
            RAISE EXCEPTION 'new job attempt must start in launching state without termination confirmation' USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    lock_key := ('x' || pg_catalog.left(pg_catalog.md5('morningstar.attempt_proof:' || NEW.id::text), 16))::bit(64)::bigint;
    PERFORM 1 FROM morningstar.jobs WHERE id = NEW.job_id FOR NO KEY UPDATE NOWAIT;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(lock_key) THEN
        RAISE EXCEPTION 'out-of-order attempt update refused while attempt lock is held; lock morningstar.jobs first' USING ERRCODE = 'lock_not_available';
    END IF;

    -- Keep independently recorded process_group_ref consistent with bound authority and proof.
    IF NEW.process_group_ref IS NOT NULL THEN
        SELECT instance_ref INTO a
          FROM morningstar.job_attempt_authorities
         WHERE attempt_id = NEW.id;
        IF FOUND AND a.instance_ref IS NOT NULL AND NEW.process_group_ref <> a.instance_ref THEN
            RAISE EXCEPTION 'attempt process_group_ref disagrees with bound authority instance' USING ERRCODE = 'restrict_violation';
        END IF;
        SELECT no_launch, instance_ref INTO p
          FROM morningstar.job_attempt_proofs
         WHERE attempt_id = NEW.id;
        IF FOUND AND (p.no_launch OR p.instance_ref IS DISTINCT FROM NEW.process_group_ref) THEN
            RAISE EXCEPTION 'attempt process_group_ref contradicts existing durable proof' USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    -- Protect both UpdateLiveAttempt and ConfirmAttemptTermination: any update
    -- setting termination_confirmed_at or moving to a terminal attempt state
    -- requires a matching authority + proof row in the database.
    IF (NEW.termination_confirmed_at IS NOT NULL AND NEW.termination_confirmed_at IS DISTINCT FROM OLD.termination_confirmed_at)
       OR NEW.state NOT IN ('launching', 'running', 'lost') THEN
        IF NEW.termination_confirmed_at IS NULL THEN
            RAISE EXCEPTION 'terminal attempt state requires termination_confirmed_at' USING ERRCODE = 'restrict_violation';
        END IF;
        SELECT job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation, instance_ref
          INTO a
          FROM morningstar.job_attempt_authorities
         WHERE attempt_id = NEW.id;
        IF NOT FOUND
           OR a.job_id <> NEW.job_id
           OR a.claim_epoch <> NEW.claim_epoch
           OR a.worker_instance <> NEW.worker_instance THEN
            RAISE EXCEPTION 'termination confirmation requires matching recorded attempt authority' USING ERRCODE = 'restrict_violation';
        END IF;
        SELECT job_id, claim_epoch, worker_instance, recovery_generation, operation_digest, backend_key, backend_generation,
               instance_ref, instance_binding_ref, no_launch, no_earlier_side_effect, evidence_ref
          INTO p
          FROM morningstar.job_attempt_proofs
         WHERE attempt_id = NEW.id;
        IF NOT FOUND
           OR p.job_id <> a.job_id
           OR p.claim_epoch <> a.claim_epoch
           OR p.worker_instance <> a.worker_instance
           OR p.recovery_generation <> a.recovery_generation
           OR p.operation_digest <> a.operation_digest
           OR p.backend_key <> a.backend_key
           OR p.backend_generation <> a.backend_generation THEN
            RAISE EXCEPTION 'termination confirmation requires matching durable attempt proof' USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.process_group_ref IS NOT NULL AND a.instance_ref IS NOT NULL AND NEW.process_group_ref <> a.instance_ref THEN
            RAISE EXCEPTION 'attempt process_group_ref disagrees with bound authority instance' USING ERRCODE = 'restrict_violation';
        END IF;
        IF p.no_launch THEN
            IF NEW.process_group_ref IS NOT NULL OR a.instance_ref IS NOT NULL OR p.instance_ref IS NOT NULL OR NOT p.no_earlier_side_effect THEN
                RAISE EXCEPTION 'no-launch proof is incomplete or contradicts recorded instance' USING ERRCODE = 'restrict_violation';
            END IF;
        ELSE
            IF a.instance_ref IS NULL
               OR p.instance_ref IS DISTINCT FROM a.instance_ref
               OR (NEW.process_group_ref IS NOT NULL AND NEW.process_group_ref <> a.instance_ref)
               OR p.instance_binding_ref IS NULL
               OR p.evidence_ref IS NULL THEN
                RAISE EXCEPTION 'termination proof does not bind the recorded authority instance' USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER job_attempt_authorities_guard BEFORE INSERT OR UPDATE OR DELETE ON morningstar.job_attempt_authorities FOR EACH ROW EXECUTE FUNCTION morningstar.job_attempt_authorities_guard();
CREATE TRIGGER job_attempt_authorities_no_truncate BEFORE TRUNCATE ON morningstar.job_attempt_authorities FOR EACH STATEMENT EXECUTE FUNCTION morningstar.forbid_truncate();
CREATE TRIGGER job_attempt_proofs_guard BEFORE INSERT OR UPDATE OR DELETE ON morningstar.job_attempt_proofs FOR EACH ROW EXECUTE FUNCTION morningstar.job_attempt_proofs_guard();
CREATE TRIGGER job_attempt_proofs_no_truncate BEFORE TRUNCATE ON morningstar.job_attempt_proofs FOR EACH STATEMENT EXECUTE FUNCTION morningstar.forbid_truncate();
CREATE TRIGGER job_attempts_proof_guard BEFORE INSERT OR UPDATE ON morningstar.job_attempts FOR EACH ROW EXECUTE FUNCTION morningstar.job_attempts_proof_guard();

REVOKE ALL ON TABLE morningstar.job_attempt_authorities FROM PUBLIC;
REVOKE ALL ON TABLE morningstar.job_attempt_proofs FROM PUBLIC;
REVOKE ALL ON FUNCTION morningstar.job_attempt_authorities_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION morningstar.job_attempt_proofs_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION morningstar.job_attempts_proof_guard() FROM PUBLIC;

GRANT SELECT, INSERT ON morningstar.job_attempt_authorities TO ms_worker;
GRANT UPDATE (instance_ref, bound_at) ON morningstar.job_attempt_authorities TO ms_worker;
GRANT SELECT, INSERT ON morningstar.job_attempt_proofs TO ms_worker;
