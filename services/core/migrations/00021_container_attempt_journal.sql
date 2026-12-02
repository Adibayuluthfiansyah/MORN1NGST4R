-- +goose Up
-- Slice 00021 container_attempt_journal (milestone M8 A5-2): durable CAS
-- container attempt journal bound to 00020 attempt authority, plus append-only
-- idempotent evidence retention metadata linking logical container evidence IDs
-- to morningstar.evidence_items (D-62, D-77, D-80 forward-only).

CREATE TABLE morningstar.container_attempt_journals (
    attempt_id uuid NOT NULL,
    job_id uuid NOT NULL,
    claim_epoch integer NOT NULL,
    operation_digest bytea NOT NULL,
    backend_key text NOT NULL,
    backend_generation bigint NOT NULL,
    version bigint NOT NULL,
    state text NOT NULL,
    instance_ref text,
    last_intent text NOT NULL DEFAULT '',
    last_operation_key text NOT NULL DEFAULT '',
    last_dispatch text NOT NULL DEFAULT '',
    last_settled_no_effect boolean NOT NULL DEFAULT false,
    not_dispatched_intent text NOT NULL DEFAULT '',
    not_dispatched_operation_key text NOT NULL DEFAULT '',
    desired_policy_json jsonb NOT NULL,
    exit_code integer,
    timed_out boolean NOT NULL DEFAULT false,
    no_launch_proof boolean NOT NULL DEFAULT false,
    no_launch_receipt text,
    policy_drift boolean NOT NULL DEFAULT false,
    evidence_retained boolean NOT NULL DEFAULT false,
    evidence_key text,
    evidence_digest text,
    evidence_proof_ref text,
    cleanup_verified boolean NOT NULL DEFAULT false,
    cleanup_receipt text,
    terminal_proof boolean NOT NULL DEFAULT false,
    last_error text,
    wall_deadline_rfc3339_nano text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT container_attempt_journals_pk PRIMARY KEY (attempt_id),
    CONSTRAINT container_attempt_journals_fk_attempt_id FOREIGN KEY (attempt_id) REFERENCES morningstar.job_attempt_authorities (attempt_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT container_attempt_journals_fk_job_id FOREIGN KEY (job_id) REFERENCES morningstar.jobs (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT container_attempt_journals_ck_c1 CHECK (claim_epoch >= 1 AND backend_generation >= 1 AND version >= 1),
    CONSTRAINT container_attempt_journals_ck_c2 CHECK (octet_length(operation_digest) = 32 AND btrim(backend_key) <> ''),
    CONSTRAINT container_attempt_journals_ck_c3 CHECK (state IN ('NO_LAUNCH', 'CREATING', 'CREATED', 'STARTING', 'RUNNING', 'STOPPING', 'EXITED', 'REMOVING', 'REMOVED', 'UNKNOWN')),
    CONSTRAINT container_attempt_journals_ck_c4 CHECK (instance_ref IS NULL OR btrim(instance_ref) <> ''),
    CONSTRAINT container_attempt_journals_ck_c5 CHECK (last_intent IN ('', 'CREATE', 'START', 'STOP', 'REMOVE') AND not_dispatched_intent IN ('', 'CREATE', 'START', 'STOP', 'REMOVE')),
    CONSTRAINT container_attempt_journals_ck_c6 CHECK (last_dispatch IN ('', 'IN_FLIGHT', 'NOT_DISPATCHED', 'SETTLED', 'UNKNOWN')),
    CONSTRAINT container_attempt_journals_ck_c7 CHECK (NOT (no_launch_proof AND terminal_proof)),
    CONSTRAINT container_attempt_journals_ck_c8 CHECK (
        state <> 'NO_LAUNCH'
        OR (
            no_launch_proof
            AND instance_ref IS NULL
            AND NOT terminal_proof
            AND NOT cleanup_verified
            AND no_launch_receipt IS NOT NULL
            AND btrim(no_launch_receipt) <> ''
            AND last_intent = 'CREATE'
            AND last_operation_key <> ''
            AND last_dispatch = 'NOT_DISPATCHED'
            AND not_dispatched_intent = 'CREATE'
            AND not_dispatched_operation_key = last_operation_key
        )
    ),
    CONSTRAINT container_attempt_journals_ck_c9 CHECK (
        state <> 'REMOVED'
        OR (
            terminal_proof
            AND cleanup_verified
            AND NOT no_launch_proof
            AND instance_ref IS NOT NULL
            AND exit_code IS NOT NULL
            AND evidence_retained
            AND evidence_key IS NOT NULL AND btrim(evidence_key) <> ''
            AND evidence_digest IS NOT NULL AND btrim(evidence_digest) <> ''
            AND evidence_proof_ref IS NOT NULL AND btrim(evidence_proof_ref) <> ''
            AND cleanup_receipt IS NOT NULL AND btrim(cleanup_receipt) <> ''
            AND last_intent = 'REMOVE'
            AND last_operation_key <> ''
            AND last_dispatch = 'SETTLED'
            AND NOT last_settled_no_effect
        )
    ),
    CONSTRAINT container_attempt_journals_ck_c10 CHECK (wall_deadline_rfc3339_nano IS NULL OR btrim(wall_deadline_rfc3339_nano) <> '')
);

CREATE TABLE morningstar.container_attempt_evidence (
    evidence_key text NOT NULL,
    evidence_item_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    job_id uuid NOT NULL,
    claim_epoch integer NOT NULL,
    operation_digest bytea NOT NULL,
    backend_key text NOT NULL,
    backend_generation bigint NOT NULL,
    instance_ref text NOT NULL,
    exit_code integer NOT NULL,
    output_bytes bigint NOT NULL,
    truncated boolean NOT NULL,
    redacted boolean NOT NULL,
    content_digest text NOT NULL,
    payload_sha256 bytea NOT NULL,
    storage_key text NOT NULL,
    proof_ref text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT container_attempt_evidence_pk PRIMARY KEY (evidence_key),
    CONSTRAINT container_attempt_evidence_uq_c1 UNIQUE (evidence_item_id),
    CONSTRAINT container_attempt_evidence_fk_evidence_item_id FOREIGN KEY (evidence_item_id) REFERENCES morningstar.evidence_items (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT container_attempt_evidence_fk_attempt_id FOREIGN KEY (attempt_id) REFERENCES morningstar.job_attempt_authorities (attempt_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT container_attempt_evidence_fk_job_id FOREIGN KEY (job_id) REFERENCES morningstar.jobs (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CONSTRAINT container_attempt_evidence_ck_c2 CHECK (btrim(evidence_key) <> '' AND btrim(backend_key) <> '' AND btrim(instance_ref) <> '' AND btrim(content_digest) <> '' AND btrim(storage_key) <> '' AND btrim(proof_ref) <> ''),
    CONSTRAINT container_attempt_evidence_ck_c3 CHECK (claim_epoch >= 1 AND backend_generation >= 1 AND output_bytes >= 0),
    CONSTRAINT container_attempt_evidence_ck_c4 CHECK (octet_length(operation_digest) = 32 AND octet_length(payload_sha256) = 32)
);

CREATE INDEX container_attempt_journals_job_idx ON morningstar.container_attempt_journals (job_id, claim_epoch);
CREATE INDEX container_attempt_evidence_attempt_idx ON morningstar.container_attempt_evidence (attempt_id);
CREATE INDEX container_attempt_evidence_job_idx ON morningstar.container_attempt_evidence (job_id, claim_epoch);

-- Guard enforces 00020 authority parity, monotonic CAS version (+1 only),
-- terminal state immutability (NO_LAUNCH / REMOVED), immutable instance_ref
-- once bound, and the cycle-free parent-first lock order established in 00020.
-- +goose StatementBegin
CREATE FUNCTION morningstar.container_attempt_journals_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    a record;
    lock_key bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'container_attempt_journals is append-only/monotonic: DELETE is refused' USING ERRCODE = 'restrict_violation';
    END IF;

    lock_key := ('x' || pg_catalog.left(pg_catalog.md5('morningstar.attempt_proof:' || NEW.attempt_id::text), 16))::bit(64)::bigint;

    IF TG_OP = 'INSERT' THEN
        PERFORM 1 FROM morningstar.jobs WHERE id = NEW.job_id FOR NO KEY UPDATE;
        PERFORM pg_catalog.pg_advisory_xact_lock(lock_key);
        IF NEW.version <> 1 OR NEW.state <> 'CREATING'
           OR NEW.last_intent <> 'CREATE' OR NEW.last_dispatch <> 'IN_FLIGHT'
           OR btrim(NEW.last_operation_key) = '' OR NEW.instance_ref IS NOT NULL
           OR NEW.wall_deadline_rfc3339_nano IS NULL OR NEW.exit_code IS NOT NULL
           OR NEW.timed_out OR NEW.no_launch_proof OR NEW.terminal_proof
           OR NEW.cleanup_verified OR NEW.evidence_retained OR NEW.policy_drift
           OR NEW.last_settled_no_effect OR NEW.not_dispatched_intent <> ''
           OR NEW.not_dispatched_operation_key <> '' THEN
            RAISE EXCEPTION 'container attempt journal must start with an unconfirmed create intent' USING ERRCODE = 'restrict_violation';
        END IF;
        SELECT job_id, claim_epoch, operation_digest, backend_key, backend_generation, instance_ref
          INTO a
          FROM morningstar.job_attempt_authorities
         WHERE attempt_id = NEW.attempt_id;
        IF NOT FOUND
           OR NEW.job_id <> a.job_id
           OR NEW.claim_epoch <> a.claim_epoch
           OR NEW.operation_digest <> a.operation_digest
           OR NEW.backend_key <> a.backend_key
           OR NEW.backend_generation <> a.backend_generation THEN
            RAISE EXCEPTION 'container attempt journal does not match recorded attempt authority' USING ERRCODE = 'restrict_violation';
        END IF;
        IF a.instance_ref IS NOT NULL THEN
            RAISE EXCEPTION 'container attempt journal instance disagrees with recorded authority' USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    -- UPDATE already holds the child tuple lock; enforce parent-first protocol via NOWAIT.
    PERFORM 1 FROM morningstar.jobs WHERE id = NEW.job_id FOR NO KEY UPDATE NOWAIT;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(lock_key) THEN
        RAISE EXCEPTION 'out-of-order container journal update refused while attempt lock is held; lock morningstar.jobs first' USING ERRCODE = 'lock_not_available';
    END IF;

    IF OLD.state IN ('NO_LAUNCH', 'REMOVED') THEN
        RAISE EXCEPTION 'container attempt journal terminal state % is immutable', OLD.state USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.attempt_id IS DISTINCT FROM OLD.attempt_id
       OR NEW.job_id IS DISTINCT FROM OLD.job_id
       OR NEW.claim_epoch IS DISTINCT FROM OLD.claim_epoch
       OR NEW.operation_digest IS DISTINCT FROM OLD.operation_digest
       OR NEW.backend_key IS DISTINCT FROM OLD.backend_key
       OR NEW.backend_generation IS DISTINCT FROM OLD.backend_generation THEN
        RAISE EXCEPTION 'container attempt journal identity is immutable' USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.version <> OLD.version + 1 THEN
        RAISE EXCEPTION 'container attempt journal version must advance by exactly 1 (old %, new %)', OLD.version, NEW.version USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.wall_deadline_rfc3339_nano IS DISTINCT FROM OLD.wall_deadline_rfc3339_nano
       OR NEW.desired_policy_json IS DISTINCT FROM OLD.desired_policy_json
       OR (OLD.timed_out AND NOT NEW.timed_out) THEN
        RAISE EXCEPTION 'container attempt deadline and policy are immutable and timeout is sticky' USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT (CASE OLD.state
        WHEN 'CREATING' THEN NEW.state IN ('CREATED', 'UNKNOWN', 'NO_LAUNCH')
        WHEN 'CREATED' THEN NEW.state IN ('STARTING', 'STOPPING', 'UNKNOWN')
        WHEN 'STARTING' THEN NEW.state IN ('RUNNING', 'EXITED', 'UNKNOWN')
            OR (NEW.state = 'CREATED' AND (
                (NEW.not_dispatched_intent = 'START' AND NEW.not_dispatched_operation_key = OLD.last_operation_key)
                OR (NEW.last_dispatch = 'SETTLED' AND NEW.last_settled_no_effect)))
        WHEN 'RUNNING' THEN NEW.state IN ('STOPPING', 'EXITED', 'UNKNOWN')
        WHEN 'STOPPING' THEN NEW.state IN ('EXITED', 'UNKNOWN')
            OR (NEW.state IN ('RUNNING', 'CREATED') AND (
                (NEW.not_dispatched_intent = 'STOP' AND NEW.not_dispatched_operation_key = OLD.last_operation_key)
                OR (NEW.last_dispatch = 'SETTLED' AND NEW.last_settled_no_effect)))
        WHEN 'EXITED' THEN NEW.state IN ('REMOVING', 'UNKNOWN')
        WHEN 'REMOVING' THEN NEW.state IN ('REMOVED', 'UNKNOWN')
            OR (NEW.state = 'EXITED' AND NEW.not_dispatched_intent = 'REMOVE'
                AND NEW.not_dispatched_operation_key = OLD.last_operation_key AND NEW.evidence_retained)
        WHEN 'UNKNOWN' THEN CASE NEW.state
            WHEN 'CREATED' THEN OLD.last_intent = 'CREATE' OR (OLD.last_intent IN ('START', 'STOP')
                AND NEW.last_dispatch = 'SETTLED' AND NEW.last_settled_no_effect)
            WHEN 'RUNNING' THEN OLD.last_intent = 'START' OR (OLD.last_intent = 'STOP'
                AND NEW.last_dispatch = 'SETTLED' AND NEW.last_settled_no_effect)
            WHEN 'EXITED' THEN OLD.last_intent IN ('START', 'STOP')
            WHEN 'STOPPING' THEN OLD.last_intent = 'CREATE' AND OLD.instance_ref IS NOT NULL
            WHEN 'REMOVED' THEN OLD.last_intent = 'REMOVE'
            WHEN 'UNKNOWN' THEN true
            ELSE false
        END
        ELSE false
    END) THEN
        RAISE EXCEPTION 'invalid container attempt journal transition' USING ERRCODE = 'restrict_violation';
    END IF;
    IF NEW.state IN ('NO_LAUNCH', 'REMOVED') AND NEW.last_operation_key <> OLD.last_operation_key THEN
        RAISE EXCEPTION 'terminal container proof must bind the pending operation' USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.instance_ref IS NOT NULL AND NEW.instance_ref IS DISTINCT FROM OLD.instance_ref THEN
        RAISE EXCEPTION 'container attempt journal instance_ref is immutable once bound' USING ERRCODE = 'restrict_violation';
    END IF;
    SELECT instance_ref INTO a
      FROM morningstar.job_attempt_authorities
     WHERE attempt_id = NEW.attempt_id;
    IF NOT FOUND OR (a.instance_ref IS NOT NULL AND NEW.instance_ref IS DISTINCT FROM a.instance_ref) THEN
        RAISE EXCEPTION 'container attempt journal instance disagrees with recorded authority' USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.evidence_retained AND (
        NOT NEW.evidence_retained OR NEW.evidence_key IS DISTINCT FROM OLD.evidence_key
        OR NEW.evidence_digest IS DISTINCT FROM OLD.evidence_digest
        OR NEW.evidence_proof_ref IS DISTINCT FROM OLD.evidence_proof_ref
    ) THEN
        RAISE EXCEPTION 'container attempt evidence binding is immutable once retained' USING ERRCODE = 'restrict_violation';
    END IF;
    IF (NEW.evidence_retained OR NEW.state IN ('REMOVING', 'REMOVED')) AND NOT (
        NEW.evidence_retained AND EXISTS (
            SELECT 1 FROM morningstar.container_attempt_evidence e
            JOIN morningstar.evidence_status s ON s.evidence_id = e.evidence_item_id
             WHERE e.attempt_id = NEW.attempt_id AND e.job_id = NEW.job_id AND e.claim_epoch = NEW.claim_epoch
               AND e.operation_digest = NEW.operation_digest AND e.backend_key = NEW.backend_key
               AND e.backend_generation = NEW.backend_generation AND e.instance_ref = NEW.instance_ref
               AND e.exit_code = NEW.exit_code AND e.evidence_key = NEW.evidence_key
               AND e.content_digest = NEW.evidence_digest AND e.proof_ref = NEW.evidence_proof_ref
               AND s.retention_state = 'active' AND s.integrity_state IN ('unchecked', 'ok')
        )
    ) THEN
        RAISE EXCEPTION 'container attempt requires matching retained evidence' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- Append-only guard for container_attempt_evidence: verifies 00020 authority
-- parity and exact linkage to morningstar.evidence_items.
-- +goose StatementBegin
CREATE FUNCTION morningstar.container_attempt_evidence_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    a record;
    e record;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'container_attempt_evidence is append-only: % is refused', TG_OP USING ERRCODE = 'restrict_violation';
    END IF;
    PERFORM 1 FROM morningstar.jobs WHERE id = NEW.job_id FOR NO KEY UPDATE;
    PERFORM pg_catalog.pg_advisory_xact_lock(('x' || pg_catalog.left(pg_catalog.md5('morningstar.attempt_proof:' || NEW.attempt_id::text), 16))::bit(64)::bigint);

    SELECT job_id, claim_epoch, operation_digest, backend_key, backend_generation, instance_ref
      INTO a
      FROM morningstar.job_attempt_authorities
     WHERE attempt_id = NEW.attempt_id;
    IF NOT FOUND
       OR NEW.job_id <> a.job_id
       OR NEW.claim_epoch <> a.claim_epoch
       OR NEW.operation_digest <> a.operation_digest
       OR NEW.backend_key <> a.backend_key
       OR NEW.backend_generation <> a.backend_generation THEN
        RAISE EXCEPTION 'container attempt evidence does not match recorded attempt authority' USING ERRCODE = 'restrict_violation';
    END IF;
    IF a.instance_ref IS NOT NULL AND NEW.instance_ref <> a.instance_ref THEN
        RAISE EXCEPTION 'container attempt evidence instance disagrees with recorded authority' USING ERRCODE = 'restrict_violation';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM morningstar.container_attempt_journals j
         WHERE j.attempt_id = NEW.attempt_id AND j.instance_ref = NEW.instance_ref
           AND j.state = 'EXITED' AND j.exit_code = NEW.exit_code
    ) THEN
        RAISE EXCEPTION 'container attempt evidence must match a journaled exit' USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT job_id, attempt_id, storage_key, sha256, redaction_state
      INTO e
      FROM morningstar.evidence_items
     WHERE id = NEW.evidence_item_id;
    IF NOT FOUND
       OR e.job_id IS DISTINCT FROM NEW.job_id
       OR e.attempt_id IS DISTINCT FROM NEW.attempt_id
       OR e.storage_key <> NEW.storage_key
       OR e.sha256 <> NEW.payload_sha256
       OR e.redaction_state <> 'redacted' THEN
        RAISE EXCEPTION 'container attempt evidence does not match its evidence_items row' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER container_attempt_journals_guard BEFORE INSERT OR UPDATE OR DELETE ON morningstar.container_attempt_journals FOR EACH ROW EXECUTE FUNCTION morningstar.container_attempt_journals_guard();
CREATE TRIGGER container_attempt_journals_no_truncate BEFORE TRUNCATE ON morningstar.container_attempt_journals FOR EACH STATEMENT EXECUTE FUNCTION morningstar.forbid_truncate();
CREATE TRIGGER container_attempt_evidence_guard BEFORE INSERT OR UPDATE OR DELETE ON morningstar.container_attempt_evidence FOR EACH ROW EXECUTE FUNCTION morningstar.container_attempt_evidence_guard();
CREATE TRIGGER container_attempt_evidence_no_truncate BEFORE TRUNCATE ON morningstar.container_attempt_evidence FOR EACH STATEMENT EXECUTE FUNCTION morningstar.forbid_truncate();

-- Runs after the 00020 guard has acquired the parent and attempt locks.
-- +goose StatementBegin
CREATE FUNCTION morningstar.job_attempt_authorities_journal_binding() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF NEW.instance_ref IS NOT NULL AND EXISTS (
        SELECT 1 FROM morningstar.container_attempt_journals j
         WHERE j.attempt_id = NEW.attempt_id AND j.instance_ref IS DISTINCT FROM NEW.instance_ref
    ) THEN
        RAISE EXCEPTION 'attempt authority conflicts with container journal instance' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER job_attempt_authorities_journal_binding BEFORE UPDATE OF instance_ref ON morningstar.job_attempt_authorities
FOR EACH ROW EXECUTE FUNCTION morningstar.job_attempt_authorities_journal_binding();

REVOKE ALL ON TABLE morningstar.container_attempt_journals FROM PUBLIC;
REVOKE ALL ON TABLE morningstar.container_attempt_evidence FROM PUBLIC;
REVOKE ALL ON FUNCTION morningstar.container_attempt_journals_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION morningstar.container_attempt_evidence_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION morningstar.job_attempt_authorities_journal_binding() FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON morningstar.container_attempt_journals TO ms_worker;
GRANT SELECT, INSERT ON morningstar.container_attempt_evidence TO ms_worker;
GRANT SELECT ON morningstar.container_attempt_evidence TO ms_retention;
