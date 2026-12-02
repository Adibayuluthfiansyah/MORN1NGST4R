-- +goose Up
ALTER TABLE morningstar.container_attempt_journals
    ADD COLUMN anchor_invocation_ref text,
    ADD CONSTRAINT container_attempt_journals_ck_c12 CHECK (
        anchor_invocation_ref IS NULL OR (
            anchor_invocation_ref ~ '^[0-9a-f]{32}$'
            AND anchor_invocation_ref <> '00000000000000000000000000000000'
            AND state <> 'NO_LAUNCH'
        )
    );

-- Preserve 00021 checks and its parent-first serialization. Allow one
-- write-ahead binding while the initial create intent is still pending.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION morningstar.container_attempt_journals_guard() RETURNS trigger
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
           OR NEW.anchor_invocation_ref IS NOT NULL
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
    IF NEW.anchor_invocation_ref IS DISTINCT FROM OLD.anchor_invocation_ref THEN
        IF OLD.anchor_invocation_ref IS NOT NULL OR NEW.anchor_invocation_ref IS NULL
           OR OLD.version <> 1 OR OLD.state <> 'CREATING'
           OR OLD.last_intent <> 'CREATE' OR OLD.last_dispatch <> 'IN_FLIGHT'
           OR OLD.instance_ref IS NOT NULL
           OR (to_jsonb(NEW) - ARRAY['anchor_invocation_ref', 'version', 'updated_at'])
               IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['anchor_invocation_ref', 'version', 'updated_at']) THEN
            RAISE EXCEPTION 'anchor invocation must be bound once before create dispatch' USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT COALESCE((CASE OLD.state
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
            WHEN 'STOPPING' THEN (OLD.last_intent = 'CREATE' AND OLD.instance_ref IS NOT NULL)
                OR (OLD.last_intent = 'START' AND OLD.instance_ref IS NOT NULL
                    AND OLD.anchor_invocation_ref IS NOT NULL
                    AND NEW.retry_block_reason IS NOT DISTINCT FROM 'ambiguous_start')
                OR (OLD.last_intent = 'STOP' AND OLD.instance_ref IS NOT NULL
                    AND OLD.anchor_invocation_ref IS NOT NULL
                    AND (
                        (OLD.retry_block_reason IS NULL AND NEW.retry_block_reason IS NOT DISTINCT FROM 'ambiguous_stop')
                        OR (OLD.retry_block_reason IN ('ambiguous_start', 'ambiguous_stop', 'cpu_limit')
                            AND NEW.retry_block_reason IS NOT DISTINCT FROM OLD.retry_block_reason)
                    ))
            WHEN 'REMOVED' THEN OLD.last_intent = 'REMOVE'
            WHEN 'UNKNOWN' THEN true
            ELSE false
        END
        ELSE false
    END), false) THEN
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
