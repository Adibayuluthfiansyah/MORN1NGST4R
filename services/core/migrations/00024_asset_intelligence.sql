-- +goose Up
-- Slice 00024 asset_intelligence (milestone M20; design slice 00008 + TD-M6-04).
-- Owner-approved forward-only migration creating the M20 asset/endpoint
-- inventory projection tables, append-only observations table, deferred foreign
-- keys to targets and evidence_items, append-only trigger, indexes, and
-- least-privilege role grants (DB-04, DB-09, DB-21, D-76).

CREATE TABLE morningstar.assets (
    id uuid NOT NULL,
    program_id uuid NOT NULL,
    kind text NOT NULL,
    canonical_value text NOT NULL,
    scope_decision text NOT NULL DEFAULT 'unevaluated',
    scope_version_id uuid,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    first_origin text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT assets_pkey PRIMARY KEY (id),
    CONSTRAINT assets_fk_program_id FOREIGN KEY (program_id) REFERENCES morningstar.programs (id) ON DELETE RESTRICT,
    CONSTRAINT assets_fk_scope_version_id FOREIGN KEY (scope_version_id) REFERENCES morningstar.scope_versions (id) ON DELETE RESTRICT,
    CONSTRAINT assets_fk_program_id_scope_version_id FOREIGN KEY (program_id, scope_version_id) REFERENCES morningstar.scope_versions (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT assets_ck_c1 CHECK (kind IN ('domain', 'ip')),
    CONSTRAINT assets_ck_c2 CHECK (scope_decision IN ('unevaluated', 'in_scope', 'out_of_scope', 'ambiguous')),
    CONSTRAINT assets_ck_c3 CHECK ((scope_decision = 'unevaluated') = (scope_version_id IS NULL)),
    CONSTRAINT assets_ck_c4 CHECK (first_origin IN ('observed', 'ai_inferred', 'human_entered')),
    CONSTRAINT assets_uq_c5 UNIQUE (program_id, kind, canonical_value),
    CONSTRAINT assets_uq_c6 UNIQUE (program_id, id)
);

CREATE INDEX assets_program_idx ON morningstar.assets (program_id, kind, canonical_value);
CREATE INDEX assets_scope_idx ON morningstar.assets (program_id, scope_decision);

CREATE TABLE morningstar.services (
    id uuid NOT NULL,
    program_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    transport text NOT NULL,
    port integer NOT NULL,
    service_label text,
    is_http boolean NOT NULL DEFAULT false,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    CONSTRAINT services_pkey PRIMARY KEY (id),
    CONSTRAINT services_fk_program_id FOREIGN KEY (program_id) REFERENCES morningstar.programs (id) ON DELETE RESTRICT,
    CONSTRAINT services_fk_asset_id FOREIGN KEY (asset_id) REFERENCES morningstar.assets (id) ON DELETE RESTRICT,
    CONSTRAINT services_fk_program_id_asset_id FOREIGN KEY (program_id, asset_id) REFERENCES morningstar.assets (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT services_ck_c1 CHECK (transport IN ('tcp', 'udp')),
    CONSTRAINT services_ck_c2 CHECK (port BETWEEN 1 AND 65535),
    CONSTRAINT services_uq_c3 UNIQUE (asset_id, transport, port),
    CONSTRAINT services_uq_c4 UNIQUE (program_id, id)
);

CREATE INDEX services_asset_idx ON morningstar.services (asset_id);

CREATE TABLE morningstar.endpoints (
    id uuid NOT NULL,
    program_id uuid NOT NULL,
    service_id uuid NOT NULL,
    method text NOT NULL DEFAULT 'GET',
    path_canonical text NOT NULL,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    CONSTRAINT endpoints_pkey PRIMARY KEY (id),
    CONSTRAINT endpoints_fk_program_id FOREIGN KEY (program_id) REFERENCES morningstar.programs (id) ON DELETE RESTRICT,
    CONSTRAINT endpoints_fk_service_id FOREIGN KEY (service_id) REFERENCES morningstar.services (id) ON DELETE RESTRICT,
    CONSTRAINT endpoints_fk_program_id_service_id FOREIGN KEY (program_id, service_id) REFERENCES morningstar.services (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT endpoints_ck_c1 CHECK (length(path_canonical) <= 2048),
    CONSTRAINT endpoints_uq_c2 UNIQUE (service_id, method, path_canonical),
    CONSTRAINT endpoints_uq_c3 UNIQUE (program_id, id)
);

CREATE INDEX endpoints_service_idx ON morningstar.endpoints (service_id, path_canonical);

CREATE TABLE morningstar.endpoint_parameters (
    id uuid NOT NULL,
    program_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    name text NOT NULL,
    location text NOT NULL,
    first_seen_at timestamptz NOT NULL,
    CONSTRAINT endpoint_parameters_pkey PRIMARY KEY (id),
    CONSTRAINT endpoint_parameters_fk_program_id FOREIGN KEY (program_id) REFERENCES morningstar.programs (id) ON DELETE RESTRICT,
    CONSTRAINT endpoint_parameters_fk_endpoint_id FOREIGN KEY (endpoint_id) REFERENCES morningstar.endpoints (id) ON DELETE RESTRICT,
    CONSTRAINT endpoint_parameters_fk_program_id_endpoint_id FOREIGN KEY (program_id, endpoint_id) REFERENCES morningstar.endpoints (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT endpoint_parameters_ck_c1 CHECK (location IN ('query', 'body', 'header', 'cookie', 'path')),
    CONSTRAINT endpoint_parameters_ck_c2 CHECK (length(name) <= 256),
    CONSTRAINT endpoint_parameters_uq_c3 UNIQUE (endpoint_id, location, name)
);

CREATE TABLE morningstar.asset_relationships (
    id uuid NOT NULL,
    program_id uuid NOT NULL,
    from_asset_id uuid NOT NULL,
    to_asset_id uuid NOT NULL,
    relation text NOT NULL,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    CONSTRAINT asset_relationships_pkey PRIMARY KEY (id),
    CONSTRAINT asset_relationships_fk_program_id FOREIGN KEY (program_id) REFERENCES morningstar.programs (id) ON DELETE RESTRICT,
    CONSTRAINT asset_relationships_fk_from_asset_id FOREIGN KEY (from_asset_id) REFERENCES morningstar.assets (id) ON DELETE RESTRICT,
    CONSTRAINT asset_relationships_fk_to_asset_id FOREIGN KEY (to_asset_id) REFERENCES morningstar.assets (id) ON DELETE RESTRICT,
    CONSTRAINT asset_relationships_fk_program_id_from_asset_id FOREIGN KEY (program_id, from_asset_id) REFERENCES morningstar.assets (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT asset_relationships_fk_program_id_to_asset_id FOREIGN KEY (program_id, to_asset_id) REFERENCES morningstar.assets (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT asset_relationships_ck_c1 CHECK (relation IN ('resolves_to', 'cname_of', 'subdomain_of', 'hosts', 'redirects_to')),
    CONSTRAINT asset_relationships_ck_c2 CHECK (from_asset_id <> to_asset_id),
    CONSTRAINT asset_relationships_uq_c3 UNIQUE (from_asset_id, to_asset_id, relation),
    CONSTRAINT asset_relationships_uq_c4 UNIQUE (program_id, id)
);

CREATE INDEX asset_relationships_to_idx ON morningstar.asset_relationships (to_asset_id);

CREATE TABLE morningstar.observations (
    id uuid NOT NULL,
    program_id uuid NOT NULL,
    subject_type text NOT NULL,
    asset_id uuid,
    service_id uuid,
    endpoint_id uuid,
    relationship_id uuid,
    observation_kind text NOT NULL,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    origin text NOT NULL,
    tool_key text,
    job_id uuid,
    attempt_id uuid,
    evidence_id uuid,
    scope_version_id uuid,
    observed_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT observations_pkey PRIMARY KEY (id),
    CONSTRAINT observations_fk_program_id FOREIGN KEY (program_id) REFERENCES morningstar.programs (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_asset_id FOREIGN KEY (asset_id) REFERENCES morningstar.assets (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_service_id FOREIGN KEY (service_id) REFERENCES morningstar.services (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_endpoint_id FOREIGN KEY (endpoint_id) REFERENCES morningstar.endpoints (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_relationship_id FOREIGN KEY (relationship_id) REFERENCES morningstar.asset_relationships (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_job_id FOREIGN KEY (job_id) REFERENCES morningstar.jobs (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_attempt_id FOREIGN KEY (attempt_id) REFERENCES morningstar.job_attempts (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_evidence_id FOREIGN KEY (evidence_id) REFERENCES morningstar.evidence_items (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_scope_version_id FOREIGN KEY (scope_version_id) REFERENCES morningstar.scope_versions (id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_program_id_asset_id FOREIGN KEY (program_id, asset_id) REFERENCES morningstar.assets (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_program_id_service_id FOREIGN KEY (program_id, service_id) REFERENCES morningstar.services (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_program_id_endpoint_id FOREIGN KEY (program_id, endpoint_id) REFERENCES morningstar.endpoints (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT observations_fk_program_id_relationship_id FOREIGN KEY (program_id, relationship_id) REFERENCES morningstar.asset_relationships (program_id, id) ON DELETE RESTRICT,
    CONSTRAINT observations_ck_c1 CHECK (subject_type IN ('asset', 'service', 'endpoint', 'relationship')),
    CONSTRAINT observations_ck_c2 CHECK (origin IN ('observed', 'ai_inferred', 'human_entered')),
    CONSTRAINT observations_ck_c3 CHECK (num_nonnulls(asset_id, service_id, endpoint_id, relationship_id) = 1),
    CONSTRAINT observations_ck_c4 CHECK (octet_length(payload::text) <= 16384),
    CONSTRAINT observations_ck_c5 CHECK (origin <> 'observed' OR job_id IS NOT NULL)
);

CREATE UNIQUE INDEX observations_uq_c9
    ON morningstar.observations (attempt_id, subject_type, observation_kind, md5(payload::text), coalesce(asset_id, service_id, endpoint_id, relationship_id));

CREATE INDEX observations_subject_idx ON morningstar.observations (asset_id, observed_at DESC) WHERE asset_id IS NOT NULL;
CREATE INDEX observations_job_idx ON morningstar.observations (job_id);

-- Observations are strictly append-only (D-76): UPDATE, DELETE, and TRUNCATE are refused.
CREATE TRIGGER observations_append_only_ud
    BEFORE UPDATE OR DELETE ON morningstar.observations
    FOR EACH ROW EXECUTE FUNCTION morningstar.audit_events_guard();

CREATE TRIGGER observations_append_only_trunc
    BEFORE TRUNCATE ON morningstar.observations
    FOR EACH STATEMENT EXECUTE FUNCTION morningstar.audit_events_guard();

-- Deferred foreign keys from targets.promoted_from_asset_id to assets (DB-21).
ALTER TABLE morningstar.targets
    ADD CONSTRAINT targets_fk_promoted_from_asset_id
        FOREIGN KEY (promoted_from_asset_id) REFERENCES morningstar.assets (id) ON DELETE RESTRICT,
    ADD CONSTRAINT targets_fk_program_id_promoted_from_asset_id
        FOREIGN KEY (program_id, promoted_from_asset_id) REFERENCES morningstar.assets (program_id, id) ON DELETE RESTRICT;

-- Least-privilege role grants (DB-04, migration-plan.md).
-- ms_api: reads inventory, records human-entered observations, updates promotion scope_decision.
GRANT SELECT, INSERT ON morningstar.assets TO ms_api;
GRANT UPDATE (scope_decision, scope_version_id, last_seen_at) ON morningstar.assets TO ms_api;
GRANT SELECT, INSERT ON morningstar.services TO ms_api;
GRANT UPDATE (service_label, is_http, last_seen_at) ON morningstar.services TO ms_api;
GRANT SELECT, INSERT ON morningstar.endpoints TO ms_api;
GRANT UPDATE (last_seen_at) ON morningstar.endpoints TO ms_api;
GRANT SELECT, INSERT ON morningstar.endpoint_parameters TO ms_api;
GRANT SELECT, INSERT ON morningstar.asset_relationships TO ms_api;
GRANT UPDATE (last_seen_at) ON morningstar.asset_relationships TO ms_api;
GRANT SELECT, INSERT ON morningstar.observations TO ms_api;

-- ms_worker: ingests observations and updates projection columns (no DELETE, no UPDATE on observations).
GRANT SELECT, INSERT ON morningstar.assets TO ms_worker;
GRANT UPDATE (scope_decision, scope_version_id, last_seen_at) ON morningstar.assets TO ms_worker;
GRANT SELECT, INSERT ON morningstar.services TO ms_worker;
GRANT UPDATE (service_label, is_http, last_seen_at) ON morningstar.services TO ms_worker;
GRANT SELECT, INSERT ON morningstar.endpoints TO ms_worker;
GRANT UPDATE (last_seen_at) ON morningstar.endpoints TO ms_worker;
GRANT SELECT, INSERT ON morningstar.endpoint_parameters TO ms_worker;
GRANT SELECT, INSERT ON morningstar.asset_relationships TO ms_worker;
GRANT UPDATE (last_seen_at) ON morningstar.asset_relationships TO ms_worker;
GRANT SELECT, INSERT ON morningstar.observations TO ms_worker;
