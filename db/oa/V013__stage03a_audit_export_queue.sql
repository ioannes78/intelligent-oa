-- NOT-RUN. Apply only as the dedicated V001–V012 migration owner in an authorized OA database.
-- Unwired PM-55 queue candidate: one append-only row is both QUEUED job and
-- idempotency receipt. No worker transition, Outbox, job query or runtime grant.
-- The trusted application must recheck the current session, exact person/account/
-- appointment/company pairing, policy epochs, independent read/export decisions
-- and approval. It must fence the idempotency key through commit, reauthorize
-- replay and visibility, and append critical audit in the same transaction as
-- the insert. Neither the receipt nor any UUID in it proves current authority.
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $preflight$
DECLARE
    owner_oid CONSTANT oid := current_user::regrole::oid;
    rel regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', owner_oid, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) OR EXISTS (
        -- No other ordinary role may inherit or assume the migration owner,
        -- regardless of its name or membership options. Superusers already
        -- have administrative powers and are outside this boundary.
        SELECT FROM pg_roles AS r WHERE r.oid <> owner_oid AND NOT r.rolsuper
          AND pg_has_role(r.oid, owner_oid, 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'V013 requires a direct, dedicated non-superuser, non-BYPASSRLS migration owner without runtime membership in it';
    END IF;
    IF (SELECT count(*) FROM pg_namespace WHERE nspname IN ('ops', 'iam') AND nspowner = owner_oid) <> 2
       OR NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = 'iam.current_tenant()'::regprocedure AND proowner = owner_oid
          AND prorettype = 'uuid'::regtype AND NOT prosecdef AND provolatile = 's'
          AND proconfig = ARRAY['search_path=pg_catalog']
    ) THEN
        RAISE EXCEPTION 'V013 requires the existing owner-controlled schemas and tenant binding';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.account', 'iam.appointment', 'iam.person', 'iam.company']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = owner_oid AND relkind = 'r'
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V013 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
END $preflight$;

CREATE TABLE ops.audit_export_job (
    tenant_id uuid NOT NULL,
    requested_account_id uuid NOT NULL,
    requested_appointment_id uuid NOT NULL,
    command_key varchar(64) COLLATE pg_catalog."C" NOT NULL,
    id uuid NOT NULL,
    requested_person_id uuid NOT NULL,
    requested_session_id uuid NOT NULL,
    company_id uuid NOT NULL,
    context_version bigint NOT NULL,
    account_epoch bigint NOT NULL,
    tenant_epoch bigint NOT NULL,
    window_from timestamptz NOT NULL,
    window_to timestamptz NOT NULL,
    approval_ref uuid NOT NULL,
    approval_version uuid NOT NULL,
    approver_person_id uuid NOT NULL,
    read_version uuid NOT NULL,
    export_version uuid NOT NULL,
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status varchar(6) COLLATE pg_catalog."C" NOT NULL DEFAULT 'QUEUED',
    CONSTRAINT audit_export_job_pkey PRIMARY KEY (tenant_id, id),
    CONSTRAINT audit_export_job_command_key UNIQUE (tenant_id, requested_account_id, requested_appointment_id, command_key),
    -- V001 only has unique (tenant_id, id) for these identities, not unique
    -- account/person or appointment/person/company linkages. These four FKs
    -- cannot establish that the referenced rows form an authorized selection.
    CONSTRAINT audit_export_job_account_fk
        FOREIGN KEY (tenant_id, requested_account_id) REFERENCES iam.account (tenant_id, id),
    CONSTRAINT audit_export_job_appointment_fk
        FOREIGN KEY (tenant_id, requested_appointment_id) REFERENCES iam.appointment (tenant_id, id),
    CONSTRAINT audit_export_job_person_fk
        FOREIGN KEY (tenant_id, requested_person_id) REFERENCES iam.person (tenant_id, id),
    CONSTRAINT audit_export_job_company_fk
        FOREIGN KEY (tenant_id, company_id) REFERENCES iam.company (tenant_id, id),
    CONSTRAINT audit_export_job_key_format CHECK (command_key ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    CONSTRAINT audit_export_job_nonnil CHECK (
        '00000000-0000-0000-0000-000000000000'::uuid NOT IN (
            tenant_id, requested_account_id, requested_appointment_id, id, requested_person_id,
            requested_session_id, company_id, approval_ref, approval_version, approver_person_id,
            read_version, export_version
        )
    ),
    CONSTRAINT audit_export_job_distinct_people CHECK (requested_person_id <> approver_person_id),
    CONSTRAINT audit_export_job_versions CHECK (context_version > 0 AND account_epoch >= 0 AND tenant_epoch >= 0),
    -- Half-open [from,to) in the fixed projection; use numeric epoch seconds
    -- for exact microseconds and a time-zone-independent 31 elapsed days.
    CONSTRAINT audit_export_job_window CHECK (CASE
        WHEN isfinite(window_from) AND isfinite(window_to) AND window_from < window_to
             AND window_from >= timestamptz '0001-01-01 00:00:00+00'
             AND window_to <= timestamptz '9999-12-31 23:59:59.999999+00'
        THEN EXTRACT(EPOCH FROM window_to) - EXTRACT(EPOCH FROM window_from) <= 2678400
        ELSE false
    END),
    CONSTRAINT audit_export_job_queued_at_finite CHECK (isfinite(queued_at)),
    CONSTRAINT audit_export_job_status CHECK (status = 'QUEUED')
);

CREATE FUNCTION ops.protect_audit_export_job() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $protect$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'audit_export_job_immutable',
        MESSAGE = 'Audit export jobs and their receipts cannot be updated, deleted, or truncated';
END $protect$;

REVOKE ALL ON TABLE ops.audit_export_job FROM PUBLIC, oa_runtime;
REVOKE ALL ON FUNCTION ops.protect_audit_export_job() FROM PUBLIC, oa_runtime;

-- Fail closed on other grants from global or schema-specific customized defaults.
-- Do not alter defaults or grant privileges to an existing role.
DO $acl$
DECLARE
    rel CONSTANT regclass := 'ops.audit_export_job'::regclass;
    protector CONSTANT regprocedure := 'ops.protect_audit_export_job()'::regprocedure;
BEGIN
    IF EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = rel AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = rel AND acl.grantee <> current_user::regrole::oid
    ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
      OR NOT has_table_privilege(current_user, rel, 'SELECT')
      OR NOT has_table_privilege(current_user, rel, 'INSERT')
      OR NOT has_table_privilege(current_user, rel, 'TRIGGER') THEN
        RAISE EXCEPTION 'V013 requires an owner-only audit export table and column ACL';
    END IF;
    IF EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = protector AND acl.grantee <> p.proowner
    ) OR has_function_privilege('oa_runtime', protector, 'EXECUTE')
      OR NOT has_function_privilege(current_user, protector, 'EXECUTE') THEN
        RAISE EXCEPTION 'V013 requires an owner-only audit export protection function ACL';
    END IF;
END $acl$;

-- The caller-settable oa.tenant_id GUC is a tenant consistency guard, NOT
-- authentication or authorization. No non-owner policy is installed.
ALTER TABLE ops.audit_export_job ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.audit_export_job FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_select ON ops.audit_export_job FOR SELECT TO CURRENT_USER
    USING (tenant_id = iam.current_tenant());
CREATE POLICY tenant_owner_insert ON ops.audit_export_job FOR INSERT TO CURRENT_USER
    WITH CHECK (tenant_id = iam.current_tenant());

-- Statement scope also rejects zero-row mutation and upsert UPDATE paths.
-- This guards normal DML, not privileged DDL (the owner can change the schema).
CREATE TRIGGER audit_export_job_protect BEFORE UPDATE OR DELETE OR TRUNCATE ON ops.audit_export_job
    FOR EACH STATEMENT EXECUTE FUNCTION ops.protect_audit_export_job();
ALTER TABLE ops.audit_export_job ENABLE ALWAYS TRIGGER audit_export_job_protect;

COMMENT ON TABLE ops.audit_export_job IS
    'Unwired owner-only PM-55 QUEUED job and idempotency receipt. Fixed grant-execution-v1 metadata (id, action, outcome, occurredAt), current company, half-open window. Stores no audit rows, approval body or export artifact.';
COMMENT ON COLUMN ops.audit_export_job.approval_version IS
    'Opaque independent approval version for command equality, not evidence of approval. Verify exact approval and eligibility with the independent authority.';
COMMENT ON COLUMN ops.audit_export_job.approver_person_id IS
    'Opaque claimed person from the trusted approval lookup. Inequality with requester is structural, not proof of approval or approver eligibility.';
COMMIT;
