-- NOT-RUN. Apply only as the direct, dedicated V001–V015 migration owner.
-- Unwired PM-55 attempt only. No issuance function/route, artifact, claim,
-- credential or runtime grant. Insertion is reserved for separate owner governance.
-- Call in the same fresh, tenant-bound READ COMMITTED transaction as the trusted
-- rechecks, without writing queue/audit evidence or issuing the attempt in it.
-- A READ COMMITTED snapshot does not distinguish prior commits from own writes.
-- The caller-set tenant GUC, IDs, and earliest deadline are not authority; the
-- trusted caller must authenticate, authorize and lock revocable facts itself.
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $preflight$
DECLARE
    owner_oid CONSTANT oid := current_user::regrole::oid;
    proof_fn CONSTANT regprocedure := 'ops.has_audit_export_queue_proof(uuid,uuid)'::regprocedure;
    rel regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', owner_oid, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) OR EXISTS (
        SELECT FROM pg_roles AS r WHERE r.oid <> owner_oid AND NOT r.rolsuper
          AND pg_has_role(r.oid, owner_oid, 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'V016 requires a direct, dedicated non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF (SELECT count(*) FROM pg_namespace WHERE nspname IN ('ops', 'iam') AND nspowner = owner_oid) <> 2
       OR NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = 'iam.current_tenant()'::regprocedure AND proowner = owner_oid
          AND prorettype = 'uuid'::regtype AND NOT proretset AND NOT prosecdef AND provolatile = 's'
          AND proconfig = ARRAY['search_path=pg_catalog']
    ) THEN
        RAISE EXCEPTION 'V016 requires the existing owner-controlled schemas and tenant binding';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = proof_fn AND proowner = owner_oid AND NOT prosecdef
          AND NOT proretset AND provolatile = 's' AND prorettype = 'boolean'::regtype
          AND proconfig = ARRAY['search_path=pg_catalog', 'row_security=on']
    ) OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = proof_fn AND acl.grantee <> p.proowner
    ) OR has_function_privilege('oa_runtime', proof_fn, 'EXECUTE')
      OR NOT has_function_privilege(current_user, proof_fn, 'EXECUTE') THEN
        RAISE EXCEPTION 'V016 requires the existing owner-only V015 queue proof function';
    END IF;
    FOREACH rel IN ARRAY ARRAY['ops.audit_export_job', 'ops.audit_record']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = owner_oid AND relkind = 'r'
              AND relpersistence = 'p' AND relrowsecurity AND relforcerowsecurity
        ) OR EXISTS (
            SELECT FROM pg_class AS c
            CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
            WHERE c.oid = rel AND acl.grantee <> c.relowner
        ) OR EXISTS (
            SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
            WHERE a.attrelid = rel AND acl.grantee <> owner_oid
        ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
          OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
          OR NOT has_table_privilege(current_user, rel, 'SELECT') THEN
            RAISE EXCEPTION 'V016 requires owner-only table and column ACLs and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
END $preflight$;

CREATE TABLE ops.audit_export_attempt (
    tenant_id uuid NOT NULL,
    job_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    service_id uuid NOT NULL,
    authentication_revision uuid NOT NULL,
    state text COLLATE pg_catalog."C" NOT NULL,
    available_from timestamptz NOT NULL,
    available_until timestamptz NOT NULL,
    consumed_at timestamptz,
    CONSTRAINT audit_export_attempt_pkey PRIMARY KEY (tenant_id, job_id),
    CONSTRAINT audit_export_attempt_tenant_attempt_key UNIQUE (tenant_id, attempt_id),
    CONSTRAINT audit_export_attempt_job_fk
        FOREIGN KEY (tenant_id, job_id) REFERENCES ops.audit_export_job (tenant_id, id),
    CONSTRAINT audit_export_attempt_nonnil CHECK (
        '00000000-0000-0000-0000-000000000000'::uuid NOT IN (
            tenant_id, job_id, attempt_id, service_id, authentication_revision
        )
    ),
    -- Exact elapsed seconds, independent of civil time/DST and without adding
    -- an interval to a potentially extreme timestamp. Candidate maximum: 300 s.
    CONSTRAINT audit_export_attempt_window CHECK (CASE
        WHEN isfinite(available_from) AND isfinite(available_until) AND available_from < available_until
             AND available_from >= timestamptz '0001-01-01 00:00:00+00'
             AND available_until <= timestamptz '9999-12-31 23:59:59.999999+00'
        THEN EXTRACT(EPOCH FROM available_until) - EXTRACT(EPOCH FROM available_from) <= 300
        ELSE false
    END),
    CONSTRAINT audit_export_attempt_state CHECK (
        (state = 'CONSUMED' AND consumed_at IS NOT NULL AND isfinite(consumed_at)
            AND consumed_at >= available_from AND consumed_at < available_until)
        OR (state IN ('AVAILABLE', 'REVOKED') AND consumed_at IS NULL)
    )
);

CREATE FUNCTION ops.protect_audit_export_attempt() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog
SET row_security = on
AS $protect$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'audit_export_attempt_no_removal',
            MESSAGE = 'Audit export attempts cannot be deleted or truncated';
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.state COLLATE pg_catalog."C" IS DISTINCT FROM 'AVAILABLE' OR NEW.consumed_at IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'audit_export_attempt_initial_state',
                MESSAGE = 'An audit export attempt can only start AVAILABLE';
        END IF;
    ELSE
        IF (NEW.tenant_id, NEW.job_id, NEW.attempt_id, NEW.service_id, NEW.authentication_revision,
            NEW.available_from, NEW.available_until) IS DISTINCT FROM
           (OLD.tenant_id, OLD.job_id, OLD.attempt_id, OLD.service_id, OLD.authentication_revision,
            OLD.available_from, OLD.available_until) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'audit_export_attempt_immutable',
                MESSAGE = 'Audit export attempt identity and lease cannot change';
        END IF;
        IF OLD.state COLLATE pg_catalog."C" <> 'AVAILABLE' OR NEW.state IS NULL
           OR NEW.state COLLATE pg_catalog."C" NOT IN ('CONSUMED', 'REVOKED') THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'audit_export_attempt_transition',
                MESSAGE = 'Audit export attempts can only move from AVAILABLE to a terminal state';
        END IF;
    END IF;
    RETURN NEW;
END $protect$;

ALTER TABLE ops.audit_export_attempt ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.audit_export_attempt FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_select ON ops.audit_export_attempt FOR SELECT TO CURRENT_USER
    USING (tenant_id = iam.current_tenant());
CREATE POLICY tenant_owner_insert ON ops.audit_export_attempt FOR INSERT TO CURRENT_USER
    WITH CHECK (tenant_id = iam.current_tenant());
-- UPDATE policy is also required for the owner's SELECT ... FOR UPDATE.
CREATE POLICY tenant_owner_update ON ops.audit_export_attempt FOR UPDATE TO CURRENT_USER
    USING (tenant_id = iam.current_tenant()) WITH CHECK (tenant_id = iam.current_tenant());

-- DML guard, not a defense against privileged DDL or direct owner DML that
-- satisfies the transition. The owner is trusted; use the consumer for the CAS.
CREATE TRIGGER audit_export_attempt_guard BEFORE INSERT OR UPDATE ON ops.audit_export_attempt
    FOR EACH ROW EXECUTE FUNCTION ops.protect_audit_export_attempt();
CREATE TRIGGER audit_export_attempt_no_removal BEFORE DELETE OR TRUNCATE ON ops.audit_export_attempt
    FOR EACH STATEMENT EXECUTE FUNCTION ops.protect_audit_export_attempt();
ALTER TABLE ops.audit_export_attempt ENABLE ALWAYS TRIGGER audit_export_attempt_guard;
ALTER TABLE ops.audit_export_attempt ENABLE ALWAYS TRIGGER audit_export_attempt_no_removal;

CREATE FUNCTION ops.consume_audit_export_attempt(
    p_tenant uuid, p_job uuid, p_attempt uuid, p_service uuid, p_auth_revision uuid, p_deadline timestamptz
) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog
SET row_security = on
AS $consume$
DECLARE
    nil_id CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    bound_tenant uuid;
    changed bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR p_tenant IS NULL OR p_job IS NULL OR p_attempt IS NULL OR p_service IS NULL OR p_auth_revision IS NULL
       OR nil_id IN (p_tenant, p_job, p_attempt, p_service, p_auth_revision)
       OR p_deadline IS NULL OR NOT isfinite(p_deadline)
       OR p_deadline < timestamptz '0001-01-01 00:00:00+00'
       OR p_deadline > timestamptz '9999-12-31 23:59:59.999999+00' THEN
        RETURN 0;
    END IF;
    -- Parse the consistency binding before table RLS invokes the same cast.
    BEGIN
        bound_tenant := iam.current_tenant();
    EXCEPTION WHEN invalid_text_representation THEN
        RETURN 0;
    END;
    IF p_tenant IS DISTINCT FROM bound_tenant THEN
        RETURN 0;
    END IF;

    BEGIN
        PERFORM 1 FROM ops.audit_export_attempt AS a
        WHERE a.tenant_id = p_tenant AND a.job_id = p_job AND a.attempt_id = p_attempt
          AND a.service_id = p_service AND a.authentication_revision = p_auth_revision AND a.state = 'AVAILABLE'
          -- Reuse the exact V015 predicate in the attempt-lock statement's snapshot.
          AND ops.has_audit_export_queue_proof(p_tenant, p_job)
        FOR UPDATE OF a NOWAIT;
        IF NOT FOUND THEN
            RETURN 0;
        END IF;
    EXCEPTION WHEN lock_not_available THEN
        RETURN 0;
    END;

    -- Sample once inside the CAS statement, after taking the row lock. Never
    -- use transaction/statement start time or take a second sample to store.
    WITH observed AS MATERIALIZED (SELECT clock_timestamp() AS consumed_time)
    UPDATE ops.audit_export_attempt AS a
    SET state = 'CONSUMED', consumed_at = observed.consumed_time
    FROM observed
    WHERE a.tenant_id = p_tenant AND a.job_id = p_job AND a.attempt_id = p_attempt
      AND a.service_id = p_service AND a.authentication_revision = p_auth_revision AND a.state = 'AVAILABLE'
      AND observed.consumed_time >= a.available_from
      AND observed.consumed_time < least(a.available_until, p_deadline);
    GET DIAGNOSTICS changed = ROW_COUNT;
    -- The locked primary key bounds this UPDATE to one row. A successful
    -- transition remains transactional and is not completion of the export.
    RETURN changed::integer;
END $consume$;

REVOKE ALL ON TABLE ops.audit_export_attempt FROM PUBLIC, oa_runtime;
REVOKE ALL ON FUNCTION ops.protect_audit_export_attempt() FROM PUBLIC, oa_runtime;
REVOKE ALL ON FUNCTION ops.consume_audit_export_attempt(uuid, uuid, uuid, uuid, uuid, timestamptz) FROM PUBLIC, oa_runtime;

-- Fail closed on unexpected grants from global or schema-specific defaults.
-- Do not change defaults, role membership or grants on existing objects.
DO $acl$
DECLARE
    owner_oid CONSTANT oid := current_user::regrole::oid;
    rel CONSTANT regclass := 'ops.audit_export_attempt'::regclass;
    f regprocedure;
BEGIN
    IF EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = rel AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = rel AND acl.grantee <> owner_oid
    ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
      OR NOT has_table_privilege(current_user, rel, 'SELECT')
      OR NOT has_table_privilege(current_user, rel, 'INSERT')
      OR NOT has_table_privilege(current_user, rel, 'UPDATE') THEN
        RAISE EXCEPTION 'V016 requires owner-only audit export attempt table and column ACLs';
    END IF;
    FOREACH f IN ARRAY ARRAY['ops.protect_audit_export_attempt()',
        'ops.consume_audit_export_attempt(uuid,uuid,uuid,uuid,uuid,timestamptz)']::regprocedure[] LOOP
        IF EXISTS (
            SELECT FROM pg_proc AS p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
            WHERE p.oid = f AND acl.grantee <> p.proowner
        ) OR has_function_privilege('oa_runtime', f, 'EXECUTE')
          OR NOT has_function_privilege(current_user, f, 'EXECUTE') THEN
            RAISE EXCEPTION 'V016 requires owner-only audit export attempt function ACLs on %', f;
        END IF;
    END LOOP;
END $acl$;

COMMENT ON TABLE ops.audit_export_attempt IS
    'Unwired owner-only PM-55 single attempt per job; no issuance, claims, credentials, files or export completion. Service and authentication revision are opaque bindings, not proof of authority.';
COMMENT ON FUNCTION ops.consume_audit_export_attempt(uuid, uuid, uuid, uuid, uuid, timestamptz) IS
    'Consumes at most one exact AVAILABLE attempt under an unexpired lease and trusted supplied deadline. Returns the attempt transition count, not an export result.';
COMMIT;
