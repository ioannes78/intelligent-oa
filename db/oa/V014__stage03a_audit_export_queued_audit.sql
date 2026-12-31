-- NOT-RUN. Apply only as the direct, dedicated V001–V013 migration owner.
-- TX-15 / PM-55 critical success evidence for a new QUEUED export only.
-- Upstream must stabilize the selected human session, exact scope and independent
-- read/export decisions, approval and queue key. On the same tenant-bound READ
-- COMMITTED JDBC connection: INSERT the queue row with its trusted numeric export
-- policy revision, then call this append; require one row from each or roll back
-- the whole transaction. A replay is not a new append. This function confirms
-- matching facts, not complete authorization or when/in which transaction the
-- queue row was inserted. The tenant GUC is a consistency guard, not identity.
-- No runtime grant, route, worker, V012 projection change or independent anchor.
BEGIN ISOLATION LEVEL READ COMMITTED;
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
        SELECT FROM pg_roles AS r WHERE r.oid <> owner_oid AND NOT r.rolsuper
          AND pg_has_role(r.oid, owner_oid, 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'V014 requires a direct, dedicated non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF (SELECT count(*) FROM pg_namespace WHERE nspname IN ('ops', 'iam') AND nspowner = owner_oid) <> 2
       OR NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = 'iam.current_tenant()'::regprocedure AND proowner = owner_oid
          AND prorettype = 'uuid'::regtype AND NOT prosecdef AND provolatile = 's'
          AND proconfig = ARRAY['search_path=pg_catalog']
    ) THEN
        RAISE EXCEPTION 'V014 requires the existing owner-controlled schemas and tenant binding';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant', 'iam.org_write_guard', 'iam.account', 'iam.appointment',
        'iam.person', 'iam.company', 'ops.audit_export_job', 'ops.audit_record']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = owner_oid AND relkind = 'r'
              AND relpersistence = 'p' AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V014 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
    FOREACH rel IN ARRAY ARRAY['ops.audit_export_job', 'ops.audit_record', 'iam.org_write_guard']::regclass[] LOOP
        IF EXISTS (
            SELECT FROM pg_class AS c
            CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
            WHERE c.oid = rel AND acl.grantee <> c.relowner
        ) OR EXISTS (
            SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
            WHERE a.attrelid = rel AND acl.grantee <> owner_oid
        ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
          OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'V014 requires an existing owner-only table and column ACL on %', rel;
        END IF;
    END LOOP;
END $preflight$;

-- V013 is unwired and expected empty. The ALTER validates all physical rows,
-- not just rows visible under one tenant GUC. Existing rows fail NOT NULL;
-- stop for explicit, authorized all-tenant disposition, never invent a revision
-- from the tenant/account epoch or from zero, and do not bypass the V013 guard.
ALTER TABLE ops.audit_export_job
    ADD COLUMN export_policy_revision bigint NOT NULL,
    ADD CONSTRAINT audit_export_job_policy_revision CHECK (export_policy_revision >= 0);
COMMENT ON COLUMN ops.audit_export_job.export_policy_revision IS
    'Trusted, explicitly supplied numeric revision of the audit.export policy decision for TX-15 evidence; not the opaque export_version UUID or an authorization epoch.';

CREATE FUNCTION ops.append_audit_export_queued(p_tenant uuid, p_job uuid, p_trace_id text)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog
SET row_security = on
AS $append$
DECLARE
    stream CONSTANT text := 'audit-export-queue-v1';
    action CONSTANT text := 'audit.export';
    nil_id CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    bound_tenant uuid;
    bound_window record;
    actor_account uuid;
    actor_appointment uuid;
    actor_person uuid;
    actor_company uuid;
    policy_revision bigint;
    refs jsonb;
    serial bigint;
    prior bytea;
    happened timestamptz;
    record_bytes bytea;
    inserted bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION USING ERRCODE = '25000', MESSAGE = 'Audit export queue append requires READ COMMITTED';
    END IF;
    BEGIN
        bound_tenant := iam.current_tenant();
    EXCEPTION WHEN invalid_text_representation THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Audit export queue append requires the bound tenant';
    END;
    IF p_tenant IS NULL OR p_tenant = nil_id OR p_tenant IS DISTINCT FROM bound_tenant THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Audit export queue append requires the bound tenant';
    END IF;
    IF p_job IS NULL OR p_job = nil_id OR p_trace_id IS NULL OR length(p_trace_id) <> 36
       OR p_trace_id COLLATE pg_catalog."C" = nil_id::text
       OR p_trace_id COLLATE pg_catalog."C" !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Invalid audit export queue audit metadata';
    END IF;

    -- Follow V011's order: organization fence, tenant row, actor attribution,
    -- then audit stream. Shared row locks do not advance an epoch or
    -- replace the coordinator's stable session and authorization checks.
    PERFORM 1 FROM iam.org_write_guard AS g WHERE g.tenant_id = p_tenant FOR SHARE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', CONSTRAINT = 'org_write_guard_present',
            MESSAGE = 'Organization write fence missing or not visible';
    END IF;
    SELECT t.effective_from, t.effective_to INTO bound_window FROM iam.tenant AS t
    WHERE t.id = p_tenant AND t.state COLLATE pg_catalog."C" = 'ACTIVE' FOR SHARE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Audit export queue append requires an active tenant';
    END IF;

    SELECT j.requested_account_id, j.requested_appointment_id, j.requested_person_id, j.company_id, j.export_policy_revision
      INTO actor_account, actor_appointment, actor_person, actor_company, policy_revision
    FROM ops.audit_export_job AS j
    WHERE j.tenant_id = p_tenant AND j.id = p_job AND j.status = 'QUEUED';
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Audit export queue append requires the exact queued job';
    END IF;
    -- V013's per-ID FKs do not enforce these joint links. Hold the account link
    -- through transaction end; appointment attribution is immutable under V005.
    PERFORM 1 FROM iam.account AS a
    JOIN iam.appointment AS ap ON (ap.tenant_id, ap.person_id) = (a.tenant_id, a.person_id)
    JOIN iam.person AS pe ON (pe.tenant_id, pe.id) = (a.tenant_id, a.person_id)
    JOIN iam.company AS co ON (co.tenant_id, co.id) = (ap.tenant_id, ap.company_id)
    WHERE a.tenant_id = p_tenant AND a.id = actor_account AND ap.id = actor_appointment
      AND pe.id = actor_person AND co.id = actor_company
    FOR SHARE OF a NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Invalid audit export queue actor, appointment or company';
    END IF;

    -- Use a tenant+stream key, separately namespaced from the queue command key
    -- and other streams. Acquire without waiting; the following statement takes
    -- a fresh READ COMMITTED snapshot.
    IF NOT pg_try_advisory_xact_lock(hashtextextended(p_tenant::text || ':' || stream, 0)) THEN
        RAISE EXCEPTION USING ERRCODE = '55P03', MESSAGE = 'Audit export queue audit stream is busy';
    END IF;
    SELECT a.seq + 1, a.record_hash INTO serial, prior FROM ops.audit_record AS a
    WHERE a.tenant_id = p_tenant AND a.stream_key = stream ORDER BY a.seq DESC LIMIT 1;
    serial := coalesce(serial, 1);
    prior := coalesce(prior, decode(repeat('00', 32), 'hex'));
    happened := clock_timestamp();
    IF happened < bound_window.effective_from OR
       (bound_window.effective_to IS NOT NULL AND happened >= bound_window.effective_to) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Audit export queue append requires an effective tenant';
    END IF;

    -- V002/V011 OA-AUDIT-V1: ordered PostgreSQL JSON, UTF-8, UTC microseconds.
    -- SHA-256 links records for consistency only; there is no independent checkpoint.
    refs := jsonb_build_object('jobId', p_job, 'companyId', actor_company);
    record_bytes := convert_to(jsonb_build_array('OA-AUDIT-V1', p_tenant, stream, serial, encode(prior, 'hex'),
        p_job, actor_account, actor_appointment, 'HUMAN', action, refs, policy_revision, 'ALLOW', 'AUTHORIZED',
        p_trace_id, to_char(happened AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text, 'UTF8');
    INSERT INTO ops.audit_record (tenant_id, id, actor_type, actor_id, assignment_id, action_code, resource_ref,
                                  policy_version, outcome, reason_code, trace_id, occurred_at, stream_key, seq,
                                  prev_hash, record_hash, created_at, created_by, created_actor_type)
    VALUES (p_tenant, p_job, 'HUMAN', actor_account, actor_appointment, action, refs, policy_revision,
            'ALLOW', 'AUTHORIZED', p_trace_id, happened, stream, serial, prior, sha256(record_bytes), happened,
            actor_account, 'HUMAN');
    -- The existing (tenant_id, id) PK rejects a duplicate job ID; no upsert.
    GET DIAGNOSTICS inserted = ROW_COUNT;
    IF inserted <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Audit export queue audit append not confirmed';
    END IF;
    RETURN 1;
END $append$;

REVOKE ALL ON FUNCTION ops.append_audit_export_queued(uuid, uuid, text) FROM PUBLIC, oa_runtime;
-- Fail closed on grants from customized default ACLs, without changing them.
DO $acl$
DECLARE
    f CONSTANT regprocedure := 'ops.append_audit_export_queued(uuid,uuid,text)'::regprocedure;
BEGIN
    IF EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = f AND acl.grantee <> p.proowner
    ) OR has_function_privilege('oa_runtime', f, 'EXECUTE')
      OR NOT has_function_privilege(current_user, f, 'EXECUTE') THEN
        RAISE EXCEPTION 'V014 requires an owner-only audit export queue append function ACL';
    END IF;
END $acl$;
COMMIT;
