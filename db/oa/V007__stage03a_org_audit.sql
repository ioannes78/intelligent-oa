-- NOT-RUN. Apply as the dedicated V001/V002 migration owner only.
-- PM-04/05 metadata only: no authorization, read/export API or independent anchor.
BEGIN;
SET LOCAL search_path = pg_catalog;

DO $$
DECLARE rel regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'V007 requires a direct, non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'ops' AND nspowner = current_user::regrole) THEN
        RAISE EXCEPTION 'V007 requires ownership of schema ops';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.account', 'iam.appointment', 'ops.audit_record']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V007 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = 'ops.audit_record'::regclass AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = 'ops.audit_record'::regclass AND acl.grantee <> current_user::regrole::oid
    ) OR has_any_column_privilege('oa_runtime', 'ops.audit_record', 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', 'ops.audit_record', 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
        RAISE EXCEPTION 'V007 requires the existing audit table to retain its owner-only ACL';
    END IF;
END $$;

CREATE FUNCTION ops.append_org_audit(
    p_id uuid, p_actor_id uuid, p_assignment_id uuid, p_action text,
    p_resource_id uuid, p_result_version bigint, p_policy_version bigint,
    p_outcome text, p_reason text, p_trace_id text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog
SET row_security = on
AS $$
DECLARE
    tenant uuid;
    stream CONSTANT text := 'organization-v1';
    prior bytea;
    serial bigint;
    happened timestamptz;
    refs jsonb;
    record_bytes bytea;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION USING ERRCODE = '25000', MESSAGE = 'Organization audit requires READ COMMITTED';
    END IF;
    tenant := iam.current_tenant();
    IF tenant IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Organization audit requires the bound tenant';
    END IF;

    -- The trusted server supplies the trace UUID; only its canonical lowercase
    -- representation and the action/decision metadata are accepted here.
    IF p_id IS NULL OR p_actor_id IS NULL OR p_assignment_id IS NULL
       OR p_policy_version IS NULL OR p_policy_version < 0
       OR p_action IS NULL OR p_action COLLATE pg_catalog."C" NOT IN (
           'org.create', 'org.update', 'org.deactivate', 'person.create',
           'account.update', 'appointment.create', 'appointment.end'
       )
       OR p_outcome IS NULL OR p_outcome COLLATE pg_catalog."C" NOT IN ('ALLOW', 'DENY')
       OR p_reason IS NULL
       OR p_trace_id IS NULL OR length(p_trace_id) <> 36
       OR p_trace_id COLLATE pg_catalog."C" !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Invalid organization audit metadata';
    END IF;
    IF p_outcome COLLATE pg_catalog."C" = 'ALLOW' THEN
        IF p_reason COLLATE pg_catalog."C" <> 'AUTHORIZED' OR p_resource_id IS NULL
           OR p_result_version IS NULL OR p_result_version < 0 THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Invalid organization audit allow metadata';
        END IF;
        refs := jsonb_build_object('resourceId', p_resource_id, 'rowVersion', p_result_version);
    ELSE
        IF p_reason COLLATE pg_catalog."C" NOT IN ('ACCESS_DENIED', 'IDEMPOTENCY_CONFLICT', 'INVALID_REQUEST',
                                        'POLICY_CONFLICT', 'VALIDATION_FAILED', 'VERSION_CONFLICT')
           OR p_resource_id IS NOT NULL OR p_result_version IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Invalid organization audit deny metadata';
        END IF;
        refs := '{}'::jsonb;
    END IF;

    -- Historical membership only: the completed write may have disabled the
    -- account or ended the appointment, or the appointment may have expired.
    IF NOT EXISTS (
        SELECT FROM iam.account AS a
        JOIN iam.appointment AS x ON (x.tenant_id, x.person_id) = (a.tenant_id, a.person_id)
        WHERE a.tenant_id = tenant AND a.id = p_actor_id AND x.id = p_assignment_id
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Invalid organization audit actor or appointment';
    END IF;

    -- Hold the tenant/stream lock through commit. Keep the tail query separate
    -- from the lock call so VOLATILE gets a fresh READ COMMITTED snapshot after
    -- waiting for a previous appender to commit or roll back.
    PERFORM pg_advisory_xact_lock(hashtextextended(tenant::text || ':' || stream, 0));
    SELECT a.seq + 1, a.record_hash INTO serial, prior
    FROM ops.audit_record AS a
    WHERE a.tenant_id = tenant AND a.stream_key = stream
    ORDER BY a.seq DESC LIMIT 1;
    serial := coalesce(serial, 1);
    prior := coalesce(prior, decode(repeat('00', 32), 'hex'));
    happened := clock_timestamp();

    -- Use V002's OA-AUDIT-V1 field order, JSON rendering, UTF-8 and UTC timestamp.
    record_bytes := convert_to(jsonb_build_array('OA-AUDIT-V1', tenant, stream, serial, encode(prior, 'hex'),
        p_id, p_actor_id, p_assignment_id, 'HUMAN', p_action, refs, p_policy_version, p_outcome, p_reason, p_trace_id,
        to_char(happened AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text, 'UTF8');
    INSERT INTO ops.audit_record (tenant_id, id, actor_type, actor_id, assignment_id, action_code, resource_ref,
                                  policy_version, outcome, reason_code, trace_id, occurred_at, stream_key, seq,
                                  prev_hash, record_hash, created_at, created_by, created_actor_type)
    VALUES (tenant, p_id, 'HUMAN', p_actor_id, p_assignment_id, p_action, refs, p_policy_version, p_outcome, p_reason,
            p_trace_id, happened, stream, serial, prior, sha256(record_bytes), happened, p_actor_id, 'HUMAN');
END $$;

REVOKE ALL ON FUNCTION ops.append_org_audit(uuid, uuid, uuid, text, uuid, bigint, bigint, text, text, text)
    FROM PUBLIC, oa_runtime;
-- Fail closed if customized defaults would grant EXECUTE to other roles.
DO $$
DECLARE f CONSTANT regprocedure := 'ops.append_org_audit(uuid,uuid,uuid,text,uuid,bigint,bigint,text,text,text)'::regprocedure;
BEGIN
    IF EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = f AND acl.grantee <> p.proowner
    ) OR has_function_privilege('oa_runtime', f, 'EXECUTE') THEN
        RAISE EXCEPTION 'V007 requires an owner-only organization audit function ACL';
    END IF;
END $$;
COMMIT;
