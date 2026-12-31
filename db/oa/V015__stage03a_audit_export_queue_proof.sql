-- NOT-RUN. Apply only as the direct, dedicated V001–V014 migration owner.
-- Exact PM-55 queue/audit existence in the caller's statement snapshot only.
-- An execution caller must use a fresh tenant-bound transaction that does not
-- write the queue or its audit rows: a snapshot cannot distinguish committed
-- rows from the caller's own writes. A match is not cryptographic authenticity,
-- authorization, or an execution attempt. No runtime access is opened.
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $preflight$
DECLARE
    owner_oid CONSTANT oid := current_user::regrole::oid;
    append_fn CONSTANT regprocedure := 'ops.append_audit_export_queued(uuid,uuid,text)'::regprocedure;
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
        RAISE EXCEPTION 'V015 requires a direct, dedicated non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF (SELECT count(*) FROM pg_namespace WHERE nspname IN ('ops', 'iam') AND nspowner = owner_oid) <> 2
       OR NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = 'iam.current_tenant()'::regprocedure AND proowner = owner_oid
          AND prorettype = 'uuid'::regtype AND NOT prosecdef AND provolatile = 's'
          AND proconfig = ARRAY['search_path=pg_catalog']
    ) THEN
        RAISE EXCEPTION 'V015 requires the existing owner-controlled schemas and tenant binding';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = append_fn AND proowner = owner_oid AND NOT prosecdef
          AND provolatile = 'v' AND prorettype = 'integer'::regtype
          AND proconfig = ARRAY['search_path=pg_catalog', 'row_security=on']
    ) OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = append_fn AND acl.grantee <> p.proowner
    ) OR has_function_privilege('oa_runtime', append_fn, 'EXECUTE')
      OR NOT has_function_privilege(current_user, append_fn, 'EXECUTE') THEN
        RAISE EXCEPTION 'V015 requires the existing owner-only V014 append function';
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
            RAISE EXCEPTION 'V015 requires an owner-only table and column ACL and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
END $preflight$;

CREATE FUNCTION ops.has_audit_export_queue_proof(p_tenant uuid, p_job uuid)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog
SET row_security = on
AS $proof$
DECLARE
    nil_id CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    bound_tenant uuid;
BEGIN
    IF p_tenant IS NULL OR p_tenant = nil_id OR p_job IS NULL OR p_job = nil_id THEN
        RETURN false;
    END IF;
    -- Validate the caller-settable tenant GUC before planning the table read:
    -- both RLS policies invoke the UUID cast in iam.current_tenant().
    BEGIN
        bound_tenant := iam.current_tenant();
    EXCEPTION WHEN invalid_text_representation THEN
        RETURN false;
    END;
    IF p_tenant IS DISTINCT FROM bound_tenant THEN
        RETURN false;
    END IF;

    RETURN EXISTS (
        SELECT FROM ops.audit_export_job AS j
        JOIN ops.audit_record AS a ON (a.tenant_id, a.id) = (j.tenant_id, j.id)
        WHERE j.tenant_id = p_tenant AND j.id = p_job AND j.status = 'QUEUED'
          AND a.actor_type COLLATE pg_catalog."C" = 'HUMAN'
          AND a.stream_key COLLATE pg_catalog."C" = 'audit-export-queue-v1'
          AND a.action_code COLLATE pg_catalog."C" = 'audit.export'
          AND a.outcome COLLATE pg_catalog."C" = 'ALLOW'
          AND a.reason_code COLLATE pg_catalog."C" = 'AUTHORIZED'
          AND a.actor_id = j.requested_account_id AND a.assignment_id = j.requested_appointment_id
          AND a.policy_version = j.export_policy_revision
          AND a.resource_ref = jsonb_build_object('jobId', j.id, 'companyId', j.company_id)
          AND isfinite(a.occurred_at) AND a.occurred_at >= j.queued_at
    );
END $proof$;

REVOKE ALL ON FUNCTION ops.has_audit_export_queue_proof(uuid, uuid) FROM PUBLIC, oa_runtime;
-- Fail closed on any remaining grants from customized default ACLs.
DO $acl$
DECLARE
    f CONSTANT regprocedure := 'ops.has_audit_export_queue_proof(uuid,uuid)'::regprocedure;
BEGIN
    IF EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = f AND acl.grantee <> p.proowner
    ) OR has_function_privilege('oa_runtime', f, 'EXECUTE')
      OR NOT has_function_privilege(current_user, f, 'EXECUTE') THEN
        RAISE EXCEPTION 'V015 requires an owner-only audit export queue proof function ACL';
    END IF;
END $acl$;
COMMIT;
