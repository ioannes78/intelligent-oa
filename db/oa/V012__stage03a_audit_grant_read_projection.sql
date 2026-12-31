-- NOT-RUN. Apply only as the dedicated V011 owner. No runtime access is opened.
-- Before enablement, separately review the effective runtime ACL and trusted
-- transaction binding. The caller-settable oa.tenant_id GUC is not proof of
-- identity or authorization. Do not open this function to a role on that basis.
-- Upstream must enforce R19/audit.read, company scope and any sharing/grant
-- rules (including explicit denies) before each page. No export or write path.
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $preflight$
DECLARE
    audit_table CONSTANT regclass := 'ops.audit_record'::regclass;
    append_fn CONSTANT regprocedure := 'ops.append_grant_execution_audit(uuid,uuid,uuid,uuid,bigint,text)'::regprocedure;
    owner_oid CONSTANT oid := current_user::regrole::oid;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'V012 requires the direct V011 non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF (SELECT count(*) FROM pg_namespace WHERE nspname IN ('ops', 'iam') AND nspowner = owner_oid) <> 2
       OR NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = 'iam.current_tenant()'::regprocedure AND proowner = owner_oid
          AND prorettype = 'uuid'::regtype AND NOT prosecdef AND provolatile = 's'
          AND proconfig = ARRAY['search_path=pg_catalog']
    ) THEN
        RAISE EXCEPTION 'V012 requires the existing owner-controlled schemas and tenant binding';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = append_fn AND proowner = owner_oid AND NOT prosecdef
          AND provolatile = 'v' AND prorettype = 'integer'::regtype
          AND ARRAY['search_path=pg_catalog', 'row_security=on'] <@ proconfig
    ) OR NOT has_function_privilege(current_user, append_fn, 'EXECUTE')
      OR has_function_privilege('oa_runtime', append_fn, 'EXECUTE') OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = append_fn AND acl.grantee <> p.proowner
    ) THEN
        RAISE EXCEPTION 'V012 requires the existing owner-only V011 append function';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_class WHERE oid = audit_table AND relowner = owner_oid
          AND relkind = 'r' AND relpersistence = 'p' AND relrowsecurity AND relforcerowsecurity
    ) OR EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = audit_table AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = audit_table AND acl.grantee <> owner_oid
    ) OR has_any_column_privilege('oa_runtime', audit_table, 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', audit_table, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
        RAISE EXCEPTION 'V012 requires the existing owner-only audit table with FORCE RLS';
    END IF;
END $preflight$;

CREATE FUNCTION ops.read_grant_audit_page(
    p_tenant uuid, p_company uuid, p_from timestamptz, p_to timestamptz,
    p_after_at timestamptz, p_after_id uuid, p_limit integer
) RETURNS TABLE (tenant_id uuid, scoped_company text, id uuid, action_code text, outcome text, occurred_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog
SET row_security = on
AS $page$
DECLARE
    nil_id CONSTANT pg_catalog.uuid := '00000000-0000-0000-0000-000000000000';
    bound_tenant pg_catalog.uuid;
BEGIN
    -- V001 casts the GUC to uuid. Treat a malformed value as no valid binding.
    BEGIN
        bound_tenant := iam.current_tenant();
    EXCEPTION WHEN invalid_text_representation THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant audit read requires the bound tenant';
    END;
    IF bound_tenant IS NULL OR bound_tenant = nil_id OR p_tenant IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant audit read requires the bound tenant';
    END IF;
    IF p_tenant = nil_id THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Invalid grant audit page arguments';
    END IF;
    IF p_tenant <> bound_tenant THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant audit read requires the bound tenant';
    END IF;
    IF p_company IS NULL OR p_company = nil_id OR p_limit IS NULL OR p_limit NOT BETWEEN 2 AND 101
       OR p_from IS NULL OR p_to IS NULL OR NOT isfinite(p_from) OR NOT isfinite(p_to) OR p_from >= p_to
       OR (p_after_at IS NULL) <> (p_after_id IS NULL)
       OR (p_after_at IS NOT NULL AND (NOT isfinite(p_after_at) OR p_after_id = nil_id
           OR p_after_at < p_from OR p_after_at >= p_to)) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Invalid grant audit page arguments';
    END IF;
    -- Numeric UTC epoch arithmetic avoids local DST calendar days and preserves
    -- microseconds without subtracting timestamps at the extremes of their range.
    IF EXTRACT(EPOCH FROM p_to) - EXTRACT(EPOCH FROM p_from) > 2678400 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Grant audit window exceeds 31 absolute days';
    END IF;

    -- Use historical V011 proposal company only, never current actor attribution.
    -- Do not cast stored JSON to UUID: only an exact canonical string qualifies.
    RETURN QUERY
    SELECT a.tenant_id, a.resource_ref ->> 'companyId', a.id,
           a.action_code::pg_catalog.text, a.outcome::pg_catalog.text, a.occurred_at
    FROM ops.audit_record AS a
    WHERE a.tenant_id = bound_tenant
      AND a.stream_key COLLATE pg_catalog."C" = 'grant-execution-v1'
      AND a.actor_type COLLATE pg_catalog."C" = 'HUMAN'
      AND a.action_code COLLATE pg_catalog."C" IN ('grant.activate', 'grant.revoke')
      AND a.outcome COLLATE pg_catalog."C" = 'ALLOW'
      AND jsonb_typeof(a.resource_ref -> 'companyId') = 'string'
      AND (a.resource_ref ->> 'companyId') COLLATE pg_catalog."C" = p_company::pg_catalog.text
      AND a.occurred_at >= p_from AND a.occurred_at < p_to
      AND (p_after_at IS NULL OR (a.occurred_at, a.id) > (p_after_at, p_after_id))
    ORDER BY a.occurred_at, a.id
    LIMIT p_limit;
END $page$;

REVOKE ALL ON FUNCTION ops.read_grant_audit_page(uuid, uuid, timestamptz, timestamptz, timestamptz, uuid, integer)
    FROM PUBLIC, oa_runtime;
-- Fail closed if customized defaults gave anyone else rights; do not change other ACLs.
DO $acl$
DECLARE
    read_fn CONSTANT regprocedure := 'ops.read_grant_audit_page(uuid,uuid,timestamptz,timestamptz,timestamptz,uuid,integer)'::regprocedure;
BEGIN
    IF NOT has_function_privilege(current_user, read_fn, 'EXECUTE')
       OR has_function_privilege('oa_runtime', read_fn, 'EXECUTE') OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = read_fn AND acl.grantee <> p.proowner
    ) THEN
        RAISE EXCEPTION 'V012 requires an owner-only grant audit read function ACL';
    END IF;
END $acl$;
COMMIT;
