-- psql as oa_runtime (not SET ROLE), on an isolated DB after V001–V004 and
-- both the identity and authority fixtures. All checks are read-only.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
SET LOCAL search_path = pg_catalog;

DO $$
DECLARE
    rel regclass;
    evaluator CONSTANT regprocedure := 'iam.pm01_allowed_appointments(uuid,uuid,uuid,bigint,bigint,text)'::regprocedure;
BEGIN
    IF current_user <> 'oa_runtime' OR session_user <> 'oa_runtime' THEN
        RAISE EXCEPTION 'This verifier must connect directly as oa_runtime';
    END IF;
    IF iam.current_tenant() IS NOT NULL
       OR EXISTS (SELECT tenant_id FROM iam.role)
       OR EXISTS (SELECT tenant_id FROM iam.role_version)
       OR EXISTS (SELECT tenant_id FROM iam.scope_rule)
       OR EXISTS (SELECT tenant_id FROM iam.role_grant)
       OR EXISTS (SELECT tenant_id FROM iam.deny_policy)
       OR EXISTS (SELECT 1 FROM iam.pm01_allowed_appointments(
           '11111111-0000-4000-8000-000000000001', '11111111-0000-4000-8000-000000000050',
           '11111111-0000-4000-8000-000000000040', 0, 0, 'profile.read')) THEN
        RAISE EXCEPTION 'PM-01 data or authority visible without tenant context';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.role','iam.role_version','iam.scope_rule','iam.role_grant','iam.deny_policy']::regclass[] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid = rel AND relrowsecurity AND relforcerowsecurity)
           OR NOT pg_catalog.has_column_privilege(rel, 'tenant_id', 'SELECT')
           OR pg_catalog.has_any_column_privilege(rel, 'INSERT, UPDATE, REFERENCES')
           OR pg_catalog.has_table_privilege(rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'Expected forced tenant isolation and read-only runtime privileges on %', rel;
        END IF;
    END LOOP;
    IF NOT pg_catalog.has_function_privilege(evaluator, 'EXECUTE')
       OR EXISTS (
           SELECT 1 FROM pg_catalog.pg_proc AS p
           CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) AS acl
           WHERE p.oid = evaluator AND acl.privilege_type = 'EXECUTE'
             AND acl.grantee <> p.proowner AND acl.grantee <> 'oa_runtime'::regrole
       ) OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_proc AS p WHERE p.oid = evaluator AND NOT p.prosecdef
             AND p.proconfig @> ARRAY['search_path=pg_catalog']
       ) THEN
        RAISE EXCEPTION 'Incorrect evaluator ACL, security mode or search_path';
    END IF;
END $$;

SELECT pg_catalog.set_config('oa.tenant_id', '11111111-0000-4000-8000-000000000001', true);
DO $$
DECLARE
    tenant_one CONSTANT uuid := '11111111-0000-4000-8000-000000000001';
    tenant_two CONSTANT uuid := '22222222-0000-4000-8000-000000000002';
    account_one CONSTANT uuid := '11111111-0000-4000-8000-000000000050';
    person_one CONSTANT uuid := '11111111-0000-4000-8000-000000000040';
    appointment_one CONSTANT uuid := '11111111-0000-4000-8000-000000000060';
    appointment_two CONSTANT uuid := '11111111-0000-4000-8000-000000000061';
BEGIN
    IF (SELECT array_agg(appointment_id ORDER BY appointment_id)
        FROM iam.pm01_allowed_appointments(tenant_one, account_one, person_one, 0, 0, 'profile.read'))
        IS DISTINCT FROM ARRAY[appointment_one, appointment_two] THEN
        RAISE EXCEPTION 'Expected profile.read for both active own appointments, excluding the ended one';
    END IF;
    IF (SELECT array_agg(appointment_id ORDER BY appointment_id)
        FROM iam.pm01_allowed_appointments(tenant_one, account_one, person_one, 0, 0, 'context.switch'))
        IS DISTINCT FROM ARRAY[appointment_one] THEN
        RAISE EXCEPTION 'Expected the appointment deny to defeat both competing context.switch grants, but not profile.read';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM (VALUES
            (tenant_two, account_one, person_one, 0, 0, 'profile.read'),
            (tenant_one, '22222222-0000-4000-8000-000000000050', person_one, 0, 0, 'profile.read'),
            (tenant_one, account_one, '22222222-0000-4000-8000-000000000040', 0, 0, 'profile.read'),
            (tenant_one, account_one, person_one, 1, 0, 'profile.read'),
            (tenant_one, account_one, person_one, 0, 1, 'profile.read'),
            (tenant_one, account_one, person_one, 0, 0, 'PROFILE.READ'),
            (tenant_one, account_one, person_one, 0, 0, 'profile.write'),
            (tenant_one, account_one, person_one, 0, 0, NULL)
        ) AS v (tenant_id, account_id, person_id, account_epoch, tenant_epoch, action)
        CROSS JOIN LATERAL iam.pm01_allowed_appointments(
            v.tenant_id, v.account_id, v.person_id, v.account_epoch, v.tenant_epoch, v.action)
    ) THEN
        RAISE EXCEPTION 'Unexpected authority for mismatched identity/context, stale epochs or an unrecognized action';
    END IF;
END $$;

SELECT pg_catalog.set_config('oa.tenant_id', '22222222-0000-4000-8000-000000000002', true);
DO $$
DECLARE
    tenant_one CONSTANT uuid := '11111111-0000-4000-8000-000000000001';
    tenant_two CONSTANT uuid := '22222222-0000-4000-8000-000000000002';
    account_two CONSTANT uuid := '22222222-0000-4000-8000-000000000050';
    person_two CONSTANT uuid := '22222222-0000-4000-8000-000000000040';
BEGIN
    IF EXISTS (SELECT 1 FROM iam.pm01_allowed_appointments(
            tenant_one, '11111111-0000-4000-8000-000000000050', '11111111-0000-4000-8000-000000000040', 0, 0, 'profile.read'))
       OR NOT EXISTS (SELECT tenant_id FROM iam.role WHERE tenant_id = tenant_two)
       OR EXISTS (SELECT tenant_id FROM iam.role WHERE tenant_id = tenant_one)
       OR EXISTS (SELECT tenant_id FROM iam.role_version WHERE tenant_id = tenant_one)
       OR EXISTS (SELECT tenant_id FROM iam.scope_rule WHERE tenant_id = tenant_one)
       OR EXISTS (SELECT tenant_id FROM iam.role_grant WHERE tenant_id = tenant_one)
       OR EXISTS (SELECT tenant_id FROM iam.deny_policy WHERE tenant_id = tenant_one) THEN
        RAISE EXCEPTION 'Incorrect tenant-two context or cross-tenant data visible';
    END IF;
    IF EXISTS (SELECT 1 FROM iam.pm01_allowed_appointments(tenant_two, account_two, person_two, 0, 0, 'profile.read')) THEN
        RAISE EXCEPTION 'A current account deny must override profile.read';
    END IF;
    IF EXISTS (SELECT 1 FROM iam.pm01_allowed_appointments(tenant_two, account_two, person_two, 0, 0, 'context.switch')) THEN
        RAISE EXCEPTION 'Expired, revoked, self-approved or profile-only grants must not authorize context.switch';
    END IF;
END $$;
ROLLBACK;

DO $$
BEGIN
    IF iam.current_tenant() IS NOT NULL THEN
        RAISE EXCEPTION 'Tenant context survived rollback';
    END IF;
END $$;
