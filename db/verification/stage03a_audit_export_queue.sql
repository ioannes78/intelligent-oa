-- NOT-RUN. On an authorized, disposable PostgreSQL 17 OA database after V001–V013,
-- run with psql -X first as the direct dedicated owner, then as oa_runtime.
-- Both runs roll back. Synthetic fixtures only; no role changes or grants.
-- Tests the queue/receipt storage boundary, not authorization, replay visibility,
-- two-connection locking, audit atomicity, or export generation.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
SET LOCAL TIME ZONE 'America/New_York';
SELECT session_user = 'oa_runtime' AS check_runtime_denials \gset

\if :check_runtime_denials
DO $runtime$
DECLARE
    rel CONSTANT regclass := 'ops.audit_export_job'::regclass;
    t CONSTANT uuid := '3a130000-0000-4000-8000-000000000001';
    probe text;
BEGIN
    IF current_user <> session_user OR NOT has_schema_privilege(current_user, 'ops', 'USAGE')
       OR has_any_column_privilege(current_user, rel, 'SELECT, INSERT, UPDATE, REFERENCES')
       OR has_table_privilege(current_user, rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
       OR has_function_privilege(current_user, 'ops.protect_audit_export_job()', 'EXECUTE') THEN
        RAISE EXCEPTION 'Runtime must not have queue, receipt or protection function privileges';
    END IF;
    PERFORM set_config('oa.tenant_id', t::text, true);
    IF iam.current_tenant() IS DISTINCT FROM t THEN
        RAISE EXCEPTION 'Runtime denial probe did not bind its synthetic tenant';
    END IF;
    FOREACH probe IN ARRAY ARRAY[
        'SELECT id FROM ops.audit_export_job WHERE false',
        'INSERT INTO ops.audit_export_job DEFAULT VALUES',
        'UPDATE ops.audit_export_job SET status = ''QUEUED'' WHERE false',
        'DELETE FROM ops.audit_export_job WHERE false',
        'TRUNCATE ops.audit_export_job'
    ] LOOP
        BEGIN
            EXECUTE probe;
            RAISE EXCEPTION 'Unexpected runtime access to the queue: %', probe;
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
END $runtime$;
\else
DO $acl$
DECLARE
    owner_oid CONSTANT oid := current_user::regrole::oid;
    rel CONSTANT regclass := 'ops.audit_export_job'::regclass;
    protector CONSTANT regprocedure := 'ops.protect_audit_export_job()'::regprocedure;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', owner_oid, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) OR EXISTS (
        SELECT FROM pg_roles AS r WHERE r.oid <> owner_oid AND NOT r.rolsuper
          AND pg_has_role(r.oid, owner_oid, 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'Verifier requires the direct, independent non-BYPASSRLS migration owner';
    END IF;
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
      OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
        RAISE EXCEPTION 'Expected owner-only queue and receipt table/column ACLs with FORCE RLS';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = protector AND proowner = owner_oid AND NOT prosecdef
          AND proconfig = ARRAY['search_path=pg_catalog']
    ) OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = protector AND acl.grantee <> p.proowner
    ) OR has_function_privilege('oa_runtime', protector, 'EXECUTE') THEN
        RAISE EXCEPTION 'Expected the owner-only invoker protection function';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_policy WHERE polrelid = rel
        HAVING count(*) = 2
           AND count(*) FILTER (WHERE polcmd = 'a' AND polroles = ARRAY[owner_oid]) = 1
           AND count(*) FILTER (WHERE polcmd = 'r' AND polroles = ARRAY[owner_oid]) = 1
    ) THEN
        RAISE EXCEPTION 'Expected exactly one owner INSERT and one owner SELECT policy';
    END IF;
END $acl$;

DO $fixture$
DECLARE
    tenant_a CONSTANT uuid := '3a130000-0000-4000-8000-000000000001';
    tenant_b CONSTANT uuid := '3a130000-0000-4000-8000-000000000002';
    person_ids CONSTANT uuid[] := ARRAY['3a130000-0000-4000-8000-000000000003', '3a130000-0000-4000-8000-000000000004']::uuid[];
    account_ids CONSTANT uuid[] := ARRAY['3a130000-0000-4000-8000-000000000005', '3a130000-0000-4000-8000-000000000006']::uuid[];
    appointment_ids CONSTANT uuid[] := ARRAY['3a130000-0000-4000-8000-000000000007', '3a130000-0000-4000-8000-000000000008']::uuid[];
    company_ids CONSTANT uuid[] := ARRAY['3a130000-0000-4000-8000-000000000009', '3a130000-0000-4000-8000-000000000010']::uuid[];
    department_ids CONSTANT uuid[] := ARRAY['3a130000-0000-4000-8000-000000000011', '3a130000-0000-4000-8000-000000000012']::uuid[];
    position_ids CONSTANT uuid[] := ARRAY['3a130000-0000-4000-8000-000000000013', '3a130000-0000-4000-8000-000000000014']::uuid[];
    job CONSTANT uuid := '3a130000-0000-4000-8000-000000000015';
    fresh_job CONSTANT uuid := '3a130000-0000-4000-8000-000000000016';
    session_id CONSTANT uuid := '3a130000-0000-4000-8000-000000000017';
    approval CONSTANT uuid := '3a130000-0000-4000-8000-000000000018';
    approval_ver CONSTANT uuid := '3a130000-0000-4000-8000-000000000019';
    approver CONSTANT uuid := '3a130000-0000-4000-8000-000000000020';
    read_ver CONSTANT uuid := '3a130000-0000-4000-8000-000000000021';
    export_ver CONSTANT uuid := '3a130000-0000-4000-8000-000000000022';
    nil_id CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    k CONSTANT text := 'A' || repeat('b', 59) || '0._-';
    lo CONSTANT timestamptz := '2030-02-20 11:00:00+00';
    hi CONSTANT timestamptz := lo + interval '2678400 seconds';
    t uuid;
    n integer;
    original ops.audit_export_job%ROWTYPE;
    fresh ops.audit_export_job%ROWTYPE;
    candidate ops.audit_export_job%ROWTYPE;
    test record;
    seen_constraint text;
    probe text;
BEGIN
    -- Use the same key and job ID in both tenants, with actual same-tenant
    -- references. The second identity/company set exists only in tenant B.
    FOREACH t IN ARRAY ARRAY[tenant_a, tenant_b] LOOP
        PERFORM set_config('oa.tenant_id', t::text, true);
        INSERT INTO iam.tenant (id, code, name, state, effective_from)
        VALUES (t, 'SYN-V013-' || t::text, 'Synthetic export tenant', 'ACTIVE', lo);
        FOR n IN 1..(CASE WHEN t = tenant_a THEN 1 ELSE 2 END) LOOP
            INSERT INTO iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, company_ids[n], 'SYN-C' || n, 'Synthetic company', 'ACTIVE', person_ids[n], 'FIXTURE', person_ids[n], 'FIXTURE');
            INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, department_ids[n], company_ids[n], 'SYN-D', 'Synthetic department', 'ACTIVE', person_ids[n], 'FIXTURE', person_ids[n], 'FIXTURE');
            INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, position_ids[n], company_ids[n], 'SYN-P', 'Synthetic position', 'ACTIVE', person_ids[n], 'FIXTURE', person_ids[n], 'FIXTURE');
            INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, person_ids[n], 'SYN-P' || n, 'Synthetic requester', 'ACTIVE', person_ids[n], 'FIXTURE', person_ids[n], 'FIXTURE');
            INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, account_ids[n], person_ids[n], 'https://fixture.invalid/v013', 'requester-' || n, 'ACTIVE', person_ids[n], 'FIXTURE', person_ids[n], 'FIXTURE');
            INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag, valid_from, state,
                                         created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, appointment_ids[n], person_ids[n], company_ids[n], department_ids[n], position_ids[n], false, lo, 'ACTIVE',
                    person_ids[n], 'FIXTURE', person_ids[n], 'FIXTURE');
        END LOOP;
        -- The approval/approver and session are opaque fixtures, not IAM facts.
        INSERT INTO ops.audit_export_job (tenant_id, requested_account_id, requested_appointment_id, command_key, id,
            requested_person_id, requested_session_id, company_id, context_version, account_epoch, tenant_epoch,
            window_from, window_to, approval_ref, approval_version, approver_person_id, read_version, export_version)
        VALUES (t, account_ids[1], appointment_ids[1], k, job, person_ids[1], session_id, company_ids[1], 1, 0, 0,
            lo, hi, approval, approval_ver, approver, read_ver, export_ver);
    END LOOP;

    IF (SELECT array_agg(j.tenant_id) FROM ops.audit_export_job AS j WHERE j.id = job AND j.tenant_id IN (tenant_a, tenant_b))
        IS DISTINCT FROM ARRAY[tenant_b] THEN
        RAISE EXCEPTION 'Owner with tenant B binding must see only the tenant B receipt';
    END IF;
    PERFORM set_config('oa.tenant_id', tenant_a::text, true);
    SELECT j.* INTO STRICT original FROM ops.audit_export_job AS j WHERE j.id = job AND j.tenant_id IN (tenant_a, tenant_b);
    IF (original.tenant_id, original.command_key, original.window_from, original.window_to, original.status)
            IS DISTINCT FROM (tenant_a, k, lo, hi, 'QUEUED'::text)
       OR original.queued_at IS NULL OR NOT isfinite(original.queued_at) THEN
        RAISE EXCEPTION 'Tenant A receipt, default QUEUED status/time or exact 31 elapsed days failed';
    END IF;
    fresh := original;
    fresh.id := fresh_job;
    fresh.command_key := 'Fresh';

    FOR test IN SELECT * FROM (VALUES
        ('wrong tenant GUC', tenant_b::text, '{}'::jsonb, '42501', NULL::text),
        ('empty tenant GUC', '', '{}', '42501', NULL),
        ('malformed tenant GUC', 'not a uuid', '{}', '22P02', NULL),
        ('nil tenant UUID', nil_id::text, jsonb_build_object('tenant_id', nil_id), '23514', 'audit_export_job_nonnil'),
        ('duplicate command key with a new job ID', tenant_a::text, jsonb_build_object('command_key', k), '23505', 'audit_export_job_command_key'),
        ('duplicate job ID with a new command key', tenant_a::text, jsonb_build_object('id', job), '23505', 'audit_export_job_pkey'),
        ('foreign account', tenant_a::text, jsonb_build_object('requested_account_id', account_ids[2]), '23503', 'audit_export_job_account_fk'),
        ('foreign appointment', tenant_a::text, jsonb_build_object('requested_appointment_id', appointment_ids[2]), '23503', 'audit_export_job_appointment_fk'),
        ('foreign person', tenant_a::text, jsonb_build_object('requested_person_id', person_ids[2]), '23503', 'audit_export_job_person_fk'),
        ('foreign company', tenant_a::text, jsonb_build_object('company_id', company_ids[2]), '23503', 'audit_export_job_company_fk'),
        ('missing independent approval version', tenant_a::text, '{"approval_version":null}', '23502', NULL),
        ('same person', tenant_a::text, jsonb_build_object('approver_person_id', person_ids[1]), '23514', 'audit_export_job_distinct_people'),
        ('zero context version', tenant_a::text, '{"context_version":0}', '23514', 'audit_export_job_versions'),
        ('negative account epoch', tenant_a::text, '{"account_epoch":-1}', '23514', 'audit_export_job_versions'),
        ('negative tenant epoch', tenant_a::text, '{"tenant_epoch":-1}', '23514', 'audit_export_job_versions'),
        ('empty window', tenant_a::text, jsonb_build_object('window_to', lo), '23514', 'audit_export_job_window'),
        ('inverted window', tenant_a::text, jsonb_build_object('window_from', hi, 'window_to', lo), '23514', 'audit_export_job_window'),
        ('window too wide by one microsecond', tenant_a::text, jsonb_build_object('window_to', hi + interval '1 microsecond'), '23514', 'audit_export_job_window'),
        ('infinite start', tenant_a::text, '{"window_from":"-infinity"}', '23514', 'audit_export_job_window'),
        ('infinite end', tenant_a::text, '{"window_to":"infinity"}', '23514', 'audit_export_job_window'),
        ('finite end outside app range', tenant_a::text,
            '{"window_from":"9999-12-31 23:59:59+00","window_to":"10000-01-01 00:00:00+00"}', '23514', 'audit_export_job_window'),
        ('infinite queue time', tenant_a::text, '{"queued_at":"infinity"}', '23514', 'audit_export_job_queued_at_finite'),
        ('worker transition state', tenant_a::text, '{"status":"READY"}', '23514', 'audit_export_job_status')
    ) AS v(label, binding, changes, state, constraint_name)
    UNION ALL SELECT 'nil ' || v.col, tenant_a::text, jsonb_build_object(v.col, nil_id), '23514', 'audit_export_job_nonnil'
    FROM unnest(ARRAY['requested_account_id', 'requested_appointment_id', 'id', 'requested_person_id',
        'requested_session_id', 'company_id', 'approval_ref', 'approval_version', 'approver_person_id',
        'read_version', 'export_version']) AS v(col)
    UNION ALL SELECT 'invalid command key', tenant_a::text, jsonb_build_object('command_key', v.key),
        CASE WHEN length(v.key) > 64 THEN '22001' ELSE '23514' END,
        CASE WHEN length(v.key) <= 64 THEN 'audit_export_job_key_format' END
    FROM unnest(ARRAY['', '-start', 'has space', E'a\nb', E'a\n', 'a' || chr(233), repeat('a', 65)]) AS v(key) LOOP
        PERFORM set_config('oa.tenant_id', test.binding, true);
        BEGIN
            SELECT * INTO candidate FROM jsonb_populate_record(fresh, test.changes);
            INSERT INTO ops.audit_export_job SELECT (candidate).*;
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS seen_constraint = CONSTRAINT_NAME;
            IF SQLSTATE <> test.state OR (test.constraint_name IS NOT NULL AND seen_constraint <> test.constraint_name) THEN
                RAISE EXCEPTION 'Probe % expected % (%), got % (%)', test.label, test.state, test.constraint_name, SQLSTATE, seen_constraint;
            END IF;
            CONTINUE;
        END;
        RAISE EXCEPTION 'Expected queue insert rejection for %', test.label;
    END LOOP;

    PERFORM set_config('oa.tenant_id', '', true);
    IF EXISTS (SELECT FROM ops.audit_export_job AS j WHERE j.id = job AND j.tenant_id IN (tenant_a, tenant_b)) THEN
        RAISE EXCEPTION 'A receipt was visible without a tenant binding';
    END IF;
    PERFORM set_config('oa.tenant_id', tenant_a::text, true);
    FOREACH probe IN ARRAY ARRAY[
        'UPDATE ops.audit_export_job SET status = ''QUEUED'' WHERE false',
        'DELETE FROM ops.audit_export_job WHERE false',
        'TRUNCATE ops.audit_export_job'
    ] LOOP
        BEGIN
            EXECUTE probe;
            RAISE EXCEPTION 'Unexpected queue mutation: %', probe;
        EXCEPTION WHEN check_violation THEN
            GET STACKED DIAGNOSTICS seen_constraint = CONSTRAINT_NAME;
            IF seen_constraint IS DISTINCT FROM 'audit_export_job_immutable' THEN RAISE; END IF;
        END;
    END LOOP;
    BEGIN
        INSERT INTO ops.audit_export_job SELECT (original).*
        ON CONFLICT ON CONSTRAINT audit_export_job_pkey DO UPDATE SET status = 'QUEUED';
        RAISE EXCEPTION 'An upsert UPDATE was allowed to mutate the queue';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS seen_constraint = CONSTRAINT_NAME;
        IF seen_constraint IS DISTINCT FROM 'audit_export_job_immutable' THEN RAISE; END IF;
    END;
    IF NOT EXISTS (SELECT FROM ops.audit_export_job AS j WHERE j.id = job AND j.tenant_id = tenant_a
                    AND j IS NOT DISTINCT FROM original)
       OR EXISTS (SELECT FROM ops.audit_export_job AS j WHERE j.id = fresh_job AND j.tenant_id = tenant_a) THEN
        RAISE EXCEPTION 'Mutation or failed insert changed the original synthetic receipt';
    END IF;
END $fixture$;
\endif
ROLLBACK;
