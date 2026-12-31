-- NOT-RUN. In an authorized disposable PostgreSQL 17 database after V014,
-- run with psql -X directly as the dedicated owner and again as oa_runtime.
-- Run the separate V013 verifier before applying V014 (the V013 INSERT shape
-- lacks the newly required revision). Use only synthetic fixtures and ROLLBACK.
-- Single connection per run: does not verify inter-session locking, JDBC
-- transaction binding, authorization or anchoring.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
SET LOCAL TIME ZONE 'Pacific/Honolulu';
SELECT session_user = 'oa_runtime' AS check_runtime_denials \gset

\if :check_runtime_denials
DO $runtime$
DECLARE
    t CONSTANT uuid := '3a140000-0000-4000-8000-000000000001';
    f CONSTANT regprocedure := 'ops.append_audit_export_queued(uuid,uuid,text)'::regprocedure;
    rel regclass;
    probe text;
BEGIN
    IF current_user <> session_user OR NOT has_schema_privilege(current_user, 'ops', 'USAGE')
       OR has_function_privilege(current_user, f, 'EXECUTE') THEN
        RAISE EXCEPTION 'Runtime must not have access to append';
    END IF;
    FOREACH rel IN ARRAY ARRAY['ops.audit_export_job', 'ops.audit_record']::regclass[] LOOP
        IF has_any_column_privilege(current_user, rel, 'SELECT, INSERT, UPDATE, REFERENCES')
           OR has_table_privilege(current_user, rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'Runtime must not have access to %', rel;
        END IF;
    END LOOP;
    PERFORM set_config('oa.tenant_id', t::text, true);
    IF iam.current_tenant() IS DISTINCT FROM t THEN
        RAISE EXCEPTION 'Runtime denial probe did not bind its synthetic tenant';
    END IF;
    BEGIN
        PERFORM ops.append_audit_export_queued(t, t, t::text);
        RAISE EXCEPTION 'Unexpected runtime append access';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    FOREACH probe IN ARRAY ARRAY['SELECT id FROM ops.audit_record WHERE false',
        'SELECT id FROM ops.audit_export_job WHERE false', 'INSERT INTO ops.audit_record DEFAULT VALUES',
        'INSERT INTO ops.audit_export_job DEFAULT VALUES'] LOOP
        BEGIN
            EXECUTE probe;
            RAISE EXCEPTION 'Unexpected runtime table access: %', probe;
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
END $runtime$;
\else
DO $acl$
DECLARE
    owner_oid CONSTANT oid := current_user::regrole::oid;
    f CONSTANT regprocedure := 'ops.append_audit_export_queued(uuid,uuid,text)'::regprocedure;
    queue CONSTANT regclass := 'ops.audit_export_job'::regclass;
    rel regclass;
BEGIN
    IF current_user <> session_user OR pg_has_role('oa_runtime', owner_oid, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) OR EXISTS (
        SELECT FROM pg_roles AS r WHERE r.oid <> owner_oid AND NOT r.rolsuper
          AND pg_has_role(r.oid, owner_oid, 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'Verifier requires the direct, independent non-BYPASSRLS migration owner';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = f AND proowner = owner_oid AND NOT prosecdef AND provolatile = 'v'
          AND prorettype = 'integer'::regtype AND proconfig = ARRAY['search_path=pg_catalog', 'row_security=on']
    ) OR NOT has_function_privilege(current_user, f, 'EXECUTE')
      OR has_function_privilege('oa_runtime', f, 'EXECUTE') OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = f AND acl.grantee <> p.proowner
    ) THEN
        RAISE EXCEPTION 'Expected owner-only SECURITY INVOKER append and fixed SQL context';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant', 'iam.org_write_guard', 'iam.account', 'iam.appointment',
        'iam.person', 'iam.company', 'ops.audit_export_job', 'ops.audit_record']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = owner_oid AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'Expected owner and FORCE RLS on %', rel;
        END IF;
    END LOOP;
    FOREACH rel IN ARRAY ARRAY['ops.audit_export_job', 'ops.audit_record', 'iam.org_write_guard']::regclass[] LOOP
        IF EXISTS (
            SELECT FROM pg_class AS c
            CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
            WHERE c.oid = rel AND acl.grantee <> owner_oid
        ) OR EXISTS (
            SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
            WHERE a.attrelid = rel AND acl.grantee <> owner_oid
        ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
          OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'Expected owner-only table and column ACLs on %', rel;
        END IF;
    END LOOP;
    IF NOT EXISTS (
        SELECT FROM pg_attribute WHERE attrelid = queue AND attname = 'export_policy_revision'
          AND atttypid = 'bigint'::regtype AND attnotnull AND NOT atthasdef AND NOT attisdropped
    ) OR NOT EXISTS (
        SELECT FROM pg_attribute WHERE attrelid = queue AND attname = 'export_version'
          AND atttypid = 'uuid'::regtype AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION 'Expected required numeric revision without a default and separate opaque UUID';
    END IF;
END $acl$;

DO $fixture$
DECLARE
    ids CONSTANT uuid[] := ARRAY(SELECT ('3a140000-0000-4000-8000-' || lpad(k::text, 12, '0'))::uuid
                                  FROM generate_series(1, 32) AS s(k) ORDER BY k);
    tenant_a CONSTANT uuid := ids[1];
    tenant_b CONSTANT uuid := ids[2];
    shared_job CONSTANT uuid := ids[13];
    second_job CONSTANT uuid := ids[14];
    rejected_job CONSTANT uuid := ids[15];
    collision_job CONSTANT uuid := ids[16];
    trace CONSTANT text := '3a140000-abcd-4000-8000-000000000099';
    revision CONSTANT bigint := 6000000042;
    lo CONSTANT timestamptz := statement_timestamp() - interval '1 day';
    genesis CONSTANT bytea := decode(repeat('00', 32), 'hex');
    stream CONSTANT text := 'audit-export-queue-v1';
    t uuid;
    n integer;
    original ops.audit_export_job%ROWTYPE;
    candidate ops.audit_export_job%ROWTYPE;
    a ops.audit_record%ROWTYPE;
    test record;
    seen_constraint text;
    expected_seq bigint;
    expected_hash bytea;
    expected_prior bytea;
    expected_refs jsonb;
BEGIN
    -- Same job ID in two tenants, distinct revision and attribution. The
    -- approval/session identifiers are opaque synthetic data, not approvals.
    FOREACH t IN ARRAY ARRAY[tenant_a, tenant_b] LOOP
        PERFORM set_config('oa.tenant_id', t::text, true);
        INSERT INTO iam.tenant (id, code, name, state, effective_from, authz_epoch)
        VALUES (t, 'SYN-V014-' || t::text, 'Synthetic export tenant', 'ACTIVE', lo, 9);
        FOR i IN 1..2 LOOP
            INSERT INTO iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, ids[2+i], 'SYN-C' || i, 'Synthetic company', 'ACTIVE', ids[17], 'FIXTURE', ids[17], 'FIXTURE');
            INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, ids[4+i], ids[2+i], 'SYN-D', 'Synthetic department', 'ACTIVE', ids[17], 'FIXTURE', ids[17], 'FIXTURE');
            INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, ids[6+i], ids[2+i], 'SYN-P', 'Synthetic position', 'ACTIVE', ids[17], 'FIXTURE', ids[17], 'FIXTURE');
            INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, ids[8+i], 'SYN-P' || i, 'Synthetic requester', 'ACTIVE', ids[17], 'FIXTURE', ids[17], 'FIXTURE');
            INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, authz_epoch, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, ids[10+i], ids[8+i], 'https://fixture.invalid/v014', 'synthetic-' || i, 'ACTIVE', 7, ids[17], 'FIXTURE', ids[17], 'FIXTURE');
            INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag, valid_from, state,
                                         created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (t, ids[17+i], ids[8+i], ids[2+i], ids[4+i], ids[6+i], false, lo, 'ACTIVE', ids[17], 'FIXTURE', ids[17], 'FIXTURE');
        END LOOP;
        -- An appointment for person 2 in company 1 lets the person and company
        -- mismatch probes vary one link at a time without violating a V013 FK.
        INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag, valid_from, state,
                                     created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (t, ids[20], ids[10], ids[3], ids[5], ids[7], false, lo, 'ACTIVE', ids[17], 'FIXTURE', ids[17], 'FIXTURE');
        n := CASE WHEN t = tenant_a THEN 1 ELSE 2 END;
        INSERT INTO ops.audit_export_job (tenant_id, requested_account_id, requested_appointment_id, command_key, id,
            requested_person_id, requested_session_id, company_id, context_version, account_epoch, tenant_epoch,
            window_from, window_to, approval_ref, approval_version, approver_person_id, read_version, export_version, export_policy_revision)
        VALUES (t, ids[10+n], ids[17+n], 'First', shared_job, ids[8+n], ids[21], ids[2+n], 1, 7, 9,
                lo, lo + interval '1 hour', ids[22], ids[23], ids[24], ids[25], ids[26], revision + n);
        IF ops.append_audit_export_queued(t, shared_job, trace) IS DISTINCT FROM 1 THEN
            RAISE EXCEPTION 'Expected exactly one append for synthetic tenant %', t;
        END IF;
    END LOOP;
    PERFORM set_config('oa.tenant_id', tenant_a::text, true);
    SELECT j.* INTO STRICT original FROM ops.audit_export_job AS j WHERE j.tenant_id = tenant_a AND j.id = shared_job;
    BEGIN
        PERFORM ops.append_audit_export_queued(tenant_a, shared_job, trace);
        RAISE EXCEPTION 'A duplicate append succeeded';
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS seen_constraint = CONSTRAINT_NAME;
        IF seen_constraint IS DISTINCT FROM 'audit_record_pkey' THEN RAISE; END IF;
    END;

    candidate := original;
    candidate.id := second_job;
    candidate.command_key := 'Second';
    candidate.export_policy_revision := 0;  -- An explicit, separate synthetic policy revision.
    INSERT INTO ops.audit_export_job SELECT (candidate).*;
    IF ops.append_audit_export_queued(tenant_a, second_job, trace) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Second append not confirmed';
    END IF;
    FOR test IN SELECT * FROM (VALUES
        ('wrong tenant with matching job ID', tenant_b::text, tenant_a, shared_job, trace, '42501'),
        ('exact job missing from bound tenant', tenant_b::text, tenant_b, second_job, trace, '55000'),
        ('unbound', '', tenant_a, shared_job, trace, '42501'),
        ('malformed binding', 'not-a-uuid', tenant_a, shared_job, trace, '42501'),
        ('nil trace', tenant_a::text, tenant_a, shared_job, '00000000-0000-0000-0000-000000000000', '22023'),
        ('invalid trace', tenant_a::text, tenant_a, shared_job, upper(trace), '22023')
    ) AS tests(label, binding, tenant_id, job_id, trace_id, expected_state) LOOP
        PERFORM set_config('oa.tenant_id', test.binding, true);
        BEGIN
            PERFORM ops.append_audit_export_queued(test.tenant_id, test.job_id, test.trace_id);
            RAISE EXCEPTION 'Unexpected success for %', test.label;
        EXCEPTION WHEN OTHERS THEN
            IF SQLSTATE <> test.expected_state THEN RAISE; END IF;
        END;
    END LOOP;
    PERFORM set_config('oa.tenant_id', tenant_a::text, true);
    FOR test IN SELECT * FROM (VALUES
        (jsonb_build_object('requested_account_id', ids[12]), '42501', NULL::text),
        (jsonb_build_object('requested_appointment_id', ids[20]), '42501', NULL),
        (jsonb_build_object('requested_person_id', ids[10]), '42501', NULL),
        (jsonb_build_object('company_id', ids[4]), '42501', NULL),
        ('{"export_policy_revision":null}'::jsonb, '23502', NULL),
        ('{"export_policy_revision":-1}'::jsonb, '23514', 'audit_export_job_policy_revision')
    ) AS tests(changes, expected_state, expected_constraint) LOOP
        -- Equivalent to a savepoint around INSERT then append: catching an
        -- error rolls back the subtransaction, never leaving a QUEUED orphan.
        BEGIN
            SELECT * INTO candidate FROM jsonb_populate_record(original, test.changes ||
                jsonb_build_object('id', rejected_job, 'command_key', 'Rejected'));
            INSERT INTO ops.audit_export_job SELECT (candidate).*;
            PERFORM ops.append_audit_export_queued(tenant_a, rejected_job, trace);
            RAISE EXCEPTION 'Unexpected success for malformed fixture: %', test.changes;
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS seen_constraint = CONSTRAINT_NAME;
            IF SQLSTATE <> test.expected_state OR (test.expected_constraint IS NOT NULL
                   AND seen_constraint IS DISTINCT FROM test.expected_constraint) THEN RAISE; END IF;
        END;
        IF EXISTS (SELECT FROM ops.audit_export_job WHERE tenant_id = tenant_a AND id = rejected_job)
           OR EXISTS (SELECT FROM ops.audit_record WHERE tenant_id = tenant_a AND id = rejected_job) THEN
            RAISE EXCEPTION 'A failed INSERT/append left a queue or audit row';
        END IF;
    END LOOP;
    -- Force a late INSERT failure independently of tuple validation: the audit
    -- ID already belongs to a different stream. Preserve the older audit row.
    PERFORM ops.append_identity_audit(collision_job, ids[11], NULL, 'profile.read', NULL, 7, 'ALLOW', 'AUTHORIZED', trace);
    BEGIN
        candidate := original;
        candidate.id := collision_job;
        candidate.command_key := 'Collision';
        INSERT INTO ops.audit_export_job SELECT (candidate).*;
        PERFORM ops.append_audit_export_queued(tenant_a, collision_job, trace);
        RAISE EXCEPTION 'Expected a collision at the audit INSERT';
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS seen_constraint = CONSTRAINT_NAME;
        IF seen_constraint IS DISTINCT FROM 'audit_record_pkey' THEN RAISE; END IF;
    END;
    IF EXISTS (SELECT FROM ops.audit_export_job WHERE tenant_id = tenant_a AND id = collision_job)
       OR NOT EXISTS (SELECT FROM ops.audit_record WHERE tenant_id = tenant_a AND id = collision_job AND stream_key = 'identity-v1') THEN
        RAISE EXCEPTION 'Late audit failure did not roll back the queue INSERT or preserve the existing audit row';
    END IF;

    FOREACH t IN ARRAY ARRAY[tenant_a, tenant_b] LOOP
        PERFORM set_config('oa.tenant_id', t::text, true);
        n := CASE WHEN t = tenant_a THEN 1 ELSE 2 END;
        expected_seq := 0;
        expected_prior := genesis;
        FOR a IN SELECT ar.* FROM ops.audit_record AS ar WHERE ar.tenant_id = t AND ar.stream_key = stream ORDER BY ar.seq LOOP
            expected_seq := expected_seq + 1;
            expected_refs := jsonb_build_object('jobId', CASE WHEN expected_seq = 1 THEN shared_job ELSE second_job END, 'companyId', ids[2+n]);
            IF (a.id, a.seq, a.prev_hash, a.actor_type, a.actor_id, a.assignment_id, a.action_code, a.resource_ref,
                a.policy_version, a.outcome, a.reason_code, a.trace_id, a.created_by, a.created_actor_type, a.created_at)
               IS DISTINCT FROM
               (CASE WHEN expected_seq = 1 THEN shared_job ELSE second_job END, expected_seq, expected_prior,
                'HUMAN', ids[10+n], ids[17+n], 'audit.export', expected_refs, CASE WHEN expected_seq = 1 THEN revision + n ELSE 0 END,
                'ALLOW', 'AUTHORIZED', trace, ids[10+n], 'HUMAN', a.occurred_at) THEN
                RAISE EXCEPTION 'Wrong tuple, revision, minimal JSON, or chain link for tenant % and seq %', t, expected_seq;
            END IF;
            expected_hash := sha256(convert_to(jsonb_build_array('OA-AUDIT-V1', t, stream, expected_seq, encode(expected_prior, 'hex'),
                a.id, ids[10+n], ids[17+n], 'HUMAN', 'audit.export', expected_refs, a.policy_version, 'ALLOW', 'AUTHORIZED', trace,
                to_char(a.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text, 'UTF8'));
            IF a.record_hash IS DISTINCT FROM expected_hash THEN
                RAISE EXCEPTION 'Unexpected OA-AUDIT-V1 record hash';
            END IF;
            expected_prior := expected_hash;
        END LOOP;
        IF expected_seq <> (CASE WHEN t = tenant_a THEN 2 ELSE 1 END) THEN
            RAISE EXCEPTION 'Unexpected count in independent tenant stream';
        END IF;
    END LOOP;
END $fixture$;
\endif
ROLLBACK;

\if :check_runtime_denials
\else
BEGIN ISOLATION LEVEL REPEATABLE READ;
SET LOCAL search_path = pg_catalog;
DO $isolation$
DECLARE t CONSTANT uuid := '3a140000-0000-4000-8000-000000000001';
BEGIN
    PERFORM set_config('oa.tenant_id', t::text, true);
    BEGIN
        PERFORM ops.append_audit_export_queued(t, t, t::text);
        RAISE EXCEPTION 'Append accepted REPEATABLE READ';
    EXCEPTION WHEN SQLSTATE '25000' THEN NULL;
    END;
END $isolation$;
ROLLBACK;
\endif
