-- NOT-RUN. After V016 in an authorized disposable PostgreSQL 17 OA database,
-- run with psql -X as the dedicated owner and separately as oa_runtime. Both
-- runs roll back. No credential, actual authority, export or committed queue
-- proof is tested. This single session does not test cross-session NOWAIT races.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
SET LOCAL DateStyle = 'ISO, YMD';
SET LOCAL TIME ZONE 'UTC';
SELECT session_user = 'oa_runtime' AS check_runtime_denials \gset

\if :check_runtime_denials
DO $runtime$
DECLARE
    t CONSTANT uuid := '3a160000-0000-4000-8000-000000000001';
    probe text;
BEGIN
    IF current_user <> session_user OR NOT has_schema_privilege(current_user, 'ops', 'USAGE') THEN
        RAISE EXCEPTION 'Runtime verifier requires a direct oa_runtime connection with existing ops USAGE';
    END IF;
    PERFORM set_config('oa.tenant_id', t::text, true);
    IF iam.current_tenant() IS DISTINCT FROM t THEN
        RAISE EXCEPTION 'Runtime test did not bind its synthetic tenant';
    END IF;
    FOREACH probe IN ARRAY ARRAY[
        'SELECT attempt_id FROM ops.audit_export_attempt WHERE false',
        'SELECT attempt_id FROM ops.audit_export_attempt WHERE false FOR UPDATE NOWAIT',
        'INSERT INTO ops.audit_export_attempt DEFAULT VALUES',
        'UPDATE ops.audit_export_attempt SET state = ''CONSUMED'' WHERE false',
        'DELETE FROM ops.audit_export_attempt WHERE false',
        'TRUNCATE ops.audit_export_attempt',
        format('SELECT ops.consume_audit_export_attempt(%L,%L,%L,%L,%L,clock_timestamp())', t, t, t, t, t)
    ] LOOP
        BEGIN
            EXECUTE probe;
            RAISE EXCEPTION 'Unexpected runtime audit export attempt access: %', probe;
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
END $runtime$;
\else
DO $acl$
DECLARE
    owner_oid CONSTANT oid := current_user::regrole::oid;
    rel CONSTANT regclass := 'ops.audit_export_attempt'::regclass;
    consumer CONSTANT regprocedure := 'ops.consume_audit_export_attempt(uuid,uuid,uuid,uuid,uuid,timestamptz)'::regprocedure;
    protector CONSTANT regprocedure := 'ops.protect_audit_export_attempt()'::regprocedure;
    f regprocedure;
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
        RAISE EXCEPTION 'Expected owner-only attempt table and column ACLs with FORCE RLS';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_policy WHERE polrelid = rel
        HAVING count(*) = 3
           AND count(*) FILTER (WHERE polcmd = 'a' AND polroles = ARRAY[owner_oid]) = 1
           AND count(*) FILTER (WHERE polcmd = 'r' AND polroles = ARRAY[owner_oid]) = 1
           AND count(*) FILTER (WHERE polcmd = 'w' AND polroles = ARRAY[owner_oid]) = 1
    ) OR (SELECT count(*) FROM pg_trigger WHERE tgrelid = rel AND NOT tgisinternal AND tgenabled = 'A'
          AND tgfoid = protector) <> 2 THEN
        RAISE EXCEPTION 'Expected exactly owner SELECT/INSERT/UPDATE policies and both always-enabled guards';
    END IF;
    FOREACH f IN ARRAY ARRAY[consumer, protector] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_proc WHERE oid = f AND proowner = owner_oid AND NOT prosecdef
              AND NOT proretset AND provolatile = 'v'
              AND prorettype = CASE WHEN f = consumer THEN 'integer'::regtype ELSE 'trigger'::regtype END
              AND proconfig = ARRAY['search_path=pg_catalog', 'row_security=on']
        ) OR EXISTS (
            SELECT FROM pg_proc AS p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
            WHERE p.oid = f AND acl.grantee <> p.proowner
        ) OR has_function_privilege('oa_runtime', f, 'EXECUTE') THEN
            RAISE EXCEPTION 'Expected the owner-only invoker attempt function %', f;
        END IF;
    END LOOP;
END $acl$;

DO $fixture$
DECLARE
    ids CONSTANT uuid[] := ARRAY(SELECT ('3a160000-0000-4000-8000-' || lpad(k::text, 12, '0'))::uuid
                                  FROM generate_series(1, 41) AS s(k) ORDER BY k);
    tenant_a CONSTANT uuid := ids[1];
    tenant_b CONSTANT uuid := ids[2];
    company CONSTANT uuid := ids[3];
    requester CONSTANT uuid := ids[6];
    job CONSTANT uuid := ids[21];
    attempt CONSTANT uuid := ids[31];
    worker CONSTANT uuid := ids[17];
    auth CONSTANT uuid := ids[18];
    nil_id CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    lo CONSTANT timestamptz := clock_timestamp() - interval '1 hour';
    t uuid;
    n integer;
    lease_now timestamptz;
    deadline timestamptz;
    original ops.audit_export_attempt%ROWTYPE;
    saved ops.audit_export_attempt%ROWTYPE;
    proof ops.audit_record%ROWTYPE;
    test record;
    actual_constraint text;
BEGIN
    -- Real same-tenant references in both tenants; the identifiers are reused
    -- deliberately to show that job and attempt uniqueness are tenant-local.
    FOREACH t IN ARRAY ARRAY[tenant_a, tenant_b] LOOP
        PERFORM set_config('oa.tenant_id', t::text, true);
        INSERT INTO iam.tenant (id, code, name, state, effective_from)
        VALUES (t, 'SYN-V016-' || t::text, 'Synthetic attempt tenant', 'ACTIVE', lo);
        INSERT INTO iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (t, company, 'SYN-C', 'Synthetic company', 'ACTIVE', requester, 'FIXTURE', requester, 'FIXTURE');
        INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (t, ids[4], company, 'SYN-D', 'Synthetic department', 'ACTIVE', requester, 'FIXTURE', requester, 'FIXTURE');
        INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (t, ids[5], company, 'SYN-P', 'Synthetic position', 'ACTIVE', requester, 'FIXTURE', requester, 'FIXTURE');
        INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (t, requester, 'SYN-1', 'Synthetic requester', 'ACTIVE', requester, 'FIXTURE', requester, 'FIXTURE');
        INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (t, ids[7], requester, 'https://fixture.invalid/v016', 'synthetic', 'ACTIVE', requester, 'FIXTURE', requester, 'FIXTURE');
        INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag, valid_from, state,
                                     created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (t, ids[8], requester, company, ids[4], ids[5], false, lo, 'ACTIVE', requester, 'FIXTURE', requester, 'FIXTURE');

        FOR n IN 21..(CASE WHEN t = tenant_a THEN 28 ELSE 21 END) LOOP
            INSERT INTO ops.audit_export_job (tenant_id, requested_account_id, requested_appointment_id, command_key, id,
                requested_person_id, requested_session_id, company_id, context_version, account_epoch, tenant_epoch,
                window_from, window_to, approval_ref, approval_version, approver_person_id, read_version, export_version,
                export_policy_revision, queued_at)
            VALUES (t, ids[7], ids[8], 'Synthetic' || n, ids[n], requester, ids[9], company, 1, 0, 0,
                lo, lo + interval '30 minutes', ids[10], ids[11], ids[12], ids[13], ids[14], 6000000042, lo);
            IF n NOT IN (22, 26) AND ops.append_audit_export_queued(t, ids[n], ids[15]::text) IS DISTINCT FROM 1 THEN
                RAISE EXCEPTION 'Expected one V014 append for job %', n;
            END IF;
        END LOOP;
        IF t = tenant_a THEN
            SELECT a.* INTO STRICT proof FROM ops.audit_record AS a WHERE a.tenant_id = t AND a.id = job;
            -- Synthetic wrong company. No chain reconstruction; V015 matches the
            -- fixed evidence fields, not the audit chain or commit provenance.
            INSERT INTO ops.audit_record
            SELECT a.* FROM jsonb_populate_record(proof, jsonb_build_object('id', ids[26], 'seq', 26,
                'resource_ref', jsonb_build_object('jobId', ids[26], 'companyId', ids[19]))) AS a;
        END IF;
    END LOOP;

    lease_now := clock_timestamp();
    deadline := lease_now + interval '240 seconds';
    INSERT INTO ops.audit_export_attempt VALUES
        (tenant_b, job, attempt, worker, auth, 'AVAILABLE', lease_now - interval '1 second', lease_now + interval '299 seconds', NULL);
    PERFORM set_config('oa.tenant_id', tenant_a::text, true);
    INSERT INTO ops.audit_export_attempt VALUES
        (tenant_a, job, attempt, worker, auth, 'AVAILABLE', lease_now - interval '1 second', lease_now + interval '299 seconds', NULL),
        (tenant_a, ids[22], ids[32], worker, auth, 'AVAILABLE', lease_now - interval '1 second', lease_now + interval '299 seconds', NULL),
        (tenant_a, ids[23], ids[33], worker, auth, 'AVAILABLE', lease_now - interval '1 second', lease_now, NULL),
        (tenant_a, ids[24], ids[34], worker, auth, 'AVAILABLE', lease_now + interval '1 day', lease_now + interval '1 day 1 second', NULL),
        (tenant_a, ids[25], ids[35], worker, auth, 'AVAILABLE', lease_now - interval '1 second', lease_now + interval '299 seconds', NULL),
        (tenant_a, ids[26], ids[36], worker, auth, 'AVAILABLE', lease_now - interval '1 second', lease_now + interval '299 seconds', NULL),
        (tenant_a, ids[28], ids[38], worker, auth, 'AVAILABLE', lease_now - interval '1 second', lease_now + interval '299 seconds', NULL);
    UPDATE ops.audit_export_attempt AS a SET state = 'REVOKED' WHERE a.tenant_id = tenant_a AND a.job_id = ids[25];
    IF NOT FOUND THEN RAISE EXCEPTION 'Expected single owner revocation'; END IF;
    SELECT a.* INTO STRICT original FROM ops.audit_export_attempt AS a WHERE a.tenant_id = tenant_a AND a.job_id = job;

    FOR test IN SELECT * FROM (VALUES
        ('audit_export_attempt_pkey', jsonb_build_object('attempt_id', ids[41])),
        ('audit_export_attempt_tenant_attempt_key', jsonb_build_object('job_id', ids[27])),
        ('audit_export_attempt_job_fk', jsonb_build_object('job_id', ids[41], 'attempt_id', ids[41])),
        ('audit_export_attempt_initial_state', jsonb_build_object('job_id', ids[27], 'attempt_id', ids[41], 'state', 'REVOKED')),
        ('audit_export_attempt_initial_state', jsonb_build_object('job_id', ids[27], 'attempt_id', ids[41], 'state', 'CONSUMED', 'consumed_at', lease_now)),
        ('audit_export_attempt_nonnil', jsonb_build_object('job_id', ids[27], 'attempt_id', nil_id)),
        ('audit_export_attempt_window', jsonb_build_object('job_id', ids[27], 'attempt_id', ids[41], 'available_until', 'infinity')),
        ('audit_export_attempt_window', jsonb_build_object('job_id', ids[27], 'attempt_id', ids[41], 'available_from', '-infinity')),
        ('audit_export_attempt_window', jsonb_build_object('job_id', ids[27], 'attempt_id', ids[41], 'available_until', original.available_from)),
        ('audit_export_attempt_window', jsonb_build_object('job_id', ids[27], 'attempt_id', ids[41],
            'available_until', original.available_until + interval '1 microsecond')),
        ('audit_export_attempt_window', jsonb_build_object('job_id', ids[27], 'attempt_id', ids[41],
            'available_from', timestamptz '0001-01-01 00:00:00+00' - interval '1 microsecond',
            'available_until', timestamptz '0001-01-01 00:00:00+00')),
        ('audit_export_attempt_window', jsonb_build_object('job_id', ids[27], 'attempt_id', ids[41],
            'available_from', timestamptz '9999-12-31 23:59:59.999999+00', 'available_until', timestamptz '10000-01-01 00:00:00+00'))
    ) AS v(expected_constraint, changes) LOOP
        BEGIN
            INSERT INTO ops.audit_export_attempt
            SELECT a.* FROM jsonb_populate_record(original, test.changes) AS a;
            RAISE EXCEPTION 'Missing constraint %', test.expected_constraint;
        EXCEPTION WHEN integrity_constraint_violation THEN
            GET STACKED DIAGNOSTICS actual_constraint = CONSTRAINT_NAME;
            IF actual_constraint IS DISTINCT FROM test.expected_constraint THEN RAISE; END IF;
        END;
    END LOOP;

    FOR test IN SELECT * FROM (VALUES
        ('wrong attempt', tenant_a::text, tenant_a, job, ids[41], worker, auth, deadline),
        ('wrong service', tenant_a::text, tenant_a, job, attempt, ids[41], auth, deadline),
        ('wrong authentication revision', tenant_a::text, tenant_a, job, attempt, worker, ids[41], deadline),
        ('expired deadline', tenant_a::text, tenant_a, job, attempt, worker, auth, clock_timestamp()),
        ('null deadline', tenant_a::text, tenant_a, job, attempt, worker, auth, NULL::timestamptz),
        ('infinite deadline', tenant_a::text, tenant_a, job, attempt, worker, auth, 'infinity'::timestamptz),
        ('out-of-range deadline', tenant_a::text, tenant_a, job, attempt, worker, auth, timestamptz '10000-01-01 00:00:00+00'),
        ('missing audit', tenant_a::text, tenant_a, ids[22], ids[32], worker, auth, deadline),
        ('expired lease', tenant_a::text, tenant_a, ids[23], ids[33], worker, auth, deadline),
        ('future lease', tenant_a::text, tenant_a, ids[24], ids[34], worker, auth, deadline),
        ('revoked attempt', tenant_a::text, tenant_a, ids[25], ids[35], worker, auth, deadline),
        ('wrong-company audit', tenant_a::text, tenant_a, ids[26], ids[36], worker, auth, deadline),
        ('missing attempt', tenant_a::text, tenant_a, ids[27], ids[37], worker, auth, deadline),
        ('foreign argument tenant', tenant_a::text, tenant_b, job, attempt, worker, auth, deadline),
        ('foreign binding', tenant_b::text, tenant_a, job, attempt, worker, auth, deadline),
        ('unbound tenant', '', tenant_a, job, attempt, worker, auth, deadline),
        ('malformed binding', 'not-a-uuid', tenant_a, job, attempt, worker, auth, deadline),
        ('nil attempt', tenant_a::text, tenant_a, job, nil_id, worker, auth, deadline),
        ('null worker', tenant_a::text, tenant_a, job, attempt, NULL::uuid, auth, deadline)
    ) AS v(label, binding, tenant_id, job_id, attempt_id, service_id, auth_revision, until_at) LOOP
        PERFORM set_config('oa.tenant_id', test.binding, true);
        IF ops.consume_audit_export_attempt(test.tenant_id, test.job_id, test.attempt_id, test.service_id,
                test.auth_revision, test.until_at) IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION 'Unexpected consumption: %', test.label;
        END IF;
    END LOOP;
    PERFORM set_config('oa.tenant_id', '', true);
    IF EXISTS (SELECT FROM ops.audit_export_attempt) THEN
        RAISE EXCEPTION 'Unbound owner sees attempt data despite FORCE RLS';
    END IF;
    PERFORM set_config('oa.tenant_id', tenant_a::text, true);
    IF EXISTS (SELECT FROM ops.audit_export_attempt AS a WHERE a.tenant_id = tenant_b) THEN
        RAISE EXCEPTION 'Bound owner sees foreign-tenant attempt data';
    END IF;
    UPDATE ops.audit_export_attempt AS a SET state = 'REVOKED' WHERE a.tenant_id = tenant_b AND a.job_id = job;
    IF FOUND THEN RAISE EXCEPTION 'Bound owner updated a foreign-tenant attempt'; END IF;
    SELECT a.* INTO STRICT saved FROM ops.audit_export_attempt AS a WHERE a.tenant_id = tenant_a AND a.job_id = job;
    IF saved IS DISTINCT FROM original OR EXISTS (
        SELECT FROM ops.audit_export_attempt AS a WHERE a.tenant_id = tenant_a
          AND (a.consumed_at IS NOT NULL OR a.state <> CASE WHEN a.job_id = ids[25] THEN 'REVOKED' ELSE 'AVAILABLE' END)
    ) THEN RAISE EXCEPTION 'Failed consume changed an attempt'; END IF;

    -- Exercise the JDBC row-lock shape under owner UPDATE RLS. Then only the
    -- exact tuple may transition, with the stored timestamp inside both bounds.
    PERFORM 1 FROM ops.audit_export_attempt AS a WHERE a.tenant_id = tenant_a AND a.job_id = job
      AND a.attempt_id = attempt AND a.service_id = worker AND a.authentication_revision = auth AND a.state = 'AVAILABLE'
    FOR UPDATE OF a NOWAIT;
    IF NOT FOUND OR ops.consume_audit_export_attempt(tenant_a, job, attempt, worker, auth, deadline) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Exact queued and prelocked attempt did not consume once';
    END IF;
    SELECT a.* INTO STRICT saved FROM ops.audit_export_attempt AS a WHERE a.tenant_id = tenant_a AND a.job_id = job;
    IF saved.state <> 'CONSUMED' OR saved.consumed_at IS NULL OR saved.consumed_at < original.available_from
       OR saved.consumed_at >= least(original.available_until, deadline) THEN
        RAISE EXCEPTION 'Invalid saved consumption time or state';
    END IF;
    IF ops.consume_audit_export_attempt(tenant_a, job, attempt, worker, auth, deadline) IS DISTINCT FROM 0
       OR ops.consume_audit_export_attempt(tenant_a, ids[23], ids[33], worker, auth, deadline) IS DISTINCT FROM 0
       OR NOT EXISTS (SELECT FROM ops.audit_export_attempt AS a WHERE a IS NOT DISTINCT FROM saved) THEN
        RAISE EXCEPTION 'Consumed or expired attempt replay was not inert';
    END IF;

    FOR test IN SELECT * FROM (VALUES
        ('audit_export_attempt_immutable', format('UPDATE ops.audit_export_attempt SET available_until = available_until + interval ''1 second'', state = ''REVOKED'' WHERE job_id = %L', ids[23])),
        ('audit_export_attempt_immutable', format('UPDATE ops.audit_export_attempt SET service_id = %L, state = ''REVOKED'' WHERE job_id = %L', ids[41], ids[24])),
        ('audit_export_attempt_transition', format('UPDATE ops.audit_export_attempt SET state = ''AVAILABLE'', consumed_at = NULL WHERE job_id = %L', job)),
        ('audit_export_attempt_transition', format('UPDATE ops.audit_export_attempt SET state = ''AVAILABLE'' WHERE job_id = %L', ids[25])),
        ('audit_export_attempt_no_removal', format('DELETE FROM ops.audit_export_attempt WHERE job_id = %L', job)),
        ('audit_export_attempt_no_removal', 'TRUNCATE ops.audit_export_attempt')
    ) AS v(expected_constraint, probe) LOOP
        BEGIN
            EXECUTE test.probe;
            RAISE EXCEPTION 'Missing mutation guard %', test.expected_constraint;
        EXCEPTION WHEN check_violation THEN
            GET STACKED DIAGNOSTICS actual_constraint = CONSTRAINT_NAME;
            IF actual_constraint IS DISTINCT FROM test.expected_constraint THEN RAISE; END IF;
        END;
    END LOOP;
    BEGIN
        INSERT INTO ops.audit_export_attempt
        SELECT a.* FROM jsonb_populate_record(original, jsonb_build_object('attempt_id', ids[41])) AS a;
        RAISE EXCEPTION 'Consumed job accepted a replacement attempt';
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS actual_constraint = CONSTRAINT_NAME;
        IF actual_constraint <> 'audit_export_attempt_pkey' THEN RAISE; END IF;
    END;

    BEGIN
        IF ops.consume_audit_export_attempt(tenant_a, ids[28], ids[38], worker, auth, deadline) IS DISTINCT FROM 1 THEN
            RAISE EXCEPTION 'Expected a rollbackable consumption';
        END IF;
        RAISE SQLSTATE 'ZX016' USING MESSAGE = 'Synthetic enclosing rollback';
    EXCEPTION WHEN SQLSTATE 'ZX016' THEN NULL;
    END;
    IF NOT EXISTS (SELECT FROM ops.audit_export_attempt AS a WHERE a.tenant_id = tenant_a AND a.job_id = ids[28]
                   AND a.state = 'AVAILABLE' AND a.consumed_at IS NULL) THEN
        RAISE EXCEPTION 'Consumption survived an enclosing rollback';
    END IF;

    PERFORM set_config('oa.tenant_id', tenant_b::text, true);
    IF NOT EXISTS (SELECT FROM ops.audit_export_attempt AS a WHERE a.tenant_id = tenant_b AND a.job_id = job
                   AND a.attempt_id = attempt AND a.state = 'AVAILABLE' AND a.consumed_at IS NULL) THEN
        RAISE EXCEPTION 'Tenant A consumption affected tenant B';
    END IF;
    BEGIN
        INSERT INTO ops.audit_export_attempt
        SELECT a.* FROM jsonb_populate_record(original, jsonb_build_object('tenant_id', tenant_b,
            'job_id', ids[27], 'attempt_id', ids[41])) AS a;
        RAISE EXCEPTION 'Foreign-tenant job satisfied attempt FK';
    EXCEPTION WHEN foreign_key_violation THEN
        GET STACKED DIAGNOSTICS actual_constraint = CONSTRAINT_NAME;
        IF actual_constraint <> 'audit_export_attempt_job_fk' THEN RAISE; END IF;
    END;
END $fixture$;
\endif
ROLLBACK;
