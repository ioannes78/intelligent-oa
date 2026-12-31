-- NOT-RUN. After V015, run with psql -X as the dedicated owner in an authorized,
-- disposable PostgreSQL 17 database. Synthetic fixtures are rolled back.
-- This exercises same-transaction visibility, not proof of commit or authority.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $fixture$
DECLARE
    f CONSTANT regprocedure := 'ops.has_audit_export_queue_proof(uuid,uuid)'::regprocedure;
    ids CONSTANT uuid[] := ARRAY(SELECT ('3a150000-0000-4000-8000-' || lpad(k::text, 12, '0'))::uuid
                                  FROM generate_series(1, 32) AS s(k) ORDER BY k);
    t CONSTANT uuid := ids[1];
    job CONSTANT uuid := ids[2];
    co CONSTANT uuid := ids[3];
    person CONSTANT uuid := ids[6];
    nil_id CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    lo CONSTANT timestamptz := statement_timestamp() - interval '1 hour';
    revision CONSTANT bigint := 6000000042;
    q ops.audit_export_job%ROWTYPE;
    a ops.audit_record%ROWTYPE;
    test record;
BEGIN
    IF current_user <> session_user OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) OR NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = f AND proowner = current_user::regrole::oid
          AND NOT prosecdef AND NOT proretset AND provolatile = 's' AND prorettype = 'boolean'::regtype
          AND proconfig = ARRAY['search_path=pg_catalog', 'row_security=on']
    ) OR has_function_privilege('oa_runtime', f, 'EXECUTE') THEN
        RAISE EXCEPTION 'Expected the dedicated owner and an owner-only scalar STABLE SECURITY INVOKER proof';
    END IF;

    PERFORM set_config('oa.tenant_id', t::text, true);
    INSERT INTO iam.tenant (id, code, name, state, effective_from)
    VALUES (t, 'SYN-V015', 'Synthetic queue proof tenant', 'ACTIVE', lo);
    INSERT INTO iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
    VALUES (t, co, 'SYN-C', 'Synthetic company', 'ACTIVE', person, 'FIXTURE', person, 'FIXTURE');
    INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
    VALUES (t, ids[4], co, 'SYN-D', 'Synthetic department', 'ACTIVE', person, 'FIXTURE', person, 'FIXTURE');
    INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
    VALUES (t, ids[5], co, 'SYN-P', 'Synthetic position', 'ACTIVE', person, 'FIXTURE', person, 'FIXTURE');
    INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
    VALUES (t, person, 'SYN-1', 'Synthetic requester', 'ACTIVE', person, 'FIXTURE', person, 'FIXTURE');
    INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
    VALUES (t, ids[7], person, 'https://fixture.invalid/v015', 'synthetic', 'ACTIVE', person, 'FIXTURE', person, 'FIXTURE');
    INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag, valid_from, state,
                                 created_by, created_actor_type, updated_by, updated_actor_type)
    VALUES (t, ids[8], person, co, ids[4], ids[5], false, lo, 'ACTIVE', person, 'FIXTURE', person, 'FIXTURE');

    INSERT INTO ops.audit_export_job (tenant_id, requested_account_id, requested_appointment_id, command_key, id,
        requested_person_id, requested_session_id, company_id, context_version, account_epoch, tenant_epoch,
        window_from, window_to, approval_ref, approval_version, approver_person_id, read_version, export_version,
        export_policy_revision, queued_at)
    VALUES (t, ids[7], ids[8], 'Valid', job, person, ids[9], co, 1, 0, 0, lo, lo + interval '30 minutes',
        ids[10], ids[11], ids[12], ids[13], ids[14], revision, lo)
    RETURNING * INTO q;
    IF ops.has_audit_export_queue_proof(t, job) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'A queue row without audit must not match';
    END IF;
    IF ops.append_audit_export_queued(t, job, ids[15]::text) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected one V014 append';
    END IF;
    IF ops.has_audit_export_queue_proof(t, job) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'An exact queue and V014 append must match';
    END IF;
    SELECT ar.* INTO STRICT a FROM ops.audit_record AS ar WHERE ar.tenant_id = t AND ar.id = job;

    -- Isolate each mismatch with a distinct ID. These direct synthetic audit
    -- fixtures need no chain recomputation: the predicate is not a chain check.
    FOR test IN SELECT * FROM (VALUES
        (16, 'audit only', '{}'::jsonb),
        (17, 'wrong numeric revision', jsonb_build_object('policy_version', revision + 1)),
        (18, 'wrong company', jsonb_build_object('resource_ref', jsonb_build_object('jobId', ids[18], 'companyId', ids[32]))),
        (19, 'extra JSON key', jsonb_build_object('resource_ref', jsonb_build_object('jobId', ids[19], 'companyId', co, 'extra', true))),
        (20, 'wrong job reference', jsonb_build_object('resource_ref', jsonb_build_object('jobId', job, 'companyId', co))),
        (21, 'audit before queue', jsonb_build_object('occurred_at', lo - interval '1 microsecond')),
        (22, 'different stream', '{"stream_key":"identity-v1"}'),
        (23, 'different account', jsonb_build_object('actor_id', ids[32])),
        (24, 'no appointment', '{"assignment_id":null}'),
        (25, 'different actor type', '{"actor_type":"SERVICE"}'),
        (26, 'different action', '{"action_code":"audit.read"}'),
        (27, 'different outcome', '{"outcome":"DENY"}'),
        (28, 'different reason', '{"reason_code":"ACCESS_DENIED"}')
    ) AS v(n, label, changes) LOOP
        IF test.n <> 16 THEN
            INSERT INTO ops.audit_export_job
            SELECT j.* FROM jsonb_populate_record(q, jsonb_build_object('id', ids[test.n], 'command_key', 'Mismatch' || test.n)) AS j;
        END IF;
        INSERT INTO ops.audit_record
        SELECT ar.* FROM jsonb_populate_record(a, jsonb_build_object('id', ids[test.n], 'seq', test.n,
            'resource_ref', jsonb_build_object('jobId', ids[test.n], 'companyId', co)) || test.changes) AS ar;
        IF ops.has_audit_export_queue_proof(t, ids[test.n]) IS DISTINCT FROM false THEN
            RAISE EXCEPTION 'Unexpected match for %', test.label;
        END IF;
    END LOOP;

    FOR test IN SELECT * FROM (VALUES
        ('foreign binding', ids[32]::text, t, job), ('unbound', '', t, job), ('malformed binding', 'not-a-uuid', t, job),
        ('nil tenant', nil_id::text, nil_id, job), ('nil job', t::text, t, nil_id),
        ('null tenant', t::text, NULL::uuid, job), ('null job', t::text, t, NULL::uuid)
    ) AS v(label, binding, tenant_id, job_id) LOOP
        PERFORM set_config('oa.tenant_id', test.binding, true);
        IF ops.has_audit_export_queue_proof(test.tenant_id, test.job_id) IS DISTINCT FROM false THEN
            RAISE EXCEPTION 'Unexpected match for %', test.label;
        END IF;
    END LOOP;
END $fixture$;
ROLLBACK;
