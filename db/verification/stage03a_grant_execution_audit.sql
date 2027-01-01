-- NOT-RUN. Synthetic rollback only, in a disposable authorized OA database,
-- connected directly as the dedicated migration owner after V011. Single session:
-- does not verify concurrency, authority, receipts, Outbox, or TX-01 integration.
-- After V012, opt in with psql -v oa_verify_v011_v012=on to also verify the
-- read projection against these actual V011 appends before rolling back.
\set ON_ERROR_STOP on
\if :{?oa_verify_v011_v012}
\else
\set oa_verify_v011_v012 off
\endif
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
SET LOCAL TIME ZONE 'Pacific/Honolulu';
\if :oa_verify_v011_v012
SET LOCAL oa.verify_v011_v012 = 'on';
\else
SET LOCAL oa.verify_v011_v012 = 'off';
\endif

DO $acl$
DECLARE
    grant_audit CONSTANT regprocedure := 'ops.append_grant_execution_audit(uuid,uuid,uuid,uuid,bigint,text)'::regprocedure;
    org_audit CONSTANT regprocedure := 'ops.append_org_audit(uuid,uuid,uuid,text,uuid,bigint,bigint,text,text,text)'::regprocedure;
    identity_audit CONSTANT regprocedure := 'ops.append_identity_audit(uuid,uuid,uuid,text,uuid,bigint,text,text,text)'::regprocedure;
    audit_table CONSTANT regclass := 'ops.audit_record'::regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Verifier requires the direct dedicated non-BYPASSRLS migration owner';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = grant_audit AND proowner = current_user::regrole
          AND NOT prosecdef AND provolatile = 'v' AND prorettype = 'integer'::regtype
          AND ARRAY['search_path=pg_catalog', 'row_security=on'] <@ proconfig
    ) OR NOT has_function_privilege(current_user, grant_audit, 'EXECUTE')
      OR has_function_privilege('oa_runtime', grant_audit, 'EXECUTE') OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid IN (grant_audit, org_audit) AND acl.grantee <> p.proowner
    ) THEN
        RAISE EXCEPTION 'Expected an owner-only, volatile SECURITY INVOKER grant audit function';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_proc WHERE oid = org_audit AND proowner = current_user::regrole AND NOT prosecdef)
       OR has_function_privilege('oa_runtime', org_audit, 'EXECUTE')
       OR NOT EXISTS (SELECT FROM pg_proc WHERE oid = identity_audit AND proowner = current_user::regrole AND prosecdef)
       OR NOT has_function_privilege('oa_runtime', identity_audit, 'EXECUTE') OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = identity_audit AND acl.grantee <> p.proowner
          AND (acl.grantee <> 'oa_runtime'::regrole OR acl.is_grantable)
    ) THEN
        RAISE EXCEPTION 'Expected existing identity and organization audit security and grants';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_class WHERE oid = audit_table AND relowner = current_user::regrole
                    AND relrowsecurity AND relforcerowsecurity)
       OR has_any_column_privilege('oa_runtime', audit_table, 'SELECT, INSERT, UPDATE, REFERENCES')
       OR has_table_privilege('oa_runtime', audit_table, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') OR EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = audit_table AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = audit_table AND acl.grantee <> current_user::regrole::oid
    ) THEN
        RAISE EXCEPTION 'Expected the existing owner-only audit table with FORCE RLS';
    END IF;
END $acl$;

DO $fixture$
DECLARE
    t CONSTANT uuid := '3a110000-0000-4000-8000-000000000001';
    other_t CONSTANT uuid := '3a110000-0000-4000-8000-000000000002';
    c CONSTANT uuid := '3a110000-0000-4000-8000-000000000003';
    d CONSTANT uuid := '3a110000-0000-4000-8000-000000000004';
    pos CONSTANT uuid := '3a110000-0000-4000-8000-000000000005';
    requester CONSTANT uuid := '3a110000-0000-4000-8000-000000000006';
    beneficiary CONSTANT uuid := '3a110000-0000-4000-8000-000000000007';
    approver CONSTANT uuid := '3a110000-0000-4000-8000-000000000008';
    executor CONSTANT uuid := '3a110000-0000-4000-8000-000000000009';
    beneficiary_ap CONSTANT uuid := '3a110000-0000-4000-8000-00000000000a';
    executor_ap CONSTANT uuid := '3a110000-0000-4000-8000-00000000000b';
    approver_ap CONSTANT uuid := '3a110000-0000-4000-8000-00000000000c';
    executor_acct CONSTANT uuid := '3a110000-0000-4000-8000-00000000000d';
    approver_acct CONSTANT uuid := '3a110000-0000-4000-8000-00000000000e';
    foreign_acct CONSTANT uuid := '3a110000-0000-4000-8000-00000000000f';
    grant_id CONSTANT uuid := '3a110000-0000-4000-8000-000000000010';
    collision_grant CONSTANT uuid := '3a110000-0000-4000-8000-000000000011';
    ref CONSTANT uuid := '3a110000-0000-4000-8000-000000000012';
    role_release CONSTANT uuid := '3a110000-0000-4000-8000-000000000013';
    org_id CONSTANT uuid := '3a110000-0000-4000-8000-000000000014';
    identity_id CONSTANT uuid := '3a110000-0000-4000-8000-000000000015';
    late_org_id CONSTANT uuid := '3a110000-0000-4000-8000-000000000016';
    missing_id CONSTANT uuid := '3a110000-0000-4000-8000-000000000017';
    trace CONSTANT text := '3a110000-abcd-4000-8000-000000000099';
    requests CONSTANT uuid[] := ARRAY(SELECT ('3a110000-0000-4000-8000-00000000010' || n)::uuid
                                       FROM generate_series(1,4) AS s(n) ORDER BY n);
    approvals CONSTANT uuid[] := ARRAY(SELECT ('3a110000-0000-4000-8000-00000000020' || n)::uuid
                                        FROM generate_series(1,4) AS s(n) ORDER BY n);
    executions CONSTANT uuid[] := ARRAY(SELECT ('3a110000-0000-4000-8000-00000000030' || n)::uuid
                                         FROM generate_series(1,4) AS s(n) ORDER BY n);
    lo CONSTANT timestamptz := statement_timestamp() - interval '2 minutes';
    hi CONSTANT timestamptz := statement_timestamp() + interval '30 minutes';
    genesis CONSTANT bytea := decode(repeat('00', 32), 'hex');
    fixture_t uuid;
    actor uuid;
    bad record;
    a ops.audit_record%ROWTYPE;
    n integer;
    prior bytea;
    expected_refs jsonb;
    failed_constraint text;
BEGIN
    -- Both tenants use the same issue/grant/actor IDs. Each has its own stream.
    FOREACH fixture_t IN ARRAY ARRAY[t, other_t] LOOP
        PERFORM set_config('oa.tenant_id', fixture_t::text, true);
        INSERT INTO iam.tenant(id, code, name, state, effective_from, authz_epoch)
        VALUES (fixture_t, 'SYN-V011-' || fixture_t::text, 'Synthetic audit tenant', 'ACTIVE', lo, 23);
        INSERT INTO iam.company(tenant_id,id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,c,'SYN-C','Synthetic company','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        INSERT INTO iam.department(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,d,c,'SYN-D','Synthetic department','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        INSERT INTO iam.position(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,pos,c,'SYN-P','Synthetic position','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        INSERT INTO iam.person(tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        SELECT fixture_t, f.id, f.code, f.code, 'ACTIVE', requester,'FIXTURE',requester,'FIXTURE'
        FROM (VALUES (requester,'SYN-REQUESTER'), (beneficiary,'SYN-BENEFICIARY'),
                     (approver,'SYN-APPROVER'), (executor,'SYN-EXECUTOR')) AS f(id,code);
        INSERT INTO iam.appointment(tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,state,
                                    created_by,created_actor_type,updated_by,updated_actor_type)
        SELECT fixture_t, f.id, f.person, c,d,pos,false,lo,'ACTIVE',requester,'FIXTURE',requester,'FIXTURE'
        FROM (VALUES (beneficiary_ap,beneficiary), (executor_ap,executor), (approver_ap,approver)) AS f(id,person);
        actor := CASE WHEN fixture_t = t THEN approver_acct ELSE foreign_acct END;
        INSERT INTO iam.account(tenant_id,id,person_id,issuer,subject,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,executor_acct,executor,'https://fixture.invalid/v011','syn-executor','ACTIVE',requester,'FIXTURE',requester,'FIXTURE'),
               (fixture_t,actor,approver,'https://fixture.invalid/v011','syn-approver','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');

        -- 1: actual issue; 2: actual revoke; 3: alternate ISSUE for the same grant
        -- with a detached seq-2; 4: another grant whose audit ID will collide.
        FOR i IN 1..(CASE WHEN fixture_t = t THEN 4 ELSE 1 END) LOOP
            INSERT INTO iam.grant_review_request(tenant_id,id,requester_person_id,beneficiary_appointment_id,beneficiary_person_id,
                        proposal_type,proposed_grant_id,expected_grant_version,proposal_ref,proposal_version,requested_at)
            VALUES (fixture_t,requests[i],requester,beneficiary_ap,beneficiary,
                    CASE WHEN i=2 THEN 'REVOKE' ELSE 'ISSUE' END,
                    CASE WHEN i=4 THEN collision_grant ELSE grant_id END,
                    CASE WHEN i=2 THEN 0 ELSE NULL END,ref,i,lo);
            INSERT INTO iam.grant_proposal(tenant_id,request_id,proposal_ref,proposal_version,company_id,
                                           published_role_release_id,purpose,valid_from,valid_to)
            VALUES (fixture_t,requests[i],ref,i,c,role_release,'Synthetic.Term.Not.For.Audit',lo,hi);
            INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                        proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
            VALUES (fixture_t,requests[i],1,approvals[i],NULL,ref,i,'grant.approve',approver,3,lo);
        END LOOP;
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (fixture_t,requests[1],2,executions[1],approvals[1],ref,1,'grant.activate',executor,41,lo);
        INSERT INTO iam.versioned_grant(tenant_id,id,row_version,state,issue_request_id,issue_transition_id)
        VALUES (fixture_t,grant_id,0,'ACTIVE',requests[1],executions[1]);
        IF fixture_t = other_t THEN
            UPDATE iam.tenant SET authz_epoch = 24 WHERE id = fixture_t AND authz_epoch = 23;
            IF NOT FOUND OR ops.append_grant_execution_audit(fixture_t,executions[1],executor_acct,executor_ap,24,trace)
                           IS DISTINCT FROM 1 THEN
                RAISE EXCEPTION 'Second tenant issue/audit did not confirm';
            END IF;
        END IF;
    END LOOP;

    PERFORM set_config('oa.tenant_id', t::text, true);
    PERFORM ops.append_identity_audit(executions[4],executor_acct,NULL,'profile.read',NULL,7,'ALLOW','AUTHORIZED',trace);
    PERFORM ops.append_org_audit(org_id,executor_acct,executor_ap,'org.update',c,0,7,'ALLOW','AUTHORIZED',trace);
    BEGIN
        PERFORM ops.append_grant_execution_audit(t,executions[1],executor_acct,executor_ap,24,trace);
        RAISE EXCEPTION 'Audit accepted before the tenant epoch advanced';
    EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
    END;
    UPDATE iam.tenant SET authz_epoch = 24 WHERE id = t AND authz_epoch = 23;
    IF NOT FOUND THEN RAISE EXCEPTION 'Synthetic issue epoch CAS failed'; END IF;
    INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
    VALUES (t,requests[3],2,executions[3],approvals[3],ref,3,'grant.activate',executor,43,lo);

    FOR bad IN SELECT * FROM (VALUES
        ('unbound', '', t, executions[1], executor_acct, executor_ap, 24, trace, '42501'),
        ('wrong tenant', other_t::text, t, executions[1], executor_acct, executor_ap, 24, trace, '42501'),
        ('null input tenant', t::text, NULL, executions[1], executor_acct, executor_ap, 24, trace, '42501'),
        ('different actor person', t::text, t, executions[1], approver_acct, approver_ap, 24, trace, '42501'),
        ('foreign actor', t::text, t, executions[1], foreign_acct, executor_ap, 24, trace, '42501'),
        ('mismatched appointment', t::text, t, executions[1], executor_acct, beneficiary_ap, 24, trace, '42501'),
        ('prior epoch', t::text, t, executions[1], executor_acct, executor_ap, 23, trace, '55000'),
        ('zero epoch', t::text, t, executions[1], executor_acct, executor_ap, 0, trace, '22023'),
        ('unknown execution', t::text, t, missing_id, executor_acct, executor_ap, 24, trace, '55000'),
        ('sequence one', t::text, t, approvals[1], executor_acct, executor_ap, 24, trace, '55000'),
        ('detached sequence two', t::text, t, executions[3], executor_acct, executor_ap, 24, trace, '55000'),
        ('uppercase trace', t::text, t, executions[1], executor_acct, executor_ap, 24, upper(trace), '22023'),
        ('non-UUID trace', t::text, t, executions[1], executor_acct, executor_ap, 24, 'synthetic body', '22023'),
        ('trailing newline', t::text, t, executions[1], executor_acct, executor_ap, 24, trace || chr(10), '22023')
    ) AS tests(label, binding, tenant_id, execution_id, account_id, appointment_id, epoch, trace_id, expected_state) LOOP
        PERFORM set_config('oa.tenant_id', bad.binding, true);
        BEGIN
            PERFORM ops.append_grant_execution_audit(bad.tenant_id,bad.execution_id,bad.account_id,
                                                     bad.appointment_id,bad.epoch,bad.trace_id);
        EXCEPTION WHEN OTHERS THEN
            IF SQLSTATE <> bad.expected_state THEN RAISE; END IF;
            CONTINUE;
        END;
        RAISE EXCEPTION 'Expected rejection for %', bad.label;
    END LOOP;

    BEGIN
        DELETE FROM iam.org_write_guard WHERE tenant_id = t;
        IF NOT FOUND THEN RAISE EXCEPTION 'Synthetic fixture is missing its original guard'; END IF;
        PERFORM ops.append_grant_execution_audit(t,executions[1],executor_acct,executor_ap,24,trace);
        RAISE EXCEPTION 'Audit accepted without the tenant guard';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        GET STACKED DIAGNOSTICS failed_constraint = CONSTRAINT_NAME;
        IF failed_constraint IS DISTINCT FROM 'org_write_guard_present' THEN RAISE; END IF;
        -- This enclosing test block has rolled the synthetic guard deletion back.
    END;
    UPDATE iam.tenant SET state = 'SUSPENDED' WHERE id = t;
    BEGIN
        PERFORM ops.append_grant_execution_audit(t,executions[1],executor_acct,executor_ap,24,trace);
        RAISE EXCEPTION 'Audit accepted for a suspended tenant';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    UPDATE iam.tenant SET state = 'ACTIVE', effective_to = lo + interval '1 second' WHERE id = t;
    BEGIN
        PERFORM ops.append_grant_execution_audit(t,executions[1],executor_acct,executor_ap,24,trace);
        RAISE EXCEPTION 'Audit accepted after the tenant effective window';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    UPDATE iam.tenant SET effective_from = hi, effective_to = NULL WHERE id = t;
    BEGIN
        PERFORM ops.append_grant_execution_audit(t,executions[1],executor_acct,executor_ap,24,trace);
        RAISE EXCEPTION 'Audit accepted before the tenant effective window';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    UPDATE iam.tenant SET effective_from = lo WHERE id = t;
    IF ops.append_grant_execution_audit(t,executions[1],executor_acct,executor_ap,24,trace) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Grant issue audit did not confirm';
    END IF;
    BEGIN
        PERFORM ops.append_grant_execution_audit(t,executions[1],executor_acct,executor_ap,24,trace);
        RAISE EXCEPTION 'Duplicate grant issue audit succeeded';
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS failed_constraint = CONSTRAINT_NAME;
        IF failed_constraint IS DISTINCT FROM 'audit_record_pkey' THEN RAISE; END IF;
    END;

    INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
    VALUES (t,requests[2],2,executions[2],approvals[2],ref,2,'grant.revoke',executor,52,lo);
    BEGIN
        PERFORM ops.append_grant_execution_audit(t,executions[2],executor_acct,executor_ap,24,trace);
        RAISE EXCEPTION 'Audit accepted before the grant revoke CAS';
    EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
    END;
    UPDATE iam.versioned_grant SET row_version = row_version + 1, state = 'REVOKED',
           revoke_request_id = requests[2], revoke_transition_id = executions[2]
    WHERE tenant_id = t AND id = grant_id AND row_version = 0 AND state = 'ACTIVE';
    IF NOT FOUND THEN RAISE EXCEPTION 'Synthetic grant revoke CAS failed'; END IF;
    UPDATE iam.tenant SET authz_epoch = 25 WHERE id = t AND authz_epoch = 24;
    IF NOT FOUND THEN RAISE EXCEPTION 'Synthetic revoke epoch CAS failed'; END IF;
    BEGIN
        PERFORM ops.append_grant_execution_audit(t,executions[1],executor_acct,executor_ap,25,trace);
        RAISE EXCEPTION 'Historical issuance accepted after revocation';
    EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
    END;
    IF ops.append_grant_execution_audit(t,executions[2],executor_acct,executor_ap,25,trace) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Grant revoke audit did not confirm';
    END IF;

    -- Force an audit persistence error after all three tentative writes. Catch
    -- at the encompassing subtransaction, as a coordinator rolling back would.
    BEGIN
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (t,requests[4],2,executions[4],approvals[4],ref,4,'grant.activate',executor,64,lo);
        INSERT INTO iam.versioned_grant(tenant_id,id,row_version,state,issue_request_id,issue_transition_id)
        VALUES (t,collision_grant,0,'ACTIVE',requests[4],executions[4]);
        UPDATE iam.tenant SET authz_epoch = 26 WHERE id = t AND authz_epoch = 25;
        IF NOT FOUND THEN RAISE EXCEPTION 'Synthetic failing epoch CAS did not reach audit'; END IF;
        PERFORM ops.append_grant_execution_audit(t,executions[4],executor_acct,executor_ap,26,trace);
        RAISE EXCEPTION 'Collision with the existing identity audit ID was not rejected';
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS failed_constraint = CONSTRAINT_NAME;
        IF failed_constraint IS DISTINCT FROM 'audit_record_pkey' THEN RAISE; END IF;
    END;
    IF EXISTS (SELECT FROM iam.grant_review_transition AS j WHERE j.transition_id = executions[4])
       OR EXISTS (SELECT FROM iam.versioned_grant AS h WHERE h.id = collision_grant)
       OR (SELECT authz_epoch FROM iam.tenant WHERE id = t) IS DISTINCT FROM 25::bigint THEN
        RAISE EXCEPTION 'Tentative changes survived a failed audit in the same rollback scope';
    END IF;
    PERFORM ops.append_identity_audit(identity_id,executor_acct,NULL,'profile.read',NULL,7,'ALLOW','AUTHORIZED',trace);
    PERFORM ops.append_org_audit(late_org_id,executor_acct,executor_ap,'org.update',c,0,7,'ALLOW','AUTHORIZED',trace);

    -- Exact projected refs prove proposal terms and reason material did not
    -- enter the generic audit row. Separately reconstruct the V002 hash bytes.
    FOREACH fixture_t IN ARRAY ARRAY[t, other_t] LOOP
        PERFORM set_config('oa.tenant_id', fixture_t::text, true);
        IF EXISTS (SELECT FROM ops.audit_record AS r WHERE r.tenant_id <> fixture_t) THEN
            RAISE EXCEPTION 'Grant audit tenant isolation failed';
        END IF;
        prior := genesis;
        n := 0;
        FOR a IN SELECT r.* FROM ops.audit_record AS r WHERE r.stream_key = 'grant-execution-v1' ORDER BY r.seq LOOP
            n := n+1;
            expected_refs := jsonb_build_object('resourceId',grant_id,'rowVersion',n-1,'companyId',c,'approvalId',approvals[n]);
            IF (a.tenant_id, a.id, a.actor_type, a.actor_id, a.assignment_id, a.action_code, a.resource_ref,
                a.policy_version, a.outcome, a.reason_code, a.trace_id, a.seq, a.prev_hash, a.created_at, a.created_by, a.created_actor_type)
                IS DISTINCT FROM (fixture_t, executions[n], 'HUMAN', executor_acct, executor_ap,
                                  CASE WHEN n=1 THEN 'grant.activate' ELSE 'grant.revoke' END, expected_refs,
                                  CASE WHEN n=1 THEN 41 ELSE 52 END, 'ALLOW', 'AUTHORIZED', trace,
                                  n::bigint, prior, a.occurred_at, executor_acct, 'HUMAN') THEN
                RAISE EXCEPTION 'Unexpected grant audit projection or chain at sequence %', n;
            END IF;
            IF a.record_hash IS DISTINCT FROM sha256(convert_to(jsonb_build_array(
                'OA-AUDIT-V1', a.tenant_id, a.stream_key, a.seq, encode(prior, 'hex'),
                a.id, a.actor_id, a.assignment_id, a.actor_type, a.action_code, a.resource_ref, a.policy_version,
                a.outcome, a.reason_code, a.trace_id, to_char(a.occurred_at AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text, 'UTF8')) THEN
                RAISE EXCEPTION 'Grant audit OA-AUDIT-V1 hash mismatch at sequence %', n;
            END IF;
            prior := a.record_hash;
        END LOOP;
        IF n <> (CASE WHEN fixture_t = t THEN 2 ELSE 1 END) THEN
            RAISE EXCEPTION 'Wrong grant audit stream length';
        END IF;
    END LOOP;

    PERFORM set_config('oa.tenant_id', t::text, true);
    IF (SELECT count(*) FROM ops.audit_record) <> 6 OR NOT EXISTS (
        SELECT FROM ops.audit_record AS h JOIN ops.audit_record AS b ON h.tenant_id = b.tenant_id
        WHERE h.id = executions[4] AND b.id = identity_id AND h.seq = 1 AND b.seq = 2
          AND h.stream_key = 'identity-v1' AND b.stream_key = h.stream_key
          AND h.prev_hash = genesis AND b.prev_hash = h.record_hash
    ) OR NOT EXISTS (
        SELECT FROM ops.audit_record AS h JOIN ops.audit_record AS b ON h.tenant_id = b.tenant_id
        WHERE h.id = org_id AND b.id = late_org_id AND h.seq = 1 AND b.seq = 2
          AND h.stream_key = 'organization-v1' AND b.stream_key = h.stream_key
          AND h.prev_hash = genesis AND b.prev_hash = h.record_hash
    ) THEN
        RAISE EXCEPTION 'Existing audit streams did not retain their independent sequencing';
    END IF;

    IF current_setting('oa.verify_v011_v012') = 'on' THEN
        DECLARE
            first_at timestamptz;
            second_at timestamptz;
            projected jsonb[];
            other_event record;
        BEGIN
            SELECT event.occurred_at INTO STRICT first_at FROM ops.audit_record AS event WHERE event.id = executions[1];
            SELECT event.occurred_at INTO STRICT second_at FROM ops.audit_record AS event WHERE event.id = executions[2];
            SELECT array_agg(to_jsonb(r) - 'ordinality' ORDER BY r.ordinality) INTO projected
            FROM ops.read_grant_audit_page(t,c,lo,hi,NULL,NULL,3) WITH ORDINALITY AS r;
            IF projected IS DISTINCT FROM ARRAY[
                jsonb_build_object('tenant_id',t,'scoped_company',c,'id',executions[1],
                                   'action_code','grant.activate','outcome','ALLOW','occurred_at',first_at),
                jsonb_build_object('tenant_id',t,'scoped_company',c,'id',executions[2],
                                   'action_code','grant.revoke','outcome','ALLOW','occurred_at',second_at)
            ] THEN
                RAISE EXCEPTION 'V012 did not return exactly the two V011 events on the expected scope';
            END IF;

            IF (SELECT array_agg(r.id) FROM ops.read_grant_audit_page(t,c,lo,hi,first_at,executions[1],2) AS r)
                  IS DISTINCT FROM ARRAY[executions[2]]
               OR EXISTS (SELECT FROM ops.read_grant_audit_page(t,d,lo,hi,NULL,NULL,2)) THEN
                RAISE EXCEPTION 'V012 cursor or historical company scope failed on the V011 events';
            END IF;
            BEGIN
                PERFORM 1 FROM ops.read_grant_audit_page(other_t,c,lo,hi,NULL,NULL,2);
                RAISE EXCEPTION 'V012 accepted an unbound tenant with a reused V011 ID';
            EXCEPTION WHEN insufficient_privilege THEN NULL;
            END;
            PERFORM set_config('oa.tenant_id', other_t::text, true);
            SELECT * INTO STRICT other_event FROM ops.read_grant_audit_page(other_t,c,lo,hi,NULL,NULL,2);
            IF (other_event.tenant_id,other_event.scoped_company,other_event.id,other_event.action_code,other_event.outcome)
                  IS DISTINCT FROM (other_t,c::text,executions[1],'grant.activate'::text,'ALLOW'::text) THEN
                RAISE EXCEPTION 'V012 did not isolate the reused V011 ID within its own tenant';
            END IF;
            RAISE NOTICE 'PASS V011 to V012 projection, cursor, company scope, and tenant isolation';
        END;
    END IF;

    PERFORM set_config('oa.tenant_id', '', true);
    IF EXISTS (SELECT FROM ops.audit_record) THEN RAISE EXCEPTION 'Audit rows visible without a tenant'; END IF;
END $fixture$;
ROLLBACK;

BEGIN ISOLATION LEVEL REPEATABLE READ;
SET LOCAL search_path = pg_catalog;
DO $isolation$
BEGIN
    BEGIN
        PERFORM ops.append_grant_execution_audit(NULL,NULL,NULL,NULL,24,'3a110000-abcd-4000-8000-000000000099');
        RAISE EXCEPTION 'Grant audit accepted REPEATABLE READ';
    EXCEPTION WHEN SQLSTATE '25000' THEN NULL;
    END;
END $isolation$;
ROLLBACK;
