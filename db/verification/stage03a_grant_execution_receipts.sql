-- NOT-RUN. Use psql after V001–V010 in an authorized, disposable OA database.
-- Synthetic rollback only, direct dedicated migration owner. This single-session
-- fixture checks receipt constraints, isolation and immutability, not TX-01 or
-- authorization; it does not test two-connection lock contention.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $$
DECLARE rel constant regclass := 'ops.grant_execution_receipt'::regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Verifier requires the direct dedicated non-BYPASSRLS migration owner';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
          AND relkind = 'r' AND relpersistence = 'p' AND relrowsecurity AND relforcerowsecurity
    ) OR EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = rel AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = rel AND acl.grantee <> current_user::regrole::oid
    ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
        RAISE EXCEPTION 'Expected a durable owner-only FORCE RLS receipt table';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_policy WHERE polrelid = rel
        HAVING count(*) = 2
           AND count(*) FILTER (WHERE polcmd = 'a' AND polroles = ARRAY[current_user::regrole::oid]) = 1
           AND count(*) FILTER (WHERE polcmd = 'r' AND polroles = ARRAY[current_user::regrole::oid]) = 1
    ) THEN
        RAISE EXCEPTION 'Expected exactly one owner INSERT and one owner SELECT policy';
    END IF;
END $$;

-- Match SQLSTATE and constraint to avoid treating an unrelated rejection as a pass.
CREATE FUNCTION pg_temp.expect_grant_receipt_error(command text, expected_state text, expected_constraint text DEFAULT '')
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
DECLARE seen text;
BEGIN
    BEGIN
        EXECUTE command;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
        IF SQLSTATE <> expected_state OR seen IS DISTINCT FROM expected_constraint THEN RAISE; END IF;
        RETURN;
    END;
    RAISE EXCEPTION 'Expected receipt SQLSTATE % (%), but the command succeeded', expected_state, expected_constraint;
END $$;
REVOKE ALL ON FUNCTION pg_temp.expect_grant_receipt_error(text, text, text) FROM PUBLIC, oa_runtime;

DO $fixture$
DECLARE
    t constant uuid := '3a100000-0000-4000-8000-000000000001';
    other_t constant uuid := '3a100000-0000-4000-8000-000000000002';
    c constant uuid := '3a100000-0000-4000-8000-000000000003';
    d constant uuid := '3a100000-0000-4000-8000-000000000004';
    pos constant uuid := '3a100000-0000-4000-8000-000000000005';
    requester constant uuid := '3a100000-0000-4000-8000-000000000006';
    beneficiary constant uuid := '3a100000-0000-4000-8000-000000000007';
    approver constant uuid := '3a100000-0000-4000-8000-000000000008';
    executor constant uuid := '3a100000-0000-4000-8000-000000000009';
    beneficiary_ap constant uuid := '3a100000-0000-4000-8000-000000000010';
    executor_ap constant uuid := '3a100000-0000-4000-8000-000000000011';
    acct constant uuid := '3a100000-0000-4000-8000-000000000012';
    wrong_acct constant uuid := '3a100000-0000-4000-8000-000000000013';
    ref constant uuid := '3a100000-0000-4000-8000-000000000014';
    release_id constant uuid := '3a100000-0000-4000-8000-000000000015';
    g constant uuid := '3a100000-0000-4000-8000-000000000016';
    other_g constant uuid := '3a100000-0000-4000-8000-000000000017';
    reason constant uuid := '3a100000-0000-4000-8000-000000000018';
    nil constant uuid := '00000000-0000-0000-0000-000000000000';
    foreign_ap constant uuid := '3a100000-0000-4000-8000-000000000019';
    requests constant uuid[] := ARRAY(SELECT ('3a100000-0000-4000-8000-00000000010' || n)::uuid
                                     FROM generate_series(1,4) AS s(n) ORDER BY n);
    approvals constant uuid[] := ARRAY(SELECT ('3a100000-0000-4000-8000-00000000020' || n)::uuid
                                      FROM generate_series(1,4) AS s(n) ORDER BY n);
    executions constant uuid[] := ARRAY(SELECT ('3a100000-0000-4000-8000-00000000030' || n)::uuid
                                        FROM generate_series(1,4) AS s(n) ORDER BY n);
    now_at constant timestamptz := statement_timestamp() - interval '1 minute';
    end_at constant timestamptz := statement_timestamp() + interval '30 minutes';
    issue_key constant text := 'I' || repeat('a', 59) || '0._-';
    insert_sql constant text := 'INSERT INTO ops.grant_execution_receipt '
        '(tenant_id,account_id,appointment_id,command_key,request_id,grant_id,action_code,approval_id,'
        'expected_grant_version,reason_ref,execution_id,result_version,result_state) VALUES ';
    row_fmt constant text := '(%L,%L,%L,%L,%L,%L,%L,%L,%L,%L,%L,%L,%L)';
    fixture_t uuid;
    probe record;
    bad_key text;
BEGIN
    -- Identical receipt keys, reviewed IDs and grant IDs deliberately work in
    -- different tenants. Each tenant has its own organization and principals.
    FOREACH fixture_t IN ARRAY ARRAY[t, other_t] LOOP
        PERFORM set_config('oa.tenant_id', fixture_t::text, true);
        INSERT INTO iam.tenant(id,code,name,state,effective_from)
        VALUES (fixture_t, 'V010-' || fixture_t::text, 'Synthetic receipt tenant', 'ACTIVE', now_at);
        INSERT INTO iam.company(tenant_id,id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,c,'SYN-C','Synthetic company','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        INSERT INTO iam.department(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,d,c,'SYN-D','Synthetic department','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        INSERT INTO iam.position(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,pos,c,'SYN-P','Synthetic position','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        INSERT INTO iam.person(tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        SELECT fixture_t, fixture.id, fixture.code, fixture.code, 'ACTIVE', requester,'FIXTURE',requester,'FIXTURE'
        FROM (VALUES (requester,'SYN-REQUESTER'),(beneficiary,'SYN-BENEFICIARY'),(approver,'SYN-APPROVER'),
                     (executor,'SYN-EXECUTOR')) AS fixture(id,code);
        INSERT INTO iam.account(tenant_id,id,person_id,issuer,subject,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,acct,executor,'https://fixture.invalid/v010','executor','ACTIVE',requester,'FIXTURE',requester,'FIXTURE'),
               (fixture_t,wrong_acct,beneficiary,'https://fixture.invalid/v010','beneficiary','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        INSERT INTO iam.appointment(tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,state,
                                    created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (fixture_t,beneficiary_ap,beneficiary,c,d,pos,false,now_at,'ACTIVE',requester,'FIXTURE',requester,'FIXTURE'),
               (fixture_t,executor_ap,executor,c,d,pos,false,now_at,'ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        IF fixture_t = other_t THEN
            INSERT INTO iam.appointment(tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,state,
                                        created_by,created_actor_type,updated_by,updated_actor_type)
            VALUES (fixture_t,foreign_ap,executor,c,d,pos,false,now_at,'ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
        END IF;

        -- Requests 2 and 4 have valid, separate seq-2 records but are not the
        -- executions actually applied to the grant by V009 in this fixture.
        FOR n IN 1..4 LOOP
            INSERT INTO iam.grant_review_request(tenant_id,id,requester_person_id,beneficiary_appointment_id,beneficiary_person_id,
                proposal_type,proposed_grant_id,expected_grant_version,proposal_ref,proposal_version,requested_at)
            VALUES (fixture_t,requests[n],requester,beneficiary_ap,beneficiary,CASE WHEN n < 3 THEN 'ISSUE' ELSE 'REVOKE' END,
                    g,CASE WHEN n < 3 THEN NULL ELSE 0 END,ref,n,now_at);
            INSERT INTO iam.grant_proposal(tenant_id,request_id,proposal_ref,proposal_version,company_id,published_role_release_id,
                                           purpose,valid_from,valid_to)
            VALUES (fixture_t,requests[n],ref,n,c,release_id,'Ops.run',now_at,end_at);
            INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                                                     proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
            VALUES (fixture_t,requests[n],1,approvals[n],NULL,ref,n,'grant.approve',approver,0,now_at);
            INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                                                     proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
            VALUES (fixture_t,requests[n],2,executions[n],approvals[n],ref,n,
                    CASE WHEN n < 3 THEN 'grant.activate' ELSE 'grant.revoke' END,executor,0,now_at + n * interval '1 second');
        END LOOP;

        PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,fixture_t,acct,executor_ap,
            issue_key,requests[1],g,'grant.activate',approvals[1],NULL,reason,executions[1],0,'ACTIVE'),
            '23514','grant_execution_receipt_exact_result');
        INSERT INTO iam.versioned_grant (tenant_id,id,row_version,state,issue_request_id,issue_transition_id)
        VALUES (fixture_t,g,0,'ACTIVE',requests[1],executions[1]);
        EXECUTE insert_sql || format(row_fmt,fixture_t,acct,executor_ap,issue_key,requests[1],g,
                                     'grant.activate',approvals[1],NULL,reason,executions[1],0,'ACTIVE');
    END LOOP;

    IF (SELECT count(*) FROM ops.grant_execution_receipt WHERE tenant_id IN (t, other_t)) <> 1
       OR NOT EXISTS (SELECT FROM ops.grant_execution_receipt WHERE tenant_id = other_t AND command_key = issue_key) THEN
        RAISE EXCEPTION 'Expected only the other tenant receipt under owner FORCE RLS';
    END IF;
    PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,acct,executor_ap,
        'cross-tenant',requests[1],g,'grant.activate',approvals[1],NULL,reason,executions[1],0,'ACTIVE'),'42501');

    PERFORM set_config('oa.tenant_id', '', true);
    IF EXISTS (SELECT FROM ops.grant_execution_receipt) THEN RAISE EXCEPTION 'Unbound receipt visibility'; END IF;
    PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,acct,executor_ap,
        'unbound',requests[1],g,'grant.activate',approvals[1],NULL,reason,executions[1],0,'ACTIVE'),'42501');
    PERFORM set_config('oa.tenant_id', t::text, true);

    FOR probe IN SELECT * FROM (VALUES
        -- Correct IDs but wrong relationship; check seq 1, wrong request,
        -- wrong approval/action/target/version and unrelated current linkage.
        (acct, executor_ap, 1, g, 'grant.activate', approvals[1], NULL::bigint, approvals[1], 0, 'ACTIVE', 'exact_execution'),
        (acct, executor_ap, 2, g, 'grant.activate', approvals[2], NULL, executions[1], 0, 'ACTIVE', 'exact_execution'),
        (acct, executor_ap, 1, g, 'grant.activate', approvals[2], NULL, executions[1], 0, 'ACTIVE', 'exact_execution'),
        (acct, executor_ap, 1, g, 'grant.revoke', approvals[1], 0, executions[1], 1, 'REVOKED', 'exact_execution'),
        (acct, executor_ap, 1, other_g, 'grant.activate', approvals[1], NULL, executions[1], 0, 'ACTIVE', 'exact_execution'),
        (acct, executor_ap, 3, g, 'grant.revoke', approvals[3], 1, executions[3], 1, 'REVOKED', 'exact_execution'),
        (wrong_acct, executor_ap, 1, g, 'grant.activate', approvals[1], NULL, executions[1], 0, 'ACTIVE', 'actor'),
        (wrong_acct, beneficiary_ap, 1, g, 'grant.activate', approvals[1], NULL, executions[1], 0, 'ACTIVE', 'actor'),
        (acct, beneficiary_ap, 1, g, 'grant.activate', approvals[1], NULL, executions[1], 0, 'ACTIVE', 'actor'),
        (acct, foreign_ap, 1, g, 'grant.activate', approvals[1], NULL, executions[1], 0, 'ACTIVE', 'actor'),
        (acct, executor_ap, 2, g, 'grant.activate', approvals[2], NULL, executions[2], 0, 'ACTIVE', 'exact_result'),
        (acct, executor_ap, 1, g, 'grant.activate', approvals[1], NULL, executions[1], 1, 'ACTIVE', 'exact_result'),
        (acct, executor_ap, 3, g, 'grant.revoke', approvals[3], 0, executions[3], 1, 'REVOKED', 'exact_result')
    ) AS test(account_id,appointment_id,req,grant_id,act,approval,expected,execution,ver,result_state,suffix) LOOP
        PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,probe.account_id,probe.appointment_id,
            'bad-link',requests[probe.req],probe.grant_id,probe.act,probe.approval,probe.expected,reason,probe.execution,
            probe.ver,probe.result_state),'23514','grant_execution_receipt_' || probe.suffix);
    END LOOP;

    FOREACH bad_key IN ARRAY ARRAY['', '-starts-with-dash', 'has space', E'a\nb', 'non-ascii-' || chr(233), repeat('a',65)] LOOP
        PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,acct,executor_ap,
            bad_key,requests[1],g,'grant.activate',approvals[1],NULL,reason,executions[1],0,'ACTIVE'),
            '23514','grant_execution_receipt_key_format');
    END LOOP;
    PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,acct,executor_ap,
        'nil-reason',requests[1],g,'grant.activate',approvals[1],NULL,nil,executions[1],0,'ACTIVE'),
        '23514','grant_execution_receipt_reason_ref');
    PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,acct,executor_ap,
        'another-key',requests[1],g,'grant.activate',approvals[1],NULL,reason,executions[1],0,'ACTIVE'),
        '23505','grant_execution_receipt_execution_key');

    UPDATE iam.versioned_grant SET state = 'REVOKED', row_version = 1, revoke_request_id = requests[3], revoke_transition_id = executions[3]
    WHERE tenant_id = t AND id = g AND state = 'ACTIVE' AND row_version = 0;
    IF NOT FOUND THEN RAISE EXCEPTION 'Synthetic revocation did not change the grant'; END IF;
    PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,acct,executor_ap,
        issue_key,requests[3],g,'grant.revoke',approvals[3],0,reason,executions[3],1,'REVOKED'),
        '23505','grant_execution_receipt_pkey');
    PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,acct,executor_ap,
        'backfill-active',requests[1],g,'grant.activate',approvals[1],NULL,reason,executions[1],0,'ACTIVE'),
        '23514','grant_execution_receipt_exact_result');
    PERFORM pg_temp.expect_grant_receipt_error(insert_sql || format(row_fmt,t,acct,executor_ap,
        'other-revoke',requests[4],g,'grant.revoke',approvals[4],0,reason,executions[4],1,'REVOKED'),
        '23514','grant_execution_receipt_exact_result');
    EXECUTE insert_sql || format(row_fmt,t,acct,executor_ap,'R',requests[3],g,
                                 'grant.revoke',approvals[3],0,reason,executions[3],1,'REVOKED');

    FOR probe IN SELECT * FROM (VALUES ('UPDATE ops.grant_execution_receipt SET result_version = 99 WHERE false'),
        ('DELETE FROM ops.grant_execution_receipt'), ('TRUNCATE ops.grant_execution_receipt')) AS test(sql) LOOP
        PERFORM pg_temp.expect_grant_receipt_error(probe.sql, '23514', 'grant_execution_receipt_immutable');
    END LOOP;
    IF (SELECT count(*) FROM ops.grant_execution_receipt WHERE tenant_id IN (t, other_t)) <> 2 OR NOT EXISTS (
        SELECT FROM ops.grant_execution_receipt AS r
        WHERE (r.tenant_id,r.account_id,r.appointment_id,r.command_key) = (t,acct,executor_ap,issue_key)
          AND (r.request_id,r.grant_id,r.action_code,r.approval_id,r.reason_ref,r.execution_id,r.result_version,r.result_state) =
              (requests[1],g,'grant.activate',approvals[1],reason,executions[1],0,'ACTIVE')
          AND r.expected_grant_version IS NULL
    ) OR NOT EXISTS (
        SELECT FROM ops.grant_execution_receipt AS r
        WHERE (r.tenant_id,r.account_id,r.appointment_id,r.command_key) = (t,acct,executor_ap,'R')
          AND (r.request_id,r.grant_id,r.action_code,r.approval_id,r.reason_ref,r.execution_id,r.result_version,r.result_state,
               r.expected_grant_version) = (requests[3],g,'grant.revoke',approvals[3],reason,executions[3],1,'REVOKED',0)
    ) THEN
        RAISE EXCEPTION 'Revocation or mutation attempt did not preserve both historical receipts';
    END IF;
END $fixture$;
ROLLBACK;

BEGIN ISOLATION LEVEL REPEATABLE READ;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
DO $$
BEGIN
    -- No need for rows or a bound tenant: the statement fence checks isolation first.
    BEGIN
        INSERT INTO ops.grant_execution_receipt (tenant_id) SELECT NULL::uuid WHERE false;
        RAISE EXCEPTION 'Receipt INSERT accepted outside READ COMMITTED';
    EXCEPTION WHEN SQLSTATE '25000' THEN NULL;
    END;
END $$;
ROLLBACK;
