-- NOT-RUN. Synthetic rollback only; dedicated V001–V009 owner, disposable OA DB.
-- This fixture is single-session and checks facts, not TX-01, policy authority or concurrent NOWAIT.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $fixture$
DECLARE
    t constant uuid := '3a090000-0000-4000-8000-000000000001';
    other_t constant uuid := '3a090000-0000-4000-8000-000000000002';
    c constant uuid := '3a090000-0000-4000-8000-000000000003';
    other_c constant uuid := '3a090000-0000-4000-8000-000000000004';
    d constant uuid := '3a090000-0000-4000-8000-000000000005';
    pos constant uuid := '3a090000-0000-4000-8000-000000000006';
    requester constant uuid := '3a090000-0000-4000-8000-000000000007';
    beneficiary constant uuid := '3a090000-0000-4000-8000-000000000008';
    approver constant uuid := '3a090000-0000-4000-8000-000000000009';
    executor constant uuid := '3a090000-0000-4000-8000-00000000000a';
    other_person constant uuid := '3a090000-0000-4000-8000-00000000000b';
    ap constant uuid := '3a090000-0000-4000-8000-00000000000c';
    other_ap constant uuid := '3a090000-0000-4000-8000-00000000000d';
    ref constant uuid := '3a090000-0000-4000-8000-00000000000e';
    release_id constant uuid := '3a090000-0000-4000-8000-00000000000f';
    g constant uuid := '3a090000-0000-4000-8000-000000000010';
    other_g constant uuid := '3a090000-0000-4000-8000-000000000011';
    requests constant uuid[] := ARRAY(SELECT ('3a090000-0000-4000-8000-0000000001' || lpad(n::text, 2, '0'))::uuid
                                     FROM generate_series(1, 9) AS s(n) ORDER BY n);
    approvals constant uuid[] := ARRAY(SELECT ('3a090000-0000-4000-8000-0000000002' || lpad(n::text, 2, '0'))::uuid
                                      FROM generate_series(1, 9) AS s(n) ORDER BY n);
    executions constant uuid[] := ARRAY(SELECT ('3a090000-0000-4000-8000-0000000003' || lpad(n::text, 2, '0'))::uuid
                                       FROM generate_series(1, 9) AS s(n) ORDER BY n);
    at constant timestamptz := statement_timestamp() - interval '1 minute';
    end_at constant timestamptz := statement_timestamp() + interval '30 minutes';
    rel regclass;
    f regprocedure;
    probe record;
    seen text;
    code_seen text;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Verifier requires the direct dedicated non-BYPASSRLS migration owner';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.grant_proposal', 'iam.versioned_grant']::regclass[] LOOP
        IF NOT EXISTS (SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
                         AND relrowsecurity AND relforcerowsecurity)
           OR has_any_column_privilege('oa_runtime', rel, 'SELECT,INSERT,UPDATE,REFERENCES')
           OR has_table_privilege('oa_runtime', rel, 'DELETE,TRUNCATE,TRIGGER,MAINTAIN') THEN
            RAISE EXCEPTION 'Expected an owner-only FORCE RLS table: %', rel;
        END IF;
    END LOOP;
    FOREACH f IN ARRAY ARRAY['iam.fence_versioned_grant_write()', 'iam.check_grant_proposal_insert()',
                              'iam.check_versioned_grant_write()', 'iam.protect_versioned_grant_history()']::regprocedure[] LOOP
        IF has_function_privilege('oa_runtime', f, 'EXECUTE') THEN
            RAISE EXCEPTION 'Unexpected runtime function access: %', f;
        END IF;
    END LOOP;

    PERFORM set_config('oa.tenant_id', t::text, true);
    INSERT INTO iam.tenant(id, code, name, state, effective_from)
    VALUES (t, 'SYN-V009', 'Synthetic versioned grant tenant', 'ACTIVE', at);
    INSERT INTO iam.company(tenant_id,id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t,c,'SYN-C','Synthetic company','ACTIVE',requester,'FIXTURE',requester,'FIXTURE'),
           (t,other_c,'SYN-O','Other company','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
    INSERT INTO iam.department(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t,d,c,'SYN-D','Synthetic department','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
    INSERT INTO iam.position(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t,pos,c,'SYN-P','Synthetic position','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
    INSERT INTO iam.person(tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    SELECT t, fixture.id, fixture.code, fixture.code, 'ACTIVE', requester,'FIXTURE',requester,'FIXTURE'
    FROM (VALUES (requester,'SYN-REQUESTER'),(beneficiary,'SYN-BENEFICIARY'),(approver,'SYN-APPROVER'),
                 (executor,'SYN-EXECUTOR'),(other_person,'SYN-OTHER-PERSON')) AS fixture(id,code);
    INSERT INTO iam.appointment(tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,state,
                                created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t,ap,beneficiary,c,d,pos,false,at,'ACTIVE',requester,'FIXTURE',requester,'FIXTURE'),
           (t,other_ap,other_person,c,d,pos,false,at,'ACTIVE',requester,'FIXTURE',requester,'FIXTURE');

    -- ISSUES: 1 valid; 2 alternate exact request; 3 late proposal; 4 expired window.
    -- REVOKES: 5 stale, 6 altered purpose, 7 different historical person, 8 exact, 9 before issuance.
    FOR n IN 1..9 LOOP
        INSERT INTO iam.grant_review_request(tenant_id,id,requester_person_id,beneficiary_appointment_id,beneficiary_person_id,
                    proposal_type,proposed_grant_id,expected_grant_version,proposal_ref,proposal_version,requested_at)
        VALUES (t,requests[n],requester,CASE WHEN n=7 THEN other_ap ELSE ap END,CASE WHEN n=7 THEN other_person ELSE beneficiary END,
                CASE WHEN n<5 THEN 'ISSUE' ELSE 'REVOKE' END,CASE WHEN n BETWEEN 2 AND 4 THEN other_g ELSE g END,
                CASE WHEN n<5 THEN NULL WHEN n=5 THEN 1 ELSE 0 END,ref,n,at);
    END LOOP;

    FOR probe IN SELECT * FROM (VALUES
        (2, c, 'Ops.run', at, end_at, '23503', 'grant_proposal_exact_beneficiary'),
        (1, other_c, 'Ops.run', at, end_at, '23503', 'grant_proposal_exact_beneficiary'),
        (1, c, ' Ops.run', at, end_at, '23514', 'grant_proposal_purpose_token'),
        (1, c, 'Ops.run', at, 'infinity'::timestamptz, '23514', 'grant_proposal_finite_window'),
        (1, c, 'Ops.run', at, at, '23514', 'grant_proposal_finite_window')
    ) AS test(ver, company_id, purpose, lo, hi, expected_code, expected_constraint) LOOP
        BEGIN
            INSERT INTO iam.grant_proposal VALUES (t,requests[1],ref,probe.ver,probe.company_id,release_id,probe.purpose,probe.lo,probe.hi);
            RAISE EXCEPTION 'Invalid proposal accepted: %', probe.expected_constraint;
        EXCEPTION WHEN check_violation OR foreign_key_violation THEN
            GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME, code_seen = RETURNED_SQLSTATE;
            IF seen IS DISTINCT FROM probe.expected_constraint OR code_seen IS DISTINCT FROM probe.expected_code THEN RAISE; END IF;
        END;
    END LOOP;
    FOR n IN 1..4 LOOP
        IF n <> 3 THEN
            INSERT INTO iam.grant_proposal VALUES (t,requests[n],ref,n,c,release_id,'Ops.run',at,
                                                   CASE WHEN n=4 THEN at + interval '1 second' ELSE end_at END);
        END IF;
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (t,requests[n],1,approvals[n],NULL,ref,n,'grant.approve',approver,0,at);
    END LOOP;
    BEGIN
        INSERT INTO iam.grant_proposal VALUES (t,requests[3],ref,3,c,release_id,'Ops.run',at,end_at);
        RAISE EXCEPTION 'Terms backfilled after approval';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
        IF seen IS DISTINCT FROM 'grant_proposal_before_decision' THEN RAISE; END IF;
    END;
    BEGIN
        INSERT INTO iam.versioned_grant VALUES (t,g,0,'ACTIVE',requests[1],approvals[1],NULL,NULL);
        RAISE EXCEPTION 'Grant issued without exact sequence-2 activation';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
        IF seen IS DISTINCT FROM 'versioned_grant_exact_issue' THEN RAISE; END IF;
    END;
    FOR n IN 1..4 LOOP
        IF n <> 3 THEN
            INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                        proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
            VALUES (t,requests[n],2,executions[n],approvals[n],ref,n,'grant.activate',executor,0,at + interval '1 second');
        END IF;
    END LOOP;
    FOR probe IN SELECT * FROM (VALUES
        (g, 1, executions[2], 0, 'versioned_grant_exact_issue'),
        (other_g, 1, executions[1], 0, 'versioned_grant_exact_issue'),
        (g, 1, executions[1], 1, 'versioned_grant_issue_version'),
        (other_g, 4, executions[4], 0, 'versioned_grant_issue_current')
    ) AS test(grant_id, req, exec, ver, expected_constraint) LOOP
        BEGIN
            INSERT INTO iam.versioned_grant VALUES (t,probe.grant_id,probe.ver,'ACTIVE',requests[probe.req],probe.exec,NULL,NULL);
            RAISE EXCEPTION 'Invalid issuance accepted: %', probe.expected_constraint;
        EXCEPTION WHEN check_violation THEN
            GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
            IF seen IS DISTINCT FROM probe.expected_constraint THEN RAISE; END IF;
        END;
    END LOOP;
    INSERT INTO iam.versioned_grant VALUES (t,g,0,'ACTIVE',requests[1],executions[1],NULL,NULL);

    -- Closing the appointment and disabling its person must not prevent revocation.
    UPDATE iam.appointment AS a SET state='ENDED',valid_to=at + interval '1 second' WHERE (a.tenant_id,a.id)=(t,ap);
    UPDATE iam.person AS p SET state='DISABLED' WHERE (p.tenant_id,p.id)=(t,beneficiary);
    BEGIN
        INSERT INTO iam.versioned_grant VALUES (t,other_g,0,'ACTIVE',requests[2],executions[2],NULL,NULL);
        RAISE EXCEPTION 'Grant issued to an ended appointment';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
        IF seen IS DISTINCT FROM 'versioned_grant_issue_current' THEN RAISE; END IF;
    END;
    FOR n IN 5..9 LOOP
        INSERT INTO iam.grant_proposal VALUES (t,requests[n],ref,n,c,release_id,
                                               CASE WHEN n=6 THEN 'ops.run' ELSE 'Ops.run' END,at,end_at);
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (t,requests[n],1,approvals[n],NULL,ref,n,'grant.approve',approver,0,at);
    END LOOP;
    BEGIN
        UPDATE iam.versioned_grant SET state='REVOKED',row_version=1,revoke_request_id=requests[8],revoke_transition_id=approvals[8]
        WHERE tenant_id=t AND id=g;
        RAISE EXCEPTION 'Grant revoked before exact sequence-2 revocation';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
        IF seen IS DISTINCT FROM 'versioned_grant_exact_revoke' THEN RAISE; END IF;
    END;
    FOR n IN 5..9 LOOP
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (t,requests[n],2,executions[n],approvals[n],ref,n,'grant.revoke',executor,0,
                CASE WHEN n=9 THEN at ELSE at + interval '1 second' END);
    END LOOP;
    FOR probe IN SELECT * FROM (VALUES
        (5, executions[5], 1, 'versioned_grant_exact_revoke'),
        (6, executions[6], 1, 'versioned_grant_exact_revoke'),
        (7, executions[7], 1, 'versioned_grant_exact_revoke'),
        (8, executions[7], 1, 'versioned_grant_exact_revoke'),
        (9, executions[9], 1, 'versioned_grant_exact_revoke'),
        (8, executions[8], 2, 'versioned_grant_revoke_version')
    ) AS test(req, exec, ver, expected_constraint) LOOP
        BEGIN
            UPDATE iam.versioned_grant SET state='REVOKED',row_version=probe.ver,revoke_request_id=requests[probe.req],
                revoke_transition_id=probe.exec WHERE tenant_id=t AND id=g;
            RAISE EXCEPTION 'Invalid revocation accepted: %', probe.expected_constraint;
        EXCEPTION WHEN check_violation THEN
            GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
            IF seen IS DISTINCT FROM probe.expected_constraint THEN RAISE; END IF;
        END;
    END LOOP;
    BEGIN
        UPDATE iam.versioned_grant SET issue_request_id=requests[2],issue_transition_id=executions[2],
            state='REVOKED',row_version=1,revoke_request_id=requests[8],revoke_transition_id=executions[8] WHERE tenant_id=t AND id=g;
        RAISE EXCEPTION 'Original issue approval was replaceable';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
        IF seen IS DISTINCT FROM 'versioned_grant_identity_immutable' THEN RAISE; END IF;
    END;
    UPDATE iam.versioned_grant SET state='REVOKED',row_version=1,revoke_request_id=requests[8],revoke_transition_id=executions[8]
    WHERE tenant_id=t AND id=g AND state='ACTIVE' AND row_version=0;
    IF NOT FOUND OR NOT EXISTS (
        SELECT FROM iam.versioned_grant AS live
        JOIN iam.grant_proposal AS p ON (p.tenant_id,p.request_id)=(live.tenant_id,live.issue_request_id)
        JOIN iam.grant_review_transition AS issued ON (issued.tenant_id,issued.request_id,issued.transition_id)=
                                                     (live.tenant_id,live.issue_request_id,live.issue_transition_id)
        JOIN iam.grant_review_transition AS revoked ON (revoked.tenant_id,revoked.request_id,revoked.transition_id)=
                                                      (live.tenant_id,live.revoke_request_id,live.revoke_transition_id)
        WHERE (live.tenant_id,live.id,live.row_version,live.state)=(t,g,1,'REVOKED')
          AND (p.company_id,p.published_role_release_id,p.purpose,p.valid_from,p.valid_to)=(c,release_id,'Ops.run',at,end_at)
          AND (issued.transition_seq,issued.approval_id,revoked.transition_seq,revoked.approval_id)=(2,approvals[1],2,approvals[8])
    ) THEN
        RAISE EXCEPTION 'Exact revocation did not preserve issue terms and both original approvals';
    END IF;
    BEGIN
        UPDATE iam.versioned_grant SET state='ACTIVE',row_version=0,revoke_request_id=NULL,revoke_transition_id=NULL WHERE tenant_id=t AND id=g;
        RAISE EXCEPTION 'A revoked grant reactivated';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
        IF seen IS DISTINCT FROM 'versioned_grant_revoke_version' THEN RAISE; END IF;
    END;

    FOR probe IN SELECT * FROM (VALUES ('UPDATE iam.grant_proposal SET purpose = purpose'),
        ('DELETE FROM iam.grant_proposal'),('DELETE FROM iam.versioned_grant'),
        ('TRUNCATE iam.grant_proposal, iam.versioned_grant')) AS test(sql) LOOP
        BEGIN
            EXECUTE probe.sql;
            RAISE EXCEPTION 'History mutation accepted: %', probe.sql;
        EXCEPTION WHEN check_violation THEN
            GET STACKED DIAGNOSTICS seen = CONSTRAINT_NAME;
            IF seen IS DISTINCT FROM 'versioned_grant_history_preserved' THEN RAISE; END IF;
        END;
    END LOOP;

    PERFORM set_config('oa.tenant_id', other_t::text, true);
    INSERT INTO iam.tenant(id, code, name, state, effective_from)
    VALUES (other_t, 'SYN-V009-OTHER', 'Other synthetic grant tenant', 'ACTIVE', at);
    IF EXISTS (SELECT FROM iam.grant_proposal) OR EXISTS (SELECT FROM iam.versioned_grant) THEN
        RAISE EXCEPTION 'A different tenant can see versioned grant facts';
    END IF;
    BEGIN
        INSERT INTO iam.grant_proposal VALUES (t,requests[3],ref,3,c,release_id,'Ops.run',at,end_at);
        RAISE EXCEPTION 'Cross-tenant proposal accepted';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    PERFORM set_config('oa.tenant_id', t::text, true);
    UPDATE iam.tenant SET state='SUSPENDED' WHERE id=t;
    BEGIN
        UPDATE iam.versioned_grant SET state='REVOKED' WHERE tenant_id=t AND id=g;
        RAISE EXCEPTION 'Grant write accepted for suspended tenant';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    PERFORM set_config('oa.tenant_id', '', true);
    IF EXISTS (SELECT FROM iam.grant_proposal) OR EXISTS (SELECT FROM iam.versioned_grant) THEN
        RAISE EXCEPTION 'Unbound tenant can see versioned grant facts';
    END IF;
END $fixture$;
ROLLBACK;

BEGIN ISOLATION LEVEL REPEATABLE READ;
SET LOCAL search_path = pg_catalog;
DO $$
BEGIN
    BEGIN
        UPDATE iam.versioned_grant SET state='REVOKED' WHERE false;
        RAISE EXCEPTION 'Grant write accepted outside READ COMMITTED';
    EXCEPTION WHEN SQLSTATE '25000' THEN NULL;
    END;
END $$;
ROLLBACK;
