-- NOT-RUN. Dedicated V001–V008 migration-owner connection; disposable synthetic DB only.
-- This verifies the journal, not live grants, approval authority, TX-01, or concurrent locks.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;

DO $fixture$
DECLARE
    t constant uuid := '3a080000-0000-4000-8000-000000000001';
    other_t constant uuid := '3a080000-0000-4000-8000-000000000002';
    company constant uuid := '3a080000-0000-4000-8000-000000000003';
    dept constant uuid := '3a080000-0000-4000-8000-000000000004';
    pos constant uuid := '3a080000-0000-4000-8000-000000000005';
    requester constant uuid := '3a080000-0000-4000-8000-000000000006';
    beneficiary constant uuid := '3a080000-0000-4000-8000-000000000007';
    approver constant uuid := '3a080000-0000-4000-8000-000000000008';
    executor constant uuid := '3a080000-0000-4000-8000-000000000009';
    ap constant uuid := '3a080000-0000-4000-8000-00000000000a';
    req constant uuid := '3a080000-0000-4000-8000-00000000000b';
    proposed constant uuid := '3a080000-0000-4000-8000-00000000000c';
    proposal constant uuid := '3a080000-0000-4000-8000-00000000000d';
    decision constant uuid := '3a080000-0000-4000-8000-00000000000e';
    execution constant uuid := '3a080000-0000-4000-8000-00000000000f';
    at constant timestamptz := statement_timestamp() - interval '1 second';
    rel regclass;
    constraint_name_seen text;
    persisted integer;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime' OR EXISTS (
        SELECT FROM pg_roles AS r WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Verifier requires the direct dedicated non-BYPASSRLS migration owner';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.grant_review_request','iam.grant_review_transition']::regclass[] LOOP
        IF NOT EXISTS (SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole AND relrowsecurity AND relforcerowsecurity)
           OR has_any_column_privilege('oa_runtime', rel, 'SELECT,INSERT,UPDATE,REFERENCES')
           OR has_table_privilege('oa_runtime', rel, 'DELETE,TRUNCATE,TRIGGER,MAINTAIN') THEN
            RAISE EXCEPTION 'Expected an owner-only FORCE RLS journal: %', rel;
        END IF;
    END LOOP;
    PERFORM set_config('oa.tenant_id', t::text, true);
    INSERT INTO iam.tenant(id, code, name, state, effective_from)
    VALUES (t, 'SYN-JOURNAL', 'Synthetic grant journal', 'ACTIVE', at);
    INSERT INTO iam.company(tenant_id,id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t,company,'SYN-C','Synthetic company','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
    INSERT INTO iam.department(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t,dept,company,'SYN-D','Synthetic department','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
    INSERT INTO iam.position(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t,pos,company,'SYN-P','Synthetic position','ACTIVE',requester,'FIXTURE',requester,'FIXTURE');
    INSERT INTO iam.person(tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    SELECT t, f.id, f.code, f.code, 'ACTIVE', requester,'FIXTURE',requester,'FIXTURE'
    FROM (VALUES (requester,'SYN-REQUESTER'),(beneficiary,'SYN-BENEFICIARY'),(approver,'SYN-APPROVER'),(executor,'SYN-EXECUTOR')) AS f(id,code);
    INSERT INTO iam.appointment(tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,state,
                                created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t,ap,beneficiary,company,dept,pos,false,at,'ACTIVE',requester,'FIXTURE',requester,'FIXTURE');

    BEGIN
        INSERT INTO iam.grant_review_request(tenant_id,id,requester_person_id,beneficiary_appointment_id,beneficiary_person_id,
                 proposal_type,proposed_grant_id,expected_grant_version,proposal_ref,proposal_version,requested_at)
        VALUES (t,req,requester,ap,approver,'ISSUE',proposed,NULL,proposal,1,at);
        RAISE EXCEPTION 'Wrong person for the beneficiary appointment was accepted';
    EXCEPTION WHEN foreign_key_violation THEN
        GET STACKED DIAGNOSTICS constraint_name_seen = CONSTRAINT_NAME;
        IF constraint_name_seen IS DISTINCT FROM 'grant_review_request_beneficiary_pair' THEN RAISE; END IF;
    END;
    INSERT INTO iam.grant_review_request(tenant_id,id,requester_person_id,beneficiary_appointment_id,beneficiary_person_id,
             proposal_type,proposed_grant_id,expected_grant_version,proposal_ref,proposal_version,requested_at)
    VALUES (t,req,requester,ap,beneficiary,'ISSUE',proposed,NULL,proposal,1,at);

    BEGIN
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (t,req,1,decision,NULL,proposal,1,'grant.approve',requester,4,at);
        RAISE EXCEPTION 'Same natural person approved their own request';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS constraint_name_seen = CONSTRAINT_NAME;
        IF constraint_name_seen IS DISTINCT FROM 'grant_review_transition_actor_separation' THEN RAISE; END IF;
    END;
    INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
    VALUES (t,req,1,decision,NULL,proposal,1,'grant.approve',approver,4,at);
    BEGIN
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (t,req,2,execution,decision,proposal,1,'grant.activate',approver,7,at);
        RAISE EXCEPTION 'Approver was accepted as executor';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS constraint_name_seen = CONSTRAINT_NAME;
        IF constraint_name_seen IS DISTINCT FROM 'grant_review_transition_actor_separation' THEN RAISE; END IF;
    END;
    BEGIN
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (t,req,2,execution,decision,proposal,1,'grant.revoke',executor,7,at);
        RAISE EXCEPTION 'Wrong-purpose transition was accepted';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS constraint_name_seen = CONSTRAINT_NAME;
        IF constraint_name_seen IS DISTINCT FROM 'grant_review_transition_execution_kind' THEN RAISE; END IF;
    END;
    BEGIN
        INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                    proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
        VALUES (t,req,2,execution,req,proposal,1,'grant.activate',executor,7,at);
        RAISE EXCEPTION 'Non-approval reference was accepted';
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS constraint_name_seen = CONSTRAINT_NAME;
        IF constraint_name_seen IS DISTINCT FROM 'grant_review_transition_requires_approval' THEN RAISE; END IF;
    END;
    -- Only a rollback fixture records a valid sequence 2 in isolation. Production may not do so.
    INSERT INTO iam.grant_review_transition(tenant_id,request_id,transition_seq,transition_id,approval_id,proposal_ref,
                proposal_version,action_code,actor_person_id,policy_revision,occurred_at)
    VALUES (t,req,2,execution,decision,proposal,1,'grant.activate',executor,7,at);
    SELECT count(*) INTO persisted FROM iam.grant_review_transition WHERE tenant_id = t AND request_id = req;
    IF persisted <> 2 OR EXISTS (SELECT FROM iam.role_grant AS g WHERE g.tenant_id = t AND g.id = proposed) THEN
        RAISE EXCEPTION 'Journal did not preserve two rows or unexpectedly modified live grants';
    END IF;
    BEGIN
        DELETE FROM iam.grant_review_transition WHERE tenant_id = t AND transition_id = execution;
        IF FOUND THEN RAISE EXCEPTION 'Journal allowed a historical row to be deleted'; END IF;
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS constraint_name_seen = CONSTRAINT_NAME;
        IF constraint_name_seen IS DISTINCT FROM 'grant_review_journal_immutable' THEN RAISE; END IF;
    END;
    PERFORM set_config('oa.tenant_id', other_t::text, true);
    IF EXISTS (SELECT FROM iam.grant_review_request WHERE id = req)
       OR EXISTS (SELECT FROM iam.grant_review_transition WHERE request_id = req) THEN
        RAISE EXCEPTION 'A different tenant can see journal facts';
    END IF;
END $fixture$;
ROLLBACK;
