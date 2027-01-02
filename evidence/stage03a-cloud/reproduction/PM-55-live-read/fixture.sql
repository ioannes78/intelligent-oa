-- Disposable only; run as migration owner after the V011 history and V012 projection checks.
\set ON_ERROR_STOP on
BEGIN;
GRANT USAGE ON SCHEMA iam TO pm55_reader, pm55_governor;
GRANT USAGE ON SCHEMA ops TO pm55_reader;
GRANT EXECUTE ON FUNCTION iam.current_tenant() TO pm55_reader, pm55_governor;
GRANT EXECUTE ON FUNCTION ops.read_grant_audit_page(uuid,uuid,timestamptz,timestamptz,timestamptz,uuid,integer) TO pm55_reader;
GRANT SELECT (tenant_id) ON iam.org_write_guard TO pm55_reader, pm55_governor;
GRANT UPDATE (tenant_id) ON iam.org_write_guard TO pm55_reader, pm55_governor;
CREATE POLICY fixture_guard_read ON iam.org_write_guard FOR SELECT TO pm55_reader, pm55_governor USING (tenant_id=iam.current_tenant());
CREATE POLICY fixture_guard_lock ON iam.org_write_guard FOR UPDATE TO pm55_reader, pm55_governor USING (tenant_id=iam.current_tenant()) WITH CHECK (false);
GRANT SELECT (id,authz_epoch,effective_from,effective_to,state), UPDATE (id) ON iam.tenant TO pm55_reader;
GRANT SELECT (tenant_id,id,person_id,issuer,subject,authz_epoch,state), UPDATE (id) ON iam.account TO pm55_reader;
GRANT SELECT (tenant_id,id,state), UPDATE (id) ON iam.person TO pm55_reader;
GRANT SELECT (tenant_id,id,company_id,state), UPDATE (id) ON iam.position TO pm55_reader;
CREATE POLICY fixture_no_tenant_write ON iam.tenant AS RESTRICTIVE FOR UPDATE TO pm55_reader USING (true) WITH CHECK (false);
CREATE POLICY fixture_no_account_write ON iam.account AS RESTRICTIVE FOR UPDATE TO pm55_reader USING (true) WITH CHECK (false);
CREATE POLICY fixture_no_person_write ON iam.person AS RESTRICTIVE FOR UPDATE TO pm55_reader USING (true) WITH CHECK (false);
CREATE POLICY fixture_no_position_write ON iam.position AS RESTRICTIVE FOR UPDATE TO pm55_reader USING (true) WITH CHECK (false);
GRANT SELECT (tenant_id,id,state) ON iam.company TO pm55_reader;
GRANT SELECT (tenant_id,id,company_id,state) ON iam.department TO pm55_reader;
GRANT SELECT (tenant_id,id,person_id,company_id,department_id,position_id,state,valid_from,valid_to) ON iam.appointment TO pm55_reader;
GRANT SELECT (tenant_id,id,account_id,appointment_id,tenant_epoch,account_epoch,row_version) ON iam.context_session TO pm55_reader;
CREATE SCHEMA pm55_fixture;
CREATE TABLE pm55_fixture.read_grant (
    tenant_id uuid NOT NULL, company_id uuid NOT NULL, account_id uuid NOT NULL, appointment_id uuid NOT NULL,
    approver_account uuid NOT NULL CHECK (approver_account <> account_id),
    version uuid NOT NULL, allowed boolean NOT NULL, explicitly_denied boolean NOT NULL,
    valid_from timestamptz NOT NULL, valid_to timestamptz NOT NULL CHECK (valid_to > valid_from),
    window_from timestamptz NOT NULL, window_to timestamptz NOT NULL CHECK (window_to > window_from),
    role_code text NOT NULL CHECK (role_code='R19'), action_code text NOT NULL CHECK (action_code='audit.read'),
    scope_code text NOT NULL CHECK (scope_code='CURRENT_COMPANY'), field_set text NOT NULL CHECK (field_set='S2:ID,ACTION,OUTCOME,OCCURRED_AT'),
    PRIMARY KEY (tenant_id, company_id, account_id, appointment_id),
    FOREIGN KEY (tenant_id, approver_account) REFERENCES iam.account(tenant_id,id)
);
ALTER TABLE pm55_fixture.read_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE pm55_fixture.read_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY fixture_tenant ON pm55_fixture.read_grant USING (tenant_id=iam.current_tenant());
GRANT USAGE ON SCHEMA pm55_fixture TO pm55_reader, pm55_governor;
GRANT SELECT ON pm55_fixture.read_grant TO pm55_reader;
GRANT SELECT (tenant_id,company_id,version), UPDATE (version,allowed,explicitly_denied) ON pm55_fixture.read_grant TO pm55_governor;
DO $seed$
DECLARE
 t uuid;
 a constant uuid := '3a110000-0000-4000-8000-000000000001';
 b constant uuid := '3a110000-0000-4000-8000-000000000002';
 c constant uuid := '3a110000-0000-4000-8000-000000000003';
 sister constant uuid := '3a110000-0000-4000-8000-000000000060';
 person_key constant uuid := '3a110000-0000-4000-8000-000000000050';
 account_key constant uuid := '3a110000-0000-4000-8000-000000000051';
 appointment_key constant uuid := '3a110000-0000-4000-8000-000000000052';
 sister_appointment constant uuid := '3a110000-0000-4000-8000-000000000053';
 bound timestamptz := date_trunc('day', statement_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
BEGIN
 FOREACH t IN ARRAY ARRAY[a,b] LOOP
   PERFORM set_config('oa.tenant_id',t::text,true);
   INSERT INTO iam.person(tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
     VALUES(t,person_key,'SYN-AUDITOR','Synthetic auditor','ACTIVE',t,'FIXTURE',t,'FIXTURE');
   INSERT INTO iam.account(tenant_id,id,person_id,issuer,subject,state,created_by,created_actor_type,updated_by,updated_actor_type)
     VALUES(t,account_key,person_key,CASE WHEN t=a THEN 'https://fixture.invalid/realms/syn-one' ELSE 'https://fixture.invalid/realms/syn-two' END,
         CASE WHEN t=a THEN 'synthetic-one' ELSE 'synthetic-two' END,'ACTIVE',t,'FIXTURE',t,'FIXTURE');
   INSERT INTO iam.appointment(tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,state,created_by,created_actor_type,updated_by,updated_actor_type)
     VALUES(t,appointment_key,person_key,c,'3a110000-0000-4000-8000-000000000004','3a110000-0000-4000-8000-000000000005',true,
         '2020-01-01Z','ACTIVE',t,'FIXTURE',t,'FIXTURE');
   IF t=a THEN
     INSERT INTO iam.company(tenant_id,id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
       VALUES(t,sister,'SYN-SISTER','Synthetic sister','ACTIVE',t,'FIXTURE',t,'FIXTURE');
     INSERT INTO iam.department(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
       VALUES(t,sister,sister,'SYN-SISTER','Synthetic sister department','ACTIVE',t,'FIXTURE',t,'FIXTURE');
     INSERT INTO iam.position(tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
       VALUES(t,sister,sister,'SYN-SISTER','Synthetic sister position','ACTIVE',t,'FIXTURE',t,'FIXTURE');
     INSERT INTO iam.appointment(tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,state,created_by,created_actor_type,updated_by,updated_actor_type)
       VALUES(t,sister_appointment,person_key,sister,sister,sister,false,'2020-01-01Z','ACTIVE',t,'FIXTURE',t,'FIXTURE');
   END IF;
   INSERT INTO iam.role(tenant_id,id,code,template_code,state) VALUES(t,person_key,'SYN-PM55-SELF','R05','ACTIVE');
   INSERT INTO iam.role_version(tenant_id,id,role_id,version_no,actions,release_state) VALUES
       (t,account_key,person_key,1,'["profile.read"]','PUBLISHED'),(t,appointment_key,person_key,2,'["context.switch"]','PUBLISHED');
   INSERT INTO iam.scope_rule(tenant_id,id,scope_kind,condition_ast,state) VALUES(t,person_key,'S0','{}','ACTIVE');
   INSERT INTO iam.role_grant(tenant_id,id,principal_kind,principal_id,role_version_id,scope_id,purpose,approved_by,valid_from,state)
     SELECT t, gen_random_uuid(),'HUMAN',ap.id,release.id,person_key,'PM-01',
       CASE WHEN t=a THEN '3a110000-0000-4000-8000-00000000000e' ELSE '3a110000-0000-4000-8000-00000000000f' END::uuid,
       '2020-01-01Z','ACTIVE'
     FROM iam.appointment ap CROSS JOIN (VALUES (account_key),(appointment_key)) release(id)
     WHERE ap.tenant_id=t AND ap.person_id=person_key;
   INSERT INTO pm55_fixture.read_grant
     SELECT t, ap.company_id,account_key,ap.id,
       CASE WHEN t=a THEN '3a110000-0000-4000-8000-00000000000e' ELSE '3a110000-0000-4000-8000-00000000000f' END::uuid,
       gen_random_uuid(),true,false,statement_timestamp()-interval '1 minute',statement_timestamp()+interval '20 minutes',
       bound-interval '2 days',bound+interval '2 days','R19','audit.read','CURRENT_COMPANY','S2:ID,ACTION,OUTCOME,OCCURRED_AT'
     FROM iam.appointment ap WHERE ap.tenant_id=t AND ap.person_id=person_key;
 END LOOP;
END $seed$;
COMMIT;
