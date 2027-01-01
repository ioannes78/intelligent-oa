-- Disposable PM-04 fixture. This is not a repository migration.
BEGIN;
DO $guard$ BEGIN
    IF current_database() <> 'oa_pm04_fixed_pilot' OR session_user <> 'trial_admin' THEN
        RAISE EXCEPTION 'Wrong disposable fixture database or principal';
    END IF;
END $guard$;
REVOKE CREATE,TEMP ON DATABASE oa_pm04_fixed_pilot FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA pm04_fixture;
REVOKE ALL ON SCHEMA pm04_fixture FROM PUBLIC;
GRANT USAGE ON SCHEMA pm04_fixture TO pm04_reader,pm04_executor;
GRANT USAGE ON SCHEMA iam TO pm04_executor;
GRANT EXECUTE ON FUNCTION iam.current_tenant() TO pm04_executor;
CREATE POLICY pm04_fixture_fence ON iam.org_write_guard TO pm04_executor
    USING (tenant_id=iam.current_tenant()) WITH CHECK (tenant_id=iam.current_tenant());
GRANT SELECT (tenant_id),UPDATE (write_flip) ON iam.org_write_guard TO pm04_executor;
GRANT SELECT (id,authz_epoch,state,effective_from,effective_to),UPDATE (authz_epoch) ON iam.tenant TO pm04_executor;
GRANT SELECT (tenant_id,id,account_id,appointment_id,account_epoch,tenant_epoch,row_version)
    ON iam.context_session TO pm04_executor;
GRANT SELECT (tenant_id,id,person_id,issuer,subject,authz_epoch,state),UPDATE (authz_epoch)
    ON iam.account TO pm04_executor;
GRANT SELECT (tenant_id,id,state),UPDATE (state) ON iam.person TO pm04_executor;
GRANT SELECT (tenant_id,id,person_id,company_id,department_id,position_id,state,valid_from,valid_to)
    ON iam.appointment TO pm04_executor;
GRANT SELECT (tenant_id,id,company_id,state),UPDATE (state) ON iam.position TO pm04_executor;
GRANT SELECT (tenant_id,id,name,state) ON iam.company TO pm04_executor;
GRANT SELECT (tenant_id,id,company_id,name,state) ON iam.department TO pm04_executor;

CREATE TABLE pm04_fixture.pilot_grant (
    singleton boolean PRIMARY KEY CHECK (singleton),
    tenant_id uuid NOT NULL, company_id uuid NOT NULL, appointment_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    valid_from timestamptz NOT NULL, valid_to timestamptz NOT NULL,
    allowed boolean NOT NULL, explicitly_denied boolean NOT NULL,
    CHECK (valid_from < valid_to)
);
INSERT INTO pm04_fixture.pilot_grant VALUES
    (true, '11111111-0000-4000-8000-000000000001', '11111111-0000-4000-8000-000000000010',
     '11111111-0000-4000-8000-000000000060', 1, now()-interval '1 minute', now()+interval '10 minutes', true, false);
GRANT SELECT ON pm04_fixture.pilot_grant TO pm04_executor;
-- Separate synthetic writer used only to exercise committed grant changes.
GRANT USAGE ON SCHEMA pm04_fixture TO oa_directory_owner;
GRANT SELECT (revision), UPDATE (valid_to,revision,allowed,explicitly_denied)
    ON pm04_fixture.pilot_grant TO oa_directory_owner;
-- Ephemeral fixture-only cursor state. The direct reader has no table rights.
CREATE TABLE pm04_fixture.continuation (
    token text PRIMARY KEY, session_id uuid NOT NULL, account_id uuid NOT NULL,
    appointment_id uuid NOT NULL, company_id uuid NOT NULL, row_version bigint NOT NULL,
    account_epoch bigint NOT NULL, tenant_epoch bigint NOT NULL, grant_revision bigint NOT NULL,
    page_size int NOT NULL, after_kind text NOT NULL, after_id uuid NOT NULL,
    expires timestamptz NOT NULL
);
GRANT SELECT,INSERT ON pm04_fixture.continuation TO pm04_executor;

CREATE FUNCTION pm04_fixture.read_orgs(p_issuer text,p_subject text,p_session uuid,p_size integer,p_cursor text)
RETURNS TABLE(kind text,id uuid,name text,next_cursor text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET row_security=on
SET "oa.tenant_id"='11111111-0000-4000-8000-000000000001'
AS $body$
DECLARE
    tenant constant uuid := '11111111-0000-4000-8000-000000000001';
    epoch bigint;
    chosen record;
    permit record;
    checkpoint record;
    item record;
    checked_at timestamptz;
    token text;
    after_kind text;
    after_id uuid;
    seen integer := 0;
BEGIN
    IF current_database() <> 'oa_pm04_fixed_pilot' OR session_user <> 'pm04_reader'
        OR current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='Wrong fixture binding';
    END IF;
    IF p_issuer IS DISTINCT FROM 'https://fixture.invalid/realms/syn-one' OR p_subject IS NULL
        OR p_session IS NULL OR p_size IS NULL OR p_size < 1 OR p_size > 100
        OR (p_cursor IS NOT NULL AND p_cursor !~ '^[0-9a-f]{32}$') THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='Pilot scope denied';
    END IF;
    -- Same lock order and keys as the repository JDBC qualification path.
    PERFORM 1 FROM iam.org_write_guard g WHERE g.tenant_id=tenant FOR SHARE NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='Missing fence'; END IF;
    SELECT t.authz_epoch INTO STRICT epoch FROM iam.tenant t WHERE t.id=tenant FOR SHARE NOWAIT;
    IF NOT pg_try_advisory_xact_lock(hashtextextended('oa:context:'||tenant||':'||p_session,0)) THEN
        RAISE EXCEPTION USING ERRCODE='55P03', MESSAGE='Selection is busy';
    END IF;
    SELECT s.id AS session_id,s.account_id,s.appointment_id,s.row_version,s.account_epoch,
           s.tenant_epoch, ap.company_id, t.effective_from,t.effective_to,ap.valid_from,ap.valid_to
      INTO chosen
      FROM iam.context_session s
      JOIN iam.tenant t ON t.id=s.tenant_id
      JOIN iam.account a ON (a.tenant_id,a.id)=(s.tenant_id,s.account_id)
      JOIN iam.person p ON (p.tenant_id,p.id)=(a.tenant_id,a.person_id)
      JOIN iam.appointment ap ON (ap.tenant_id,ap.id,ap.person_id)=(s.tenant_id,s.appointment_id,p.id)
      JOIN iam.company c ON (c.tenant_id,c.id)=(ap.tenant_id,ap.company_id)
      JOIN iam.department d ON (d.tenant_id,d.company_id,d.id)=(ap.tenant_id,ap.company_id,ap.department_id)
      JOIN iam.position pos ON (pos.tenant_id,pos.company_id,pos.id)=(ap.tenant_id,ap.company_id,ap.position_id)
     WHERE s.tenant_id=tenant AND s.id=p_session AND s.tenant_epoch=epoch AND s.account_epoch=a.authz_epoch
       AND a.issuer COLLATE pg_catalog."C"=p_issuer AND a.subject COLLATE pg_catalog."C"=p_subject
       AND t.state='ACTIVE' AND a.state='ACTIVE' AND p.state='ACTIVE' AND ap.state='ACTIVE'
       AND c.state='ACTIVE' AND d.state='ACTIVE' AND pos.state='ACTIVE'
     FOR SHARE OF a,p,pos NOWAIT;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='No valid current appointment'; END IF;

    checked_at := clock_timestamp();
    IF chosen.effective_from>checked_at OR chosen.effective_to<=checked_at
       OR chosen.valid_from>checked_at OR chosen.valid_to<=checked_at THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='Current appointment is not effective';
    END IF;
    SELECT g.revision,g.valid_to INTO permit FROM pm04_fixture.pilot_grant g
    WHERE g.tenant_id=tenant AND g.company_id=chosen.company_id AND g.appointment_id=chosen.appointment_id
      AND g.allowed AND NOT g.explicitly_denied AND g.valid_from<=checked_at AND checked_at<g.valid_to;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='No current pilot grant'; END IF;

    IF p_cursor IS NOT NULL THEN
        SELECT f.after_kind,f.after_id INTO checkpoint FROM pm04_fixture.continuation f
        WHERE f.token=p_cursor AND f.session_id=chosen.session_id AND f.account_id=chosen.account_id
          AND f.appointment_id=chosen.appointment_id AND f.company_id=chosen.company_id
          AND f.row_version=chosen.row_version AND f.account_epoch=chosen.account_epoch
          AND f.tenant_epoch=chosen.tenant_epoch AND f.grant_revision=permit.revision
          AND f.page_size=p_size AND checked_at<f.expires;
        IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='Invalid pilot continuation'; END IF;
        after_kind:=checkpoint.after_kind;
        after_id:=checkpoint.after_id;
    END IF;

    FOR item IN
        WITH allowed_row AS (
            SELECT 'COMPANY'::text AS row_kind,c.id AS row_id,c.name::text AS row_name
            FROM iam.company c WHERE c.tenant_id=tenant AND c.id=chosen.company_id AND c.state='ACTIVE'
            UNION ALL
            SELECT 'DEPARTMENT',d.id,d.name::text FROM iam.department d
            WHERE d.tenant_id=tenant AND d.company_id=chosen.company_id AND d.state='ACTIVE'
        ), bounded AS MATERIALIZED (
            SELECT a.* FROM allowed_row a
            WHERE after_kind IS NULL OR (a.row_kind,a.row_id)>(after_kind,after_id)
            ORDER BY a.row_kind,a.row_id LIMIT p_size+1
        )
        SELECT b.*, lead(b.row_id) OVER (ORDER BY b.row_kind,b.row_id) AS next_id
        FROM bounded b ORDER BY b.row_kind,b.row_id LIMIT p_size
    LOOP
        seen:=seen+1;
        next_cursor:=NULL;
        IF seen=p_size AND item.next_id IS NOT NULL THEN
            token:=replace(gen_random_uuid()::text,'-','');
            INSERT INTO pm04_fixture.continuation VALUES
                (token,chosen.session_id,chosen.account_id,chosen.appointment_id,chosen.company_id,
                 chosen.row_version,chosen.account_epoch,chosen.tenant_epoch,permit.revision,p_size,
                 item.row_kind,item.row_id,least(permit.valid_to,checked_at+interval '45 seconds'));
            next_cursor:=token;
        END IF;
        kind:=item.row_kind;
        id:=item.row_id;
        name:=item.row_name;
        RETURN NEXT;
    END LOOP;
END $body$;
ALTER FUNCTION pm04_fixture.read_orgs(text,text,uuid,integer,text) OWNER TO pm04_executor;
REVOKE ALL ON FUNCTION pm04_fixture.read_orgs(text,text,uuid,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pm04_fixture.read_orgs(text,text,uuid,integer,text) TO pm04_reader;
COMMIT;
