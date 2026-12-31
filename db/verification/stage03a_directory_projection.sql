-- NOT-RUN. psql -X -v oa_directory_fixture=disposable -f <this file>.
-- Owner only, on the authorized disposable database oa_stage03a_directory_fixture
-- with V001–V005 applied by oa_directory_owner. No data survives ROLLBACK.
-- The arrays below are synthetic projection inputs, not grants or a policy source.
-- This checks SQL semantics, not equivalence with JDBC bindings or product authorization.
\set ON_ERROR_STOP on
\if :{?oa_directory_fixture}
\else
\set oa_directory_fixture unset
\endif
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
SET LOCAL statement_timeout = '3s';
SELECT set_config('oa.directory_fixture', :'oa_directory_fixture', true);

DO $$
DECLARE rel regclass;
BEGIN
    IF current_setting('oa.directory_fixture') <> 'disposable'
       OR current_database() <> 'oa_stage03a_directory_fixture'
       OR current_user <> 'oa_directory_owner' OR current_user <> session_user
       OR pg_has_role('oa_runtime', current_user, 'MEMBER')
       OR EXISTS (SELECT FROM pg_roles r WHERE pg_has_role(r.oid, 'MEMBER') AND
                  (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication))
       OR iam.current_tenant() IS NOT NULL THEN
        RAISE EXCEPTION 'Expected authorized disposable owner session without a tenant binding';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant','iam.company','iam.department','iam.person',
                                'iam.position','iam.appointment','iam.org_write_guard']::regclass[] LOOP
        IF NOT EXISTS (SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
                       AND relrowsecurity AND relforcerowsecurity)
           OR has_any_column_privilege('oa_runtime', rel, 'INSERT, UPDATE, REFERENCES')
           OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'Owner, FORCE RLS or runtime ACL differs on %', rel;
        END IF;
    END LOOP;
    IF has_any_column_privilege('oa_runtime', 'iam.org_write_guard', 'SELECT') THEN
        RAISE EXCEPTION 'Runtime must not read the owner fence';
    END IF;
END $$;

-- Fixed synthetic IDs: reuse the same company/person IDs in a second tenant to
-- detect accidental scoping by ID only. Unordered fixture inputs test actual ordering.
CREATE FUNCTION pg_temp.fixture_id(n integer) RETURNS uuid
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
    SELECT ('3a380000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid
$$;

CREATE FUNCTION pg_temp.project_people(
    wanted_tenant uuid, wanted_company uuid, checked_at timestamptz,
    visible uuid[], named uuid[], after_id uuid, fetch_rows integer
) RETURNS TABLE (kind text, id uuid, name text)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog AS $$
    SELECT 'PERSON', p.id, CASE WHEN p.id = ANY (named) THEN p.name::text END
    FROM iam.company c JOIN iam.person p ON p.tenant_id = c.tenant_id
    WHERE c.tenant_id = wanted_tenant AND c.tenant_id = iam.current_tenant()
      AND c.id = wanted_company AND c.state = 'ACTIVE' AND p.state = 'ACTIVE'
      AND EXISTS (
          SELECT 1 FROM iam.appointment a
          JOIN iam.department d ON (d.tenant_id,d.company_id,d.id) = (a.tenant_id,a.company_id,a.department_id)
          JOIN iam.position pos ON (pos.tenant_id,pos.company_id,pos.id) = (a.tenant_id,a.company_id,a.position_id)
          WHERE (a.tenant_id,a.company_id,a.person_id) = (c.tenant_id,c.id,p.id)
            AND a.state = 'ACTIVE' AND d.state = 'ACTIVE' AND pos.state = 'ACTIVE'
            AND a.valid_from <= checked_at AND (a.valid_to IS NULL OR checked_at < a.valid_to)
      )
      AND p.id = ANY (visible) AND (after_id IS NULL OR p.id > after_id)
    ORDER BY p.id LIMIT fetch_rows
$$;

DO $fixture$
DECLARE
    t uuid;
    first_t CONSTANT uuid := pg_temp.fixture_id(1);
    other_t CONSTANT uuid := pg_temp.fixture_id(2);
    company CONSTANT uuid := pg_temp.fixture_id(10);
    sister CONSTANT uuid := pg_temp.fixture_id(11);
    at_time CONSTANT timestamptz := '2026-01-02T00:00:00.123456Z';
    eligible uuid[];
    first_page jsonb;
    next_page jsonb;
    org_page jsonb;
BEGIN
    FOR t IN SELECT unnest(ARRAY[first_t,other_t]) LOOP
        PERFORM set_config('oa.tenant_id', t::text, true);
        INSERT INTO iam.tenant (id,code,name,state,effective_from)
        VALUES (t,t::text,'Synthetic tenant','ACTIVE',at_time);
        INSERT INTO iam.company (tenant_id,id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (t,company,'SYN-C','Synthetic company','ACTIVE',t,'FIXTURE',t,'FIXTURE'),
               (t,sister,'SYN-S','Synthetic sister','ACTIVE',t,'FIXTURE',t,'FIXTURE');
        INSERT INTO iam.department (tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        SELECT t,pg_temp.fixture_id(dep),comp,dep::text,'Synthetic department',state,t,'FIXTURE',t,'FIXTURE'
        FROM (VALUES (20,company,'ACTIVE'),(21,sister,'ACTIVE'),(22,company,'DISABLED'),(10,company,'ACTIVE')) AS d(dep,comp,state);
        INSERT INTO iam.position (tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        SELECT t,pg_temp.fixture_id(pos),comp,pos::text,'Synthetic position',state,t,'FIXTURE',t,'FIXTURE'
        FROM (VALUES (30,company,'ACTIVE'),(31,sister,'ACTIVE'),(32,company,'DISABLED')) AS p(pos,comp,state);
        INSERT INTO iam.person (tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        SELECT t,pg_temp.fixture_id(n),n::text,
               CASE WHEN t = other_t THEN 'Synthetic other tenant' ELSE 'Synthetic same name' END,
               CASE WHEN n = 49 THEN 'DISABLED' ELSE 'ACTIVE' END,t,'FIXTURE',t,'FIXTURE'
        FROM generate_series(40,50) n;
        INSERT INTO iam.appointment (tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,
                                     valid_from,valid_to,state,created_by,created_actor_type,updated_by,updated_actor_type)
        SELECT t,pg_temp.fixture_id(no),pg_temp.fixture_id(person),comp,pg_temp.fixture_id(dept),pg_temp.fixture_id(pos),false,
               at_time + starts * interval '1 microsecond', at_time + ends * interval '1 microsecond',state,t,'FIXTURE',t,'FIXTURE'
        FROM (VALUES (108,48,company,22,30,-1,NULL,'ACTIVE'), -- disabled department
                     (100,40,company,20,30,-1,NULL,'ACTIVE'), -- hidden by explicit ID allowlist
                     (104,44,sister,21,31,-1,NULL,'ACTIVE'),
                     (102,41,company,20,30,-1,NULL,'ACTIVE'), -- second posting, no duplicate
                     (101,41,company,20,30,0,NULL,'ACTIVE'), -- inclusive start, ID only
                     (103,42,company,20,30,-1,NULL,'ACTIVE'),
                     (105,45,company,20,30,1,NULL,'ACTIVE'), -- future
                     (106,46,company,20,30,-1,0,'ACTIVE'), -- exact exclusive end
                     (107,47,company,20,30,-2,-1,'ENDED'),
                     (109,49,company,20,30,-1,NULL,'ACTIVE'), -- disabled person
                     (110,50,company,20,32,-1,NULL,'ACTIVE')) AS a(no,person,comp,dept,pos,starts,ends,state);
    END LOOP;

    SELECT array_agg(pg_temp.fixture_id(n)) INTO eligible FROM generate_series(41,50) n;
    PERFORM set_config('oa.tenant_id', first_t::text, true);
    SELECT jsonb_agg(jsonb_build_array(kind, id) ORDER BY kind, id) INTO org_page
    FROM (
        SELECT 0 AS kind, c.id FROM iam.company c
        WHERE c.tenant_id = first_t AND c.id = company AND c.state = 'ACTIVE'
        UNION ALL
        SELECT 1, d.id FROM iam.department d JOIN iam.company c ON (d.tenant_id,d.company_id) = (c.tenant_id,c.id)
        WHERE c.tenant_id = first_t AND c.id = company AND c.state = 'ACTIVE' AND d.state = 'ACTIVE'
        ORDER BY kind, id LIMIT 4
    ) org;
    IF org_page IS DISTINCT FROM jsonb_build_array(jsonb_build_array(0,company),
        jsonb_build_array(1,company),jsonb_build_array(1,pg_temp.fixture_id(20))) THEN
        RAISE EXCEPTION 'Organization scope or same-ID distinct kinds were not preserved';
    END IF;
    -- With page size 1, these are the first visible row and the lookahead. The
    -- hidden lower UUID must not consume a slot; UUID 41 appears only once.
    SELECT jsonb_agg(to_jsonb(p) ORDER BY p.id) INTO first_page FROM pg_temp.project_people(
        first_t,company,at_time,eligible,ARRAY[pg_temp.fixture_id(42)],NULL,2) p;
    IF first_page IS DISTINCT FROM jsonb_build_array(
        jsonb_build_object('kind','PERSON','id',pg_temp.fixture_id(41),'name',NULL::text),
        jsonb_build_object('kind','PERSON','id',pg_temp.fixture_id(42),'name','Synthetic same name')) THEN
        RAISE EXCEPTION 'First page did not filter/project before LIMIT';
    END IF;
    SELECT jsonb_agg(to_jsonb(p) ORDER BY p.id) INTO next_page FROM pg_temp.project_people(
        first_t,company,at_time,eligible,ARRAY[pg_temp.fixture_id(42)],pg_temp.fixture_id(41),10) p;
    IF next_page IS DISTINCT FROM jsonb_build_array(first_page->1) THEN
        RAISE EXCEPTION 'Keyset or appointment boundary returned unexpected rows';
    END IF;
    IF (SELECT array_agg(p.id ORDER BY p.id) FROM pg_temp.project_people(
        first_t,sister,at_time,eligible,ARRAY[]::uuid[],NULL,10) p) IS DISTINCT FROM ARRAY[pg_temp.fixture_id(44)] THEN
        RAISE EXCEPTION 'Same-tenant sister company was not isolated by the company predicate';
    END IF;
    IF EXISTS (SELECT FROM iam.person WHERE tenant_id = other_t)
       OR EXISTS (SELECT FROM pg_temp.project_people(other_t,company,at_time,eligible,eligible,NULL,10)) THEN
        RAISE EXCEPTION 'Owner crossed FORCE RLS with an explicit tenant parameter';
    END IF;
    PERFORM set_config('oa.tenant_id', other_t::text, true);
    IF (SELECT p.name FROM pg_temp.project_people(other_t,company,at_time,eligible,eligible,pg_temp.fixture_id(41),10) p)
       IS DISTINCT FROM 'Synthetic other tenant' THEN
        RAISE EXCEPTION 'Reused person/company IDs were not isolated';
    END IF;
    PERFORM set_config('oa.tenant_id','',true);
    IF EXISTS (SELECT FROM iam.person) OR EXISTS (SELECT FROM iam.org_write_guard)
       OR EXISTS (SELECT FROM pg_temp.project_people(first_t,company,at_time,eligible,eligible,NULL,10)) THEN
        RAISE EXCEPTION 'Unbound owner saw a protected row';
    END IF;
END $fixture$;
ROLLBACK;

-- Recheck transaction-local binding on the same physical connection.
DO $$ BEGIN
    IF iam.current_tenant() IS NOT NULL OR EXISTS (SELECT FROM iam.person) THEN
        RAISE EXCEPTION 'Owner context leaked after rollback';
    END IF;
END $$;
