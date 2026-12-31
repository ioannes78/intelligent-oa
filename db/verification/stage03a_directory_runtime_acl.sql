-- NOT-RUN. psql -X -v oa_directory_fixture=disposable -f <this file>.
-- Use a separate direct oa_runtime login to the authorized disposable database
-- oa_stage03a_directory_fixture (V001–V005). No synthetic rows need be committed.
-- This records the current blockers; it is not the future least-privilege test.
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
       OR current_user <> 'oa_runtime' OR current_user <> session_user
       OR EXISTS (SELECT FROM pg_roles r WHERE pg_has_role(r.oid, 'MEMBER') AND
                  (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication))
       OR iam.current_tenant() IS NOT NULL THEN
        RAISE EXCEPTION 'Expected direct unprivileged runtime connection without a tenant binding';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant','iam.company','iam.department','iam.person',
                                'iam.position','iam.appointment','iam.org_write_guard']::regclass[] LOOP
        IF NOT EXISTS (SELECT FROM pg_class WHERE oid = rel AND NOT pg_has_role(relowner, 'MEMBER')
                       AND relrowsecurity AND relforcerowsecurity)
           OR has_any_column_privilege(rel, 'INSERT, UPDATE, REFERENCES')
           OR has_table_privilege(rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'Runtime ownership, FORCE RLS or write ACL differs on %', rel;
        END IF;
    END LOOP;

    -- V001 grants the existing role base SELECT. RLS is a tenant boundary;
    -- a bound database role can still directly read same-tenant names/IDs.
    -- Do not mistake this role for the final row/field-constrained directory role.
    IF NOT has_column_privilege('iam.person','name','SELECT')
       OR NOT has_column_privilege('iam.person','person_no','SELECT')
       OR has_any_column_privilege('iam.org_write_guard', 'SELECT') THEN
        RAISE EXCEPTION 'Baseline runtime read/fence ACL differs from the candidate assumptions';
    END IF;
    BEGIN
        PERFORM tenant_id FROM iam.org_write_guard FOR SHARE NOWAIT;
        RAISE EXCEPTION 'Runtime unexpectedly executed the owner fence query';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        PERFORM authz_epoch FROM iam.tenant WHERE id = iam.current_tenant() FOR SHARE NOWAIT;
        RAISE EXCEPTION 'Runtime unexpectedly executed a locking tenant read';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    IF EXISTS (SELECT FROM iam.person) THEN
        RAISE EXCEPTION 'Runtime saw people with no binding';
    END IF;
    PERFORM set_config('oa.tenant_id','3a380000-0000-4000-8000-000000000001',true);
    BEGIN
        UPDATE iam.person SET name = 'Synthetic never written' WHERE false;
        RAISE EXCEPTION 'Runtime unexpectedly executed direct person DML';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END $$;
ROLLBACK;

DO $$ BEGIN
    IF iam.current_tenant() IS NOT NULL OR EXISTS (SELECT FROM iam.person) THEN
        RAISE EXCEPTION 'Runtime context leaked after rollback';
    END IF;
END $$;
