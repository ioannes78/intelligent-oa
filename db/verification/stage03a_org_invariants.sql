-- psql, direct connection as the same dedicated non-superuser/non-BYPASSRLS
-- migration owner, against an authorized, disposable database after V001–V005.
-- Self-contained synthetic fixtures; do not run in a shared or production DB.
-- This is a one-connection verifier, not a two-session contention test.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $$
DECLARE rel regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime' OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Verifier requires the direct, unprivileged fixture owner connection';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant','iam.company','iam.department','iam.appointment','iam.org_write_guard']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole AND relrowsecurity AND relforcerowsecurity
        ) OR EXISTS (
            SELECT FROM pg_policy WHERE polrelid = rel AND polname = 'v005_preflight_read'
        ) OR has_any_column_privilege('oa_runtime', rel, 'INSERT, UPDATE, REFERENCES')
          OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'Unexpected ownership, FORCE RLS, preflight policy or runtime ACL on %', rel;
        END IF;
    END LOOP;
    IF has_any_column_privilege('oa_runtime', 'iam.org_write_guard', 'SELECT')
       OR has_function_privilege('oa_runtime', 'iam.initialize_org_write_guard()', 'EXECUTE')
       OR has_function_privilege('oa_runtime', 'iam.fence_org_write()', 'EXECUTE')
       OR has_function_privilege('oa_runtime', 'iam.check_org_invariants()', 'EXECUTE')
       OR has_function_privilege('oa_runtime', 'iam.protect_org_history()', 'EXECUTE') THEN
        RAISE EXCEPTION 'Runtime must not access the owner fence or trigger functions';
    END IF;
    IF iam.current_tenant() IS NOT NULL OR EXISTS (SELECT FROM iam.org_write_guard) THEN
        RAISE EXCEPTION 'Fixture starts with residual tenant context or visible guard rows';
    END IF;
END $$;

-- A failed assertion has P0001, never one of the expected codes. Check the
-- diagnostic constraint as well, so an unrelated FK/CHECK failure cannot pass.
CREATE FUNCTION pg_temp.expect_org_error(command text, expected_state text, expected_constraint text DEFAULT '') RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
DECLARE failed_constraint text;
BEGIN
    BEGIN
        EXECUTE command;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS failed_constraint = CONSTRAINT_NAME;
        IF SQLSTATE <> expected_state OR failed_constraint IS DISTINCT FROM expected_constraint THEN
            RAISE;
        END IF;
        RETURN;
    END;
    RAISE EXCEPTION 'Expected SQLSTATE % (%) but the command succeeded: %', expected_state, expected_constraint, command;
END $$;

DO $fixture$
DECLARE
    t CONSTANT uuid := '3a030000-0000-4000-8000-000000000001';
    other_t CONSTANT uuid := '3a030000-0000-4000-8000-000000000002';
    c1 CONSTANT uuid := '3a030000-0000-4000-8000-000000000010';
    c2 CONSTANT uuid := '3a030000-0000-4000-8000-000000000011';
    c3 CONSTANT uuid := '3a030000-0000-4000-8000-000000000012';
    remote_c CONSTANT uuid := '3a030000-0000-4000-8000-000000000019';
    d1 CONSTANT uuid := '3a030000-0000-4000-8000-000000000020';
    d2 CONSTANT uuid := '3a030000-0000-4000-8000-000000000021';
    d3 CONSTANT uuid := '3a030000-0000-4000-8000-000000000022';
    d4 CONSTANT uuid := '3a030000-0000-4000-8000-000000000023';
    p1 CONSTANT uuid := '3a030000-0000-4000-8000-000000000030';
    p2 CONSTANT uuid := '3a030000-0000-4000-8000-000000000031';
    person CONSTANT uuid := '3a030000-0000-4000-8000-000000000040';
    person2 CONSTANT uuid := '3a030000-0000-4000-8000-000000000041';
    a1 CONSTANT uuid := '3a030000-0000-4000-8000-000000000050';
    a2 CONSTANT uuid := '3a030000-0000-4000-8000-000000000051';
    a3 CONSTANT uuid := '3a030000-0000-4000-8000-000000000052';
    a4 CONSTANT uuid := '3a030000-0000-4000-8000-000000000053';
    a5 CONSTANT uuid := '3a030000-0000-4000-8000-000000000054';
    a6 CONSTANT uuid := '3a030000-0000-4000-8000-000000000055';
    a7 CONSTANT uuid := '3a030000-0000-4000-8000-000000000056';
    a8 CONSTANT uuid := '3a030000-0000-4000-8000-000000000057';
    company_insert CONSTANT text := 'INSERT INTO iam.company (tenant_id,id,parent_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type) VALUES ';
    company_row CONSTANT text := '(%1$L,%2$L,%3$L,%4$L,%4$L,''ACTIVE'',%1$L,''FIXTURE'',%1$L,''FIXTURE'')';
    dept_insert CONSTANT text := 'INSERT INTO iam.department (tenant_id,id,company_id,parent_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type) VALUES ';
    dept_row CONSTANT text := '(%1$L,%2$L,%3$L,%4$L,%5$L,%5$L,''ACTIVE'',%1$L,''FIXTURE'',%1$L,''FIXTURE'')';
    ap_insert CONSTANT text := 'INSERT INTO iam.appointment (tenant_id,id,person_id,company_id,department_id,position_id,primary_flag,valid_from,valid_to,state,created_by,created_actor_type,updated_by,updated_actor_type) VALUES ';
    ap_row CONSTANT text := '(%1$L,%2$L,%3$L,%4$L,%5$L,%6$L,%7$L,%8$L,%9$L,%10$L,%1$L,''FIXTURE'',%1$L,''FIXTURE'')';
BEGIN
    PERFORM pg_temp.expect_org_error(company_insert || format(company_row, t, c1, NULL, 'V005-C1'), '42501');
    PERFORM set_config('oa.tenant_id', other_t::text, true);
    INSERT INTO iam.tenant (id, code, name, state, effective_from) VALUES (other_t, 'V005-T2', 'Synthetic V005 tenant two', 'ACTIVE', '2000-01-01T00:00:00Z');
    EXECUTE company_insert || format(company_row, other_t, c1, NULL, 'V005-C1') || ',' || format(company_row, other_t, remote_c, NULL, 'V005-REMOTE');
    EXECUTE dept_insert || format(dept_row, other_t, d1, c1, NULL, 'V005-D1');
    INSERT INTO iam.person (tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (other_t, person, 'V005-PERSON', 'Synthetic person', 'ACTIVE', other_t, 'FIXTURE', other_t, 'FIXTURE');
    INSERT INTO iam.position (tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (other_t, p1, c1, 'V005-POS1', 'Synthetic position', 'ACTIVE', other_t, 'FIXTURE', other_t, 'FIXTURE');
    EXECUTE ap_insert || format(ap_row, other_t, a1, person, c1, d1, p1, true, '2000-01-01T00:00:00Z', NULL, 'ACTIVE');

    PERFORM set_config('oa.tenant_id', t::text, true);
    INSERT INTO iam.tenant (id, code, name, state, effective_from) VALUES (t, 'V005-T1', 'Synthetic V005 tenant one', 'ACTIVE', '2000-01-01T00:00:00Z');
    -- Valid bulk INSERT in reverse parent order, and UUID reuse between tenants.
    EXECUTE company_insert || format(company_row, t, c3, c2, 'V005-C3') || ','
        || format(company_row, t, c2, c1, 'V005-C2') || ',' || format(company_row, t, c1, NULL, 'V005-C1');
    EXECUTE dept_insert || format(dept_row, t, d3, c1, d2, 'V005-D3') || ','
        || format(dept_row, t, d2, c1, d1, 'V005-D2') || ',' || format(dept_row, t, d1, c1, NULL, 'V005-D1') || ','
        || format(dept_row, t, d4, c2, NULL, 'V005-D4');
    IF (SELECT array_agg(tenant_id) FROM iam.org_write_guard) IS DISTINCT FROM ARRAY[t]
       OR EXISTS (SELECT FROM iam.company WHERE tenant_id = other_t) THEN
        RAISE EXCEPTION 'Expected owner FORCE RLS on the guard and organizations';
    END IF;

    PERFORM pg_temp.expect_org_error(format('UPDATE iam.company SET parent_id = %L WHERE id = %L', c3, c1), '23514', 'company_parent_acyclic');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.department SET parent_id = %L WHERE id = %L', d3, d1), '23514', 'department_parent_acyclic');
    -- Individually plausible updates collectively form a cycle.
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.company SET parent_id = CASE WHEN id = %1$L THEN %2$L::uuid ELSE %1$L::uuid END WHERE id IN (%1$L,%2$L)', c1, c2), '23514', 'company_parent_acyclic');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.department SET parent_id = CASE WHEN id = %1$L THEN %2$L::uuid ELSE %1$L::uuid END WHERE id IN (%1$L,%2$L)', d1, d2), '23514', 'department_parent_acyclic');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.company SET parent_id = %L WHERE id = %L', remote_c, c3), '23503', 'company_tenant_id_parent_id_fkey');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.department SET parent_id = %L WHERE id = %L', d4, d3), '23503', 'department_tenant_id_company_id_parent_id_fkey');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.company SET tenant_id = %L WHERE id = %L', other_t, c3), '42501');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.company SET id = %L WHERE id = %L', remote_c, c3), '23514', 'org_identity_immutable');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.department SET company_id = %L, parent_id = NULL WHERE id = %L', c2, d3), '23514', 'department_company_immutable');
    -- A valid bulk rotation would temporarily cycle if checked before all rows
    -- had changed; the final graph is acyclic whatever the executor row order.
    UPDATE iam.company SET parent_id = CASE WHEN id = c1 THEN c2 ELSE NULL END WHERE id IN (c1,c2);
    UPDATE iam.department SET parent_id = CASE WHEN id = d1 THEN d2 ELSE NULL END WHERE id IN (d1,d2);
    UPDATE iam.company SET state = 'DISABLED' WHERE id = c3;
    IF (SELECT parent_id FROM iam.company WHERE id = c1) IS DISTINCT FROM c2
       OR (SELECT parent_id FROM iam.department WHERE id = d1) IS DISTINCT FROM d2
       OR (SELECT state FROM iam.company WHERE id = c3) IS DISTINCT FROM 'DISABLED' THEN
        RAISE EXCEPTION 'Expected legal bulk reparenting and in-place deactivation';
    END IF;
    PERFORM pg_temp.expect_org_error(format('DELETE FROM iam.company WHERE id = %L', c3), '23514', 'org_history_preserved');
    PERFORM pg_temp.expect_org_error('TRUNCATE iam.department CASCADE', '23514', 'org_history_preserved');

    INSERT INTO iam.person (tenant_id,id,person_no,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t, person, 'V005-PERSON', 'Synthetic person', 'ACTIVE', t, 'FIXTURE', t, 'FIXTURE'),
           (t, person2, 'V005-PERSON2', 'Synthetic second person', 'ACTIVE', t, 'FIXTURE', t, 'FIXTURE');
    INSERT INTO iam.position (tenant_id,id,company_id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
    VALUES (t, p1, c1, 'V005-POS1', 'Synthetic position', 'ACTIVE', t, 'FIXTURE', t, 'FIXTURE'),
           (t, p2, c2, 'V005-POS2', 'Synthetic position', 'ACTIVE', t, 'FIXTURE', t, 'FIXTURE');
    EXECUTE ap_insert || format(ap_row, t, a1, person, c1, d1, p1, true, '2000-01-01T00:00:00Z', '2001-01-01T00:00:00Z', 'ENDED') || ','
        || format(ap_row, t, a2, person, c1, d1, p1, true, '2001-01-01T00:00:00Z', NULL, 'ACTIVE') || ','
        || format(ap_row, t, a3, person, c1, d2, p1, false, '2000-01-01T00:00:00Z', NULL, 'ACTIVE') || ','
        || format(ap_row, t, a4, person, c2, d4, p2, true, '2000-01-01T00:00:00Z', NULL, 'ACTIVE') || ','
        || format(ap_row, t, a5, person2, c1, d1, p1, true, '2000-01-01T00:00:00Z', NULL, 'ACTIVE');
    PERFORM pg_temp.expect_org_error(ap_insert || format(ap_row, t, a6, person, c1, d2, p1, true, '2000-06-01T00:00:00Z', '2001-01-01T00:00:00Z', 'ACTIVE'), '23P01', 'appointment_primary_no_overlap');
    PERFORM pg_temp.expect_org_error(ap_insert || format(ap_row, t, a6, person, c1, d2, p1, true, '2099-01-01T00:00:00Z', NULL, 'ACTIVE'), '23P01', 'appointment_primary_no_overlap');
    PERFORM pg_temp.expect_org_error(ap_insert || format(ap_row, t, a6, person, c2, d4, p2, false, '2000-01-01T00:00:00Z', NULL, 'ENDED'), '23514', 'appointment_valid_history');
    PERFORM pg_temp.expect_org_error(ap_insert || format(ap_row, t, a6, person, c2, d4, p2, false, '2000-01-01T00:00:00Z', 'infinity', 'ACTIVE'), '23514', 'appointment_valid_history');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.appointment SET state = ''ENDED'', valid_to = statement_timestamp() + interval ''1 day'' WHERE id = %L', a2), '23514', 'appointment_end_not_future');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.appointment SET primary_flag = false WHERE id = %L', a2), '23514', 'appointment_history_immutable');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.appointment SET state = ''ACTIVE'' WHERE id = %L', a1), '23514', 'appointment_end_transition');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.appointment SET person_id = %L WHERE id = %L', person2, a2), '23514', 'appointment_history_immutable');
    PERFORM pg_temp.expect_org_error(format('DELETE FROM iam.appointment WHERE id = %L', a1), '23514', 'org_history_preserved');

    UPDATE iam.appointment SET state = 'ENDED', valid_to = '2002-01-01T00:00:00Z' WHERE id = a2;
    -- At first only the two new rows would overlap; the rejected bulk write
    -- must leave neither row behind. Adjacent replacements then succeed.
    PERFORM pg_temp.expect_org_error(ap_insert || format(ap_row, t, a6, person, c1, d1, p1, true, '2002-01-01T00:00:00Z', '2004-01-01T00:00:00Z', 'ACTIVE') || ','
        || format(ap_row, t, a7, person, c1, d2, p1, true, '2003-01-01T00:00:00Z', NULL, 'ACTIVE'), '23P01', 'appointment_primary_no_overlap');
    EXECUTE ap_insert || format(ap_row, t, a6, person, c1, d1, p1, true, '2002-01-01T00:00:00Z', '2004-01-01T00:00:00Z', 'ACTIVE') || ','
        || format(ap_row, t, a7, person, c1, d2, p1, true, '2004-01-01T00:00:00Z', NULL, 'ACTIVE');
    PERFORM pg_temp.expect_org_error(format('UPDATE iam.appointment SET state = ''ENDED'', valid_to = ''2004-01-02T00:00:00Z'' WHERE id = %L', a6), '23514', 'appointment_end_transition');
    UPDATE iam.appointment SET state = 'ENDED' WHERE id = a6;
    IF (SELECT count(*) FROM iam.appointment WHERE id IN (a1,a2,a6) AND state = 'ENDED') <> 3 THEN
        RAISE EXCEPTION 'Expected both forms of closure and preservation of earlier history';
    END IF;
    -- Do not fall back to RLS-filtered reads when the required fence is absent.
    DELETE FROM iam.org_write_guard WHERE tenant_id = t;
    PERFORM pg_temp.expect_org_error(ap_insert || format(ap_row, t, a8, person, c1, d1, p1, false, '2000-01-01T00:00:00Z', NULL, 'ACTIVE'), '55000', 'org_write_guard_present');
    IF EXISTS (SELECT FROM iam.appointment WHERE id = a8) THEN
        RAISE EXCEPTION 'Failed writes left appointment rows behind';
    END IF;
END $fixture$;
ROLLBACK;

BEGIN ISOLATION LEVEL REPEATABLE READ;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
SELECT set_config('oa.tenant_id', '3a030000-0000-4000-8000-000000000003', true);
INSERT INTO iam.tenant (id, code, name, state, effective_from)
VALUES (iam.current_tenant(), 'V005-RR', 'Synthetic repeatable-read tenant', 'ACTIVE', '2000-01-01T00:00:00Z');
DO $$
BEGIN
    BEGIN
        INSERT INTO iam.company (tenant_id,id,code,name,state,created_by,created_actor_type,updated_by,updated_actor_type)
        VALUES (iam.current_tenant(), '3a030000-0000-4000-8000-000000000010', 'V005-RR', 'Synthetic RR company',
                'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
        RAISE EXCEPTION 'Expected writes at REPEATABLE READ to be rejected';
    EXCEPTION WHEN SQLSTATE '25000' THEN
        IF SQLERRM <> 'Organization writes require READ COMMITTED' THEN RAISE; END IF;
    END;
END $$;
ROLLBACK;
