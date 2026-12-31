-- NOT-RUN. Use psql after V001–V006 in an authorized, disposable database.
-- Connect directly as the dedicated non-superuser/non-BYPASSRLS migration owner.
-- Self-contained synthetic identities and receipts; all changes are rolled back.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $$
DECLARE receipt CONSTANT regclass := 'ops.org_command_receipt'::regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Verifier requires a direct, non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_class WHERE oid = receipt AND relowner = current_user::regrole
          AND relkind = 'r' AND relpersistence = 'p' AND relrowsecurity AND relforcerowsecurity
    ) THEN
        RAISE EXCEPTION 'Expected a durable table with owner FORCE RLS';
    END IF;
    IF EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = receipt AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = receipt AND acl.grantee <> current_user::regrole::oid
    ) OR has_any_column_privilege('oa_runtime', receipt, 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', receipt, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
        RAISE EXCEPTION 'PUBLIC, oa_runtime and other non-owner roles must have no receipt ACL';
    END IF;
    IF (SELECT count(*) FROM pg_policy WHERE polrelid = receipt) <> 2 OR EXISTS (
        SELECT FROM pg_policy WHERE polrelid = receipt
          AND (polroles <> ARRAY[current_user::regrole::oid] OR polcmd NOT IN ('r', 'a'))
    ) THEN
        RAISE EXCEPTION 'Expected only owner read and insert policies';
    END IF;
END $$;

-- Check both SQLSTATE and the named constraint to avoid false passes from an
-- unrelated check or FK. The helper is temporary and executes as its caller.
CREATE FUNCTION pg_temp.expect_receipt_error(command text, expected_state text, expected_constraint text DEFAULT '')
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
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
    RAISE EXCEPTION 'Expected receipt SQLSTATE % (%), but the command succeeded', expected_state, expected_constraint;
END $$;
REVOKE ALL ON FUNCTION pg_temp.expect_receipt_error(text, text, text) FROM PUBLIC, oa_runtime;

DO $fixture$
DECLARE
    t CONSTANT uuid := '3a060000-0000-4000-8000-000000000001';
    other_t CONSTANT uuid := '3a060000-0000-4000-8000-000000000002';
    company CONSTANT uuid := '3a060000-0000-4000-8000-000000000010';
    dept CONSTANT uuid := '3a060000-0000-4000-8000-000000000020';
    position_id_fixture CONSTANT uuid := '3a060000-0000-4000-8000-000000000030';
    person CONSTANT uuid := '3a060000-0000-4000-8000-000000000040';
    acct CONSTANT uuid := '3a060000-0000-4000-8000-000000000050';
    alt_acct CONSTANT uuid := '3a060000-0000-4000-8000-000000000051';
    foreign_acct CONSTANT uuid := '3a060000-0000-4000-8000-000000000052';
    ap CONSTANT uuid := '3a060000-0000-4000-8000-000000000060';
    alt_ap CONSTANT uuid := '3a060000-0000-4000-8000-000000000061';
    foreign_ap CONSTANT uuid := '3a060000-0000-4000-8000-000000000062';
    actions CONSTANT text[] := ARRAY['org.create', 'org.update', 'org.deactivate', 'person.create',
                                     'account.update', 'appointment.create', 'appointment.end'];
    digest CONSTANT bytea := sha256(convert_to('synthetic command input', 'UTF8'));
    insert_sql CONSTANT text := 'INSERT INTO ops.org_command_receipt '
        '(tenant_id, account_id, appointment_id, command_key, action_code, input_digest, resource_id, result_version) VALUES ';
    row_fmt CONSTANT text := '(%L,%L,%L,%L,%L,%L,%L,%L)';
    fixture_t uuid;
    action text;
    bad_key text;
    bad_size integer;
BEGIN
    -- Reuse principal UUIDs across tenants to test tenant-specific keys. The
    -- extra principal UUIDs are unique to each tenant for the FK checks.
    FOREACH fixture_t IN ARRAY ARRAY[t, other_t] LOOP
        PERFORM set_config('oa.tenant_id', fixture_t::text, true);
        INSERT INTO iam.tenant (id, code, name, state, effective_from)
        VALUES (fixture_t, 'V006-' || fixture_t::text, 'Synthetic V006 tenant', 'ACTIVE', '2000-01-01T00:00:00Z');
        INSERT INTO iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, company, 'V006-C', 'Synthetic company', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, dept, company, 'V006-D', 'Synthetic department', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, position_id_fixture, company, 'V006-POS', 'Synthetic position', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, person, 'V006-P', 'Synthetic person', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, acct, person, 'https://fixture.invalid/v006', 'main', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE'),
               (fixture_t, CASE WHEN fixture_t = t THEN alt_acct ELSE foreign_acct END, person,
                'https://fixture.invalid/v006', 'other', 'DISABLED', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag,
                                     valid_from, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, ap, person, company, dept, position_id_fixture, true, '2000-01-01T00:00:00Z', 'ACTIVE',
                fixture_t, 'FIXTURE', fixture_t, 'FIXTURE'),
               (fixture_t, CASE WHEN fixture_t = t THEN alt_ap ELSE foreign_ap END, person, company, dept, position_id_fixture, false,
                '2000-01-01T00:00:00Z', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        EXECUTE insert_sql || format(row_fmt, fixture_t, acct, ap, 'same-key', 'org.create', digest, company, 0);
    END LOOP;

    PERFORM set_config('oa.tenant_id', '', true);
    IF EXISTS (SELECT FROM ops.org_command_receipt) THEN
        RAISE EXCEPTION 'Receipt visible without tenant context';
    END IF;
    PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, ap, 'missing-context', 'org.create', digest, company, 0), '42501');

    PERFORM set_config('oa.tenant_id', t::text, true);
    IF (SELECT count(*) FROM ops.org_command_receipt WHERE command_key = 'same-key') <> 1
       OR EXISTS (SELECT FROM ops.org_command_receipt WHERE tenant_id = other_t) THEN
        RAISE EXCEPTION 'Expected exactly the bound tenant receipt under owner FORCE RLS';
    END IF;
    PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, other_t, acct, ap, 'wrong-context', 'org.create', digest, company, 0), '42501');
    PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, foreign_acct, ap, 'wrong-account', 'org.create', digest, company, 0),
        '23503', 'org_command_receipt_account_fk');
    PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, foreign_ap, 'wrong-appointment', 'org.create', digest, company, 0),
        '23503', 'org_command_receipt_appointment_fk');
    PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, ap, 'same-key', 'org.create', digest, company, 0),
        '23505', 'org_command_receipt_pkey');
    PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, ap, 'same-key', 'org.update', digest, company, 1),
        '23505', 'org_command_receipt_pkey');
    PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, ap, 'same-key', 'org.create',
        sha256(convert_to('different synthetic input', 'UTF8')), company, 0), '23505', 'org_command_receipt_pkey');
    -- These rows exercise key partitioning, not eligibility or authorization.
    EXECUTE insert_sql || format(row_fmt, t, alt_acct, ap, 'same-key', 'account.update', digest, alt_acct, 1);
    EXECUTE insert_sql || format(row_fmt, t, acct, alt_ap, 'same-key', 'appointment.end', digest, ap, 1);
    EXECUTE insert_sql || format(row_fmt, t, acct, ap, 'Same-key', 'org.update', digest, company, 1);

    FOREACH action IN ARRAY actions LOOP
        EXECUTE insert_sql || format(row_fmt, t, acct, ap, action, action, digest, company, 0);
    END LOOP;
    FOREACH action IN ARRAY ARRAY['org.read', 'person.read', 'account.create', 'position.create', 'ORG.CREATE'] LOOP
        PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, ap, 'bad-action', action, digest, company, 0),
            '23514', 'org_command_receipt_action');
    END LOOP;
    FOREACH bad_key IN ARRAY ARRAY['', ' starts-with-space', '-starts-with-dash', E'a\nb', repeat('a', 65)] LOOP
        PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, ap, bad_key, 'org.create', digest, company, 0),
            '23514', 'org_command_receipt_key_format');
    END LOOP;
    FOREACH bad_size IN ARRAY ARRAY[31, 33] LOOP
        PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, ap, 'bad-digest', 'org.create', decode(repeat('ab', bad_size), 'hex'), company, 0),
            '23514', 'org_command_receipt_digest_size');
    END LOOP;
    PERFORM pg_temp.expect_receipt_error(insert_sql || format(row_fmt, t, acct, ap, 'bad-version', 'org.create', digest, company, -1),
        '23514', 'org_command_receipt_result_version');

    UPDATE ops.org_command_receipt SET result_version = 99 WHERE command_key = 'same-key';
    IF FOUND THEN RAISE EXCEPTION 'Receipt updated despite no UPDATE policy'; END IF;
    DELETE FROM ops.org_command_receipt WHERE command_key = 'same-key';
    IF FOUND THEN RAISE EXCEPTION 'Receipt deleted despite no DELETE policy'; END IF;
    IF NOT EXISTS (
        SELECT FROM ops.org_command_receipt WHERE (tenant_id, account_id, appointment_id, command_key) = (t, acct, ap, 'same-key')
          AND (action_code, input_digest, resource_id, result_version) = ('org.create', digest, company, 0)
          AND created_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'The successful receipt was not preserved';
    END IF;
    PERFORM set_config('oa.tenant_id', other_t::text, true);
    IF (SELECT count(*) FROM ops.org_command_receipt WHERE tenant_id IN (t, other_t)) <> 1
       OR NOT EXISTS (SELECT FROM ops.org_command_receipt WHERE tenant_id = other_t AND command_key = 'same-key') THEN
        RAISE EXCEPTION 'Tenant context switch did not isolate the receipt rows';
    END IF;
END $fixture$;
ROLLBACK;
