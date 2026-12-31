-- NOT-RUN. Use psql -f in an authorized, disposable database with V001 and V003 applied.
-- Connect directly as the non-superuser, non-BYPASSRLS migration owner. This
-- self-contained synthetic fixture and its temporary helpers are rollback-only.
-- Counts below exercise the documented SQL selection predicates on fixture data.
-- This is not an equivalence proof against Java SQL or its parameter binding, and
-- does not verify runtime-role privileges, application authorization or concurrency.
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
        RAISE EXCEPTION 'Selected-session verifier requires a direct, non-superuser, non-BYPASSRLS owner connection';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant', 'iam.account', 'iam.person', 'iam.appointment',
                                'iam.company', 'iam.department', 'iam.position', 'iam.context_session']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'Selected-session verifier requires owner FORCE RLS on %', rel;
        END IF;
    END LOOP;
END $$;

CREATE FUNCTION pg_temp.selected_session(uuid, uuid, uuid, uuid, uuid, bigint, bigint)
RETURNS SETOF integer LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog AS $$
    SELECT 1
    FROM iam.context_session AS s
    JOIN iam.account AS a ON (a.tenant_id, a.id) = (s.tenant_id, s.account_id)
    JOIN iam.tenant AS t ON t.id = s.tenant_id
    JOIN iam.person AS p ON (p.tenant_id, p.id) = (a.tenant_id, a.person_id)
    JOIN iam.appointment AS ap
      ON (ap.tenant_id, ap.id, ap.person_id) = (s.tenant_id, s.appointment_id, a.person_id)
    JOIN iam.company AS c ON (c.tenant_id, c.id) = (ap.tenant_id, ap.company_id)
    JOIN iam.department AS d
      ON (d.tenant_id, d.company_id, d.id) = (ap.tenant_id, ap.company_id, ap.department_id)
    JOIN iam.position AS pos
      ON (pos.tenant_id, pos.company_id, pos.id) = (ap.tenant_id, ap.company_id, ap.position_id)
    WHERE s.tenant_id = $1 AND s.tenant_id = iam.current_tenant()
      AND s.id = $2 AND a.id = $3 AND p.id = $4 AND ap.id = $5
      AND s.account_epoch = $6 AND s.tenant_epoch = $7
      AND a.authz_epoch = s.account_epoch AND t.authz_epoch = s.tenant_epoch
      AND t.state = 'ACTIVE' AND a.state = 'ACTIVE' AND p.state = 'ACTIVE' AND ap.state = 'ACTIVE'
      AND c.state = 'ACTIVE' AND d.state = 'ACTIVE' AND pos.state = 'ACTIVE'
      AND t.effective_from <= statement_timestamp()
      AND (t.effective_to IS NULL OR statement_timestamp() < t.effective_to)
      AND ap.valid_from <= statement_timestamp()
      AND (ap.valid_to IS NULL OR statement_timestamp() < ap.valid_to)
$$;

-- Same identity-source binding used by PM-08; the fixture does not replace a
-- two-connection test of lock acquisition or a JDBC test against the final role.
CREATE FUNCTION pg_temp.current_human_session(uuid, uuid, text, text, bigint)
RETURNS SETOF uuid LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
    SELECT ap.id FROM iam.context_session s
      JOIN iam.tenant t ON t.id = s.tenant_id
      JOIN iam.account a ON (a.tenant_id, a.id) = (s.tenant_id, s.account_id)
      JOIN iam.person p ON (p.tenant_id, p.id) = (a.tenant_id, a.person_id)
      JOIN iam.appointment ap ON (ap.tenant_id, ap.id, ap.person_id) = (s.tenant_id, s.appointment_id, p.id)
      JOIN iam.company co ON (co.tenant_id, co.id) = (ap.tenant_id, ap.company_id)
      JOIN iam.department d ON (d.tenant_id, d.company_id, d.id) = (ap.tenant_id, ap.company_id, ap.department_id)
      JOIN iam.position pos ON (pos.tenant_id, pos.company_id, pos.id) = (ap.tenant_id, ap.company_id, ap.position_id)
    WHERE s.tenant_id = $1 AND s.tenant_id = iam.current_tenant() AND s.id = $2
      AND a.issuer COLLATE pg_catalog."C" = $3 AND a.subject COLLATE pg_catalog."C" = $4
      AND t.authz_epoch = $5 AND t.authz_epoch = s.tenant_epoch AND a.authz_epoch = s.account_epoch
      AND t.state = 'ACTIVE' AND a.state = 'ACTIVE' AND p.state = 'ACTIVE' AND ap.state = 'ACTIVE'
      AND co.state = 'ACTIVE' AND d.state = 'ACTIVE' AND pos.state = 'ACTIVE'
      AND t.effective_from <= statement_timestamp() AND (t.effective_to IS NULL OR statement_timestamp() < t.effective_to)
      AND ap.valid_from <= statement_timestamp() AND (ap.valid_to IS NULL OR statement_timestamp() < ap.valid_to)
    LIMIT 2 FOR SHARE OF a, p, pos NOWAIT
$$;

CREATE FUNCTION pg_temp.expect_selection(label text, expected bigint,
    tenant_key uuid, session_key uuid, account_key uuid, person_key uuid, appointment_key uuid,
    account_epoch bigint, tenant_epoch bigint)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
DECLARE actual bigint;
BEGIN
    SELECT count(*) INTO actual
    FROM pg_temp.selected_session(tenant_key, session_key, account_key, person_key, appointment_key,
                                  account_epoch, tenant_epoch);
    IF actual <> expected THEN
        RAISE EXCEPTION 'Selected-session case "%": expected % rows, got %', label, expected, actual;
    END IF;
END $$;

DO $fixture$
DECLARE
    t1 CONSTANT uuid := '3a030000-0000-4000-8000-000000000001';
    t2 CONSTANT uuid := '3a030000-0000-4000-8000-000000000002';
    company_key CONSTANT uuid := '3a030000-0000-4000-8000-000000000010';
    dept_key CONSTANT uuid := '3a030000-0000-4000-8000-000000000020';
    pos_key CONSTANT uuid := '3a030000-0000-4000-8000-000000000030';
    person_key CONSTANT uuid := '3a030000-0000-4000-8000-000000000040';
    other_person CONSTANT uuid := '3a030000-0000-4000-8000-000000000041';
    account_key CONSTANT uuid := '3a030000-0000-4000-8000-000000000050';
    other_account CONSTANT uuid := '3a030000-0000-4000-8000-000000000051';
    selected_ap CONSTANT uuid := '3a030000-0000-4000-8000-000000000060';
    next_ap CONSTANT uuid := '3a030000-0000-4000-8000-000000000061';
    future_ap CONSTANT uuid := '3a030000-0000-4000-8000-000000000062';
    expired_ap CONSTANT uuid := '3a030000-0000-4000-8000-000000000063';
    ended_ap CONSTANT uuid := '3a030000-0000-4000-8000-000000000064';
    other_person_ap CONSTANT uuid := '3a030000-0000-4000-8000-000000000065';
    session_key CONSTANT uuid := '3a030000-0000-4000-8000-000000000070';
    future_session CONSTANT uuid := '3a030000-0000-4000-8000-000000000071';
    expired_session CONSTANT uuid := '3a030000-0000-4000-8000-000000000072';
    ended_session CONSTANT uuid := '3a030000-0000-4000-8000-000000000073';
    wrong_person_session CONSTANT uuid := '3a030000-0000-4000-8000-000000000074';
    tenant_two_session CONSTANT uuid := '3a030000-0000-4000-8000-000000000075';
    -- All probes in this DO statement share statement_timestamp(); no sleeps or wall clock dates.
    as_of CONSTANT timestamptz := statement_timestamp();
    fixture_t uuid;
    changed record;
BEGIN
    -- Both tenant contexts have an independently current row with matching UUIDs.
    FOREACH fixture_t IN ARRAY ARRAY[t1, t2] LOOP
        PERFORM set_config('oa.tenant_id', fixture_t::text, true);
        INSERT INTO iam.tenant (id, code, name, state, effective_from, authz_epoch)
        VALUES (fixture_t, 'SYN-SEL-' || fixture_t::text, 'Synthetic selection tenant', 'ACTIVE', as_of, 9);
        INSERT INTO iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, company_key, 'SYN-C', 'Synthetic company', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, dept_key, company_key, 'SYN-D', 'Synthetic department', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, pos_key, company_key, 'SYN-POS', 'Synthetic position', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, person_key, 'SYN-P', 'Synthetic person', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE'),
               (fixture_t, other_person, 'SYN-P2', 'Second synthetic person', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, authz_epoch,
                                 created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, account_key, person_key, 'https://fixture.invalid/selected', 'main', 'ACTIVE', 4,
                fixture_t, 'FIXTURE', fixture_t, 'FIXTURE'),
               (fixture_t, other_account, other_person, 'https://fixture.invalid/selected', 'other', 'ACTIVE', 4,
                fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag,
                                     valid_from, valid_to, state, created_by, created_actor_type, updated_by, updated_actor_type)
        SELECT fixture_t, f.id, f.person_id, company_key, dept_key, pos_key, false,
               f.valid_from, f.valid_to, f.state, fixture_t, 'FIXTURE', fixture_t, 'FIXTURE'
        FROM (VALUES
            (selected_ap, person_key, as_of, NULL, 'ACTIVE'),
            (next_ap, person_key, as_of, as_of + interval '1 day', 'ACTIVE'),
            (future_ap, person_key, as_of + interval '1 day', NULL, 'ACTIVE'),
            (expired_ap, person_key, as_of - interval '1 day', as_of, 'ACTIVE'),
            (ended_ap, person_key, as_of - interval '1 day', as_of, 'ENDED'),
            (other_person_ap, other_person, as_of, NULL, 'ACTIVE')
        ) AS f(id, person_id, valid_from, valid_to, state);
        -- The two session FKs allow a same-tenant appointment for the wrong person;
        -- that row must still fail the verifier's account-to-appointment join.
        INSERT INTO iam.context_session (tenant_id, id, account_id, appointment_id, account_epoch, tenant_epoch,
                                         row_version, created_by, updated_by)
        VALUES (fixture_t, session_key, account_key, selected_ap, 4, 9, 1, account_key, account_key),
               (fixture_t, future_session, account_key, future_ap, 4, 9, 1, account_key, account_key),
               (fixture_t, expired_session, account_key, expired_ap, 4, 9, 1, account_key, account_key),
               (fixture_t, ended_session, account_key, ended_ap, 4, 9, 1, account_key, account_key),
               (fixture_t, wrong_person_session, account_key, other_person_ap, 4, 9, 1, account_key, account_key);
    END LOOP;
    INSERT INTO iam.context_session (tenant_id, id, account_id, appointment_id, account_epoch, tenant_epoch,
                                     row_version, created_by, updated_by)
    VALUES (t2, tenant_two_session, account_key, selected_ap, 4, 9, 1, account_key, account_key);

    PERFORM pg_temp.expect_selection('tenant two bound; its matching selection is current', 1, t2, session_key, account_key, person_key, selected_ap, 4, 9);
    PERFORM pg_temp.expect_selection('tenant two-only session is current in tenant two', 1, t2, tenant_two_session, account_key, person_key, selected_ap, 4, 9);
    PERFORM pg_temp.expect_selection('tenant one selection under tenant two binding', 0, t1, session_key, account_key, person_key, selected_ap, 4, 9);
    PERFORM set_config('oa.tenant_id', t1::text, true);
    PERFORM pg_temp.expect_selection('tenant one current at inclusive start', 1, t1, session_key, account_key, person_key, selected_ap, 4, 9);
    PERFORM pg_temp.expect_selection('tenant two selection under tenant one binding', 0, t2, session_key, account_key, person_key, selected_ap, 4, 9);
    PERFORM pg_temp.expect_selection('tenant two-only session absent in tenant one', 0, t1, tenant_two_session, account_key, person_key, selected_ap, 4, 9);
    PERFORM pg_temp.expect_selection('different account', 0, t1, session_key, other_account, person_key, selected_ap, 4, 9);
    PERFORM pg_temp.expect_selection('different person', 0, t1, session_key, account_key, other_person, selected_ap, 4, 9);
    PERFORM pg_temp.expect_selection('current appointment that was not selected', 0, t1, session_key, account_key, person_key, next_ap, 4, 9);
    PERFORM pg_temp.expect_selection('stored appointment belongs to another person', 0, t1, wrong_person_session, account_key, person_key, other_person_ap, 4, 9);
    PERFORM pg_temp.expect_selection('appointment not yet effective', 0, t1, future_session, account_key, person_key, future_ap, 4, 9);
    PERFORM pg_temp.expect_selection('active appointment at exclusive end', 0, t1, expired_session, account_key, person_key, expired_ap, 4, 9);
    -- An ENDED row is also out of window, consistent with V005 if present.
    PERFORM pg_temp.expect_selection('ended appointment', 0, t1, ended_session, account_key, person_key, ended_ap, 4, 9);
    PERFORM pg_temp.expect_selection('input account epoch differs from stored epoch', 0, t1, session_key, account_key, person_key, selected_ap, 3, 9);
    PERFORM pg_temp.expect_selection('input tenant epoch differs from stored epoch', 0, t1, session_key, account_key, person_key, selected_ap, 4, 8);

    UPDATE iam.account SET authz_epoch = 5 WHERE (tenant_id, id) = (t1, account_key);
    PERFORM pg_temp.expect_selection('stored account epoch stale against live account', 0, t1, session_key, account_key, person_key, selected_ap, 4, 9);
    UPDATE iam.context_session SET account_epoch = 5 WHERE (tenant_id, id) = (t1, session_key);
    PERFORM pg_temp.expect_selection('refreshed account epoch', 1, t1, session_key, account_key, person_key, selected_ap, 5, 9);

    UPDATE iam.tenant SET authz_epoch = 10 WHERE id = t1;
    PERFORM pg_temp.expect_selection('stored tenant epoch stale against live tenant', 0, t1, session_key, account_key, person_key, selected_ap, 5, 9);
    UPDATE iam.context_session SET tenant_epoch = 10 WHERE (tenant_id, id) = (t1, session_key);
    PERFORM pg_temp.expect_selection('refreshed tenant epoch', 1, t1, session_key, account_key, person_key, selected_ap, 5, 10);

    UPDATE iam.context_session SET appointment_id = next_ap, row_version = row_version + 1
    WHERE (tenant_id, id) = (t1, session_key);
    PERFORM pg_temp.expect_selection('previous appointment after selection changed', 0, t1, session_key, account_key, person_key, selected_ap, 5, 10);
    PERFORM pg_temp.expect_selection('new selected appointment with future upper bound', 1, t1, session_key, account_key, person_key, next_ap, 5, 10);

    IF (SELECT h.appointment_id FROM pg_temp.current_human_session(t1, session_key, 'https://fixture.invalid/selected', 'main', 10) AS h(appointment_id))
       IS DISTINCT FROM next_ap OR EXISTS (
        SELECT FROM (VALUES
            (t2, session_key, 'https://fixture.invalid/selected', 'main', 9),
            (t1, session_key, 'https://fixture.invalid/SELECTED', 'main', 10),
            (t1, session_key, 'https://fixture.invalid/selected', 'Main', 10),
            (t1, session_key, 'https://fixture.invalid/selected', 'other', 10),
            (t1, session_key, 'https://fixture.invalid/selected', 'main', 9),
            (t1, wrong_person_session, 'https://fixture.invalid/selected', 'main', 9),
            (t1, tenant_two_session, 'https://fixture.invalid/selected', 'main', 10)
        ) AS probes(t, session_id, issuer, subject, epoch)
        CROSS JOIN LATERAL pg_temp.current_human_session(probes.t, probes.session_id, probes.issuer, probes.subject, probes.epoch)
    ) THEN
        RAISE EXCEPTION 'Current human session must match issuer, subject, live tenant epoch, and selected appointment';
    END IF;

    UPDATE iam.tenant SET state = 'SUSPENDED' WHERE id = t1;
    PERFORM pg_temp.expect_selection('suspended tenant with matching epochs', 0, t1, session_key, account_key, person_key, next_ap, 5, 10);
    UPDATE iam.tenant SET state = 'ACTIVE', effective_from = as_of + interval '1 day' WHERE id = t1;
    PERFORM pg_temp.expect_selection('active tenant not yet effective', 0, t1, session_key, account_key, person_key, next_ap, 5, 10);
    UPDATE iam.tenant SET effective_from = as_of - interval '1 day', effective_to = as_of WHERE id = t1;
    PERFORM pg_temp.expect_selection('active tenant at exclusive end', 0, t1, session_key, account_key, person_key, next_ap, 5, 10);
    UPDATE iam.tenant SET effective_from = as_of, effective_to = NULL WHERE id = t1;

    -- Change only the named entity state to isolate each ACTIVE predicate.
    FOR changed IN SELECT * FROM (VALUES ('iam.account'::regclass, account_key), ('iam.person'::regclass, person_key),
        ('iam.company'::regclass, company_key), ('iam.department'::regclass, dept_key), ('iam.position'::regclass, pos_key)
    ) AS targets(relation, id) LOOP
        EXECUTE format('UPDATE %s SET state = ''DISABLED'' WHERE (tenant_id, id) = ($1, $2)', changed.relation)
        USING t1, changed.id;
        PERFORM pg_temp.expect_selection('disabled ' || changed.relation::text, 0, t1, session_key, account_key, person_key, next_ap, 5, 10);
        EXECUTE format('UPDATE %s SET state = ''ACTIVE'' WHERE (tenant_id, id) = ($1, $2)', changed.relation)
        USING t1, changed.id;
        PERFORM pg_temp.expect_selection('restored ' || changed.relation::text, 1, t1, session_key, account_key, person_key, next_ap, 5, 10);
    END LOOP;
END $fixture$;
ROLLBACK;
