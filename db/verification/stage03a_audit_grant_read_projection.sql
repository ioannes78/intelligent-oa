-- NOT-RUN. After V012, run with psql -X on an explicitly authorized, disposable
-- OA database twice: first connected directly as the V011 owner (synthetic
-- projection/ACL checks), then directly as oa_runtime (real privilege denials).
-- Both runs roll back. No grant, SET ROLE, live data, or business enablement.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
SET LOCAL TIME ZONE 'America/New_York';
SELECT session_user = 'oa_runtime' AS check_runtime_denials \gset

\if :check_runtime_denials
DO $runtime$
DECLARE
    t CONSTANT uuid := '3a120000-0000-4000-8000-000000000001';
    c CONSTANT uuid := '3a120000-abcd-4000-8000-000000000003';
BEGIN
    IF current_user <> session_user OR NOT has_schema_privilege(current_user, 'ops', 'USAGE')
       OR has_function_privilege(current_user,
           'ops.read_grant_audit_page(uuid,uuid,timestamptz,timestamptz,timestamptz,uuid,integer)', 'EXECUTE')
       OR has_any_column_privilege(current_user, 'ops.audit_record', 'SELECT') THEN
        RAISE EXCEPTION 'Expected the existing oa_runtime login with ops schema usage but no audit read privileges';
    END IF;
    -- The existing runtime can set this GUC. It must still have neither EXECUTE
    -- nor any base-table SELECT; the checks do not depend on fixture persistence.
    PERFORM set_config('oa.tenant_id', t::text, true);
    IF iam.current_tenant() IS DISTINCT FROM t THEN
        RAISE EXCEPTION 'Runtime denial probe did not bind the synthetic tenant';
    END IF;
    BEGIN
        PERFORM 1 FROM ops.read_grant_audit_page(t, c, '2030-02-20 11:00:00+00', '2030-02-20 11:00:01+00', NULL, NULL, 2);
        RAISE EXCEPTION 'oa_runtime could invoke the owner-only projection';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        PERFORM a.id FROM ops.audit_record AS a WHERE a.tenant_id = t;
        RAISE EXCEPTION 'oa_runtime could select a base audit column';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END $runtime$;
\else
DO $acl$
DECLARE
    read_fn CONSTANT regprocedure := 'ops.read_grant_audit_page(uuid,uuid,timestamptz,timestamptz,timestamptz,uuid,integer)'::regprocedure;
    append_fn CONSTANT regprocedure := 'ops.append_grant_execution_audit(uuid,uuid,uuid,uuid,bigint,text)'::regprocedure;
    audit_table CONSTANT regclass := 'ops.audit_record'::regclass;
    owner_oid CONSTANT oid := current_user::regrole::oid;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Verifier requires the direct dedicated non-superuser, non-BYPASSRLS V011 owner';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = read_fn AND proowner = owner_oid AND prosecdef
          AND proretset AND NOT proisstrict AND provolatile = 's'
          AND ARRAY['search_path=pg_catalog', 'row_security=on'] <@ proconfig
          AND proargnames = ARRAY['p_tenant', 'p_company', 'p_from', 'p_to', 'p_after_at', 'p_after_id', 'p_limit',
                                 'tenant_id', 'scoped_company', 'id', 'action_code', 'outcome', 'occurred_at']
          AND proargmodes = ARRAY['i', 'i', 'i', 'i', 'i', 'i', 'i', 't', 't', 't', 't', 't', 't']::"char"[]
          AND proallargtypes[8:13] = ARRAY['uuid'::regtype::oid, 'text'::regtype::oid, 'uuid'::regtype::oid,
                                         'text'::regtype::oid, 'text'::regtype::oid, 'timestamptz'::regtype::oid]
    ) OR NOT EXISTS (SELECT FROM pg_proc WHERE oid = append_fn AND proowner = owner_oid AND NOT prosecdef)
      OR NOT has_function_privilege(current_user, read_fn, 'EXECUTE')
      OR has_function_privilege('oa_runtime', read_fn, 'EXECUTE')
      OR has_function_privilege('oa_runtime', append_fn, 'EXECUTE') OR EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid IN (read_fn, append_fn) AND acl.grantee <> p.proowner
    ) THEN
        RAISE EXCEPTION 'Expected the exact owner-only SECURITY DEFINER projection and unchanged owner-only V011 append';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_class WHERE oid = audit_table AND relowner = owner_oid
          AND relkind = 'r' AND relpersistence = 'p' AND relrowsecurity AND relforcerowsecurity
    ) OR has_any_column_privilege('oa_runtime', audit_table, 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', audit_table, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') OR EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = audit_table AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = audit_table AND acl.grantee <> owner_oid
    ) THEN
        RAISE EXCEPTION 'Expected owner-only audit base table and columns with FORCE RLS';
    END IF;
END $acl$;

DO $fixture$
DECLARE
    t CONSTANT uuid := '3a120000-0000-4000-8000-000000000001';
    other_t CONSTANT uuid := '3a120000-0000-4000-8000-000000000002';
    c CONSTANT uuid := '3a120000-abcd-4000-8000-000000000003';
    other_c CONSTANT uuid := '3a120000-abcd-4000-8000-000000000004';
    synthetic_actor CONSTANT uuid := '3a120000-0000-4000-8000-000000000005';
    nil_id CONSTANT uuid := '00000000-0000-0000-0000-000000000000';
    first_id CONSTANT uuid := 'ffffffff-ffff-4fff-8fff-ffffffffffff';
    tie_low CONSTANT uuid := '7fffffff-ffff-4fff-8fff-ffffffffffff';
    tie_high CONSTANT uuid := '80000000-0000-4000-8000-000000000000';
    last_id CONSTANT uuid := '00000001-0000-4000-8000-000000000000';
    foreign_id CONSTANT uuid := '3a120000-0000-4000-8000-000000000006';
    other_c_id CONSTANT uuid := '3a120000-0000-4000-8000-000000000007';
    stream CONSTANT text := 'grant-execution-v1';
    digest_stub CONSTANT bytea := decode(repeat('00', 32), 'hex');
    refs CONSTANT jsonb := jsonb_build_object('companyId', c, 'resourceId', synthetic_actor,
                                              'approvalId', synthetic_actor, 'rowVersion', 0);
    lo CONSTANT timestamptz := '2030-02-20 11:00:00+00';
    hi CONSTANT timestamptz := lo + interval '1 second';
    tie_at CONSTANT timestamptz := lo + interval '1 microsecond';
    last_at CONSTANT timestamptz := lo + interval '2 microseconds';
    wide_hi CONSTANT timestamptz := lo + interval '2678400 seconds';
    bulk_lo CONSTANT timestamptz := lo + interval '1 minute';
    bulk_hi CONSTANT timestamptz := bulk_lo + interval '1 second';
    fixture_t uuid;
    seen_ids uuid[];
    seen_row jsonb;
    test record;
BEGIN
    FOREACH fixture_t IN ARRAY ARRAY[t, other_t] LOOP
        PERFORM set_config('oa.tenant_id', fixture_t::text, true);
        INSERT INTO iam.tenant (id, code, name, state, effective_from)
        VALUES (fixture_t, 'SYN-V012-' || fixture_t::text, 'Synthetic projection tenant', 'ACTIVE', lo);
    END LOOP;
    -- Synthetic raw audit rows exercise read filters, not write-path validation
    -- or the hash chain. No current actor/account/appointment is needed for
    -- historical company scope; all test rows carry the same synthetic actor.
    INSERT INTO ops.audit_record (tenant_id, id, actor_type, actor_id, action_code, resource_ref, policy_version,
        outcome, reason_code, trace_id, occurred_at, stream_key, seq, prev_hash, record_hash,
        created_at, created_by, created_actor_type)
    VALUES (other_t, foreign_id, 'HUMAN', synthetic_actor, 'grant.activate', refs, 7, 'ALLOW', 'AUTHORIZED',
        synthetic_actor::text, tie_at, stream, 1, digest_stub, digest_stub, tie_at, synthetic_actor, 'HUMAN');
    PERFORM set_config('oa.tenant_id', t::text, true);
    INSERT INTO ops.audit_record (tenant_id, id, actor_type, actor_id, action_code, resource_ref, policy_version,
        outcome, reason_code, trace_id, occurred_at, stream_key, seq, prev_hash, record_hash,
        created_at, created_by, created_actor_type)
    SELECT t, f.id, f.actor_type, synthetic_actor, f.action_code, f.refs, 7, f.outcome, 'SYNTHETIC',
        synthetic_actor::text, f.happened, f.stream, f.seq, digest_stub, digest_stub, f.happened, synthetic_actor, 'HUMAN'
    FROM (VALUES
        (1, tie_high, 'HUMAN', 'grant.revoke', refs, 'ALLOW', tie_at, stream),
        (2, last_id, 'HUMAN', 'grant.activate', refs, 'ALLOW', last_at, stream),
        (3, first_id, 'HUMAN', 'grant.activate', refs, 'ALLOW', lo, stream),
        (4, tie_low, 'HUMAN', 'grant.activate', refs, 'ALLOW', tie_at, stream),
        (5, other_c_id, 'HUMAN', 'grant.activate', jsonb_build_object('companyId', other_c), 'ALLOW', lo, stream)
    ) AS f(seq, id, actor_type, action_code, refs, outcome, happened, stream)
    UNION ALL
    SELECT t, ('3a120000-0000-4000-8000-' || lpad(f.seq::text, 12, '0'))::uuid,
        f.actor_type, synthetic_actor, f.action_code, f.refs, 7, f.outcome, 'SYNTHETIC', synthetic_actor::text,
        f.happened, f.stream, f.seq, digest_stub, digest_stub, f.happened, synthetic_actor, 'HUMAN'
    FROM (VALUES
        (10, 'HUMAN', 'grant.activate', refs, 'ALLOW', lo, 'identity-v1'),
        (11, 'HUMAN', 'grant.activate', refs, 'ALLOW', lo, 'GRANT-EXECUTION-V1'),
        (12, 'SERVICE', 'grant.activate', refs, 'ALLOW', lo, stream),
        (13, 'SYSTEM', 'grant.activate', refs, 'ALLOW', lo, stream),
        (14, 'HUMAN', 'grant.activate', refs, 'DENY', lo, stream),
        (15, 'HUMAN', 'grant.approve', refs, 'ALLOW', lo, stream),
        (16, 'HUMAN', 'GRANT.ACTIVATE', refs, 'ALLOW', lo, stream),
        (17, 'HUMAN', 'grant.activate', '{}'::jsonb, 'ALLOW', lo, stream),
        (18, 'HUMAN', 'grant.activate', '{"companyId":null}'::jsonb, 'ALLOW', lo, stream),
        (19, 'HUMAN', 'grant.activate', '{"companyId":42}'::jsonb, 'ALLOW', lo, stream),
        (20, 'HUMAN', 'grant.activate', jsonb_build_object('companyId', jsonb_build_array(c)), 'ALLOW', lo, stream),
        (21, 'HUMAN', 'grant.activate', jsonb_build_object('companyId', upper(c::text)), 'ALLOW', lo, stream),
        (22, 'HUMAN', 'grant.activate', jsonb_build_object('companyId', replace(c::text, '-', '')), 'ALLOW', lo, stream),
        (23, 'HUMAN', 'grant.activate', jsonb_build_object('companyId', c::text || ' '), 'ALLOW', lo, stream),
        (24, 'HUMAN', 'grant.activate', jsonb_build_object('companyId', 'not a UUID'), 'ALLOW', lo, stream),
        (25, 'HUMAN', 'grant.activate', refs, 'ALLOW', lo - interval '1 microsecond', stream),
        (26, 'HUMAN', 'grant.revoke', refs, 'ALLOW', hi, stream),
        (27, 'HUMAN', 'grant.activate', refs, 'ALLOW', wide_hi, stream)
    ) AS f(seq, actor_type, action_code, refs, outcome, happened, stream);

    -- FORCE RLS also holds for the owner: the other tenant's matching row is
    -- visible only in its binding, and not returned under this tenant's binding.
    IF EXISTS (SELECT FROM ops.audit_record AS a WHERE a.tenant_id = other_t) THEN
        RAISE EXCEPTION 'Tenant policy did not hide the other synthetic tenant from the owner';
    END IF;
    PERFORM set_config('oa.tenant_id', other_t::text, true);
    IF (SELECT array_agg(r.id) FROM ops.read_grant_audit_page(other_t, c, lo, hi, NULL, NULL, 101) AS r)
        IS DISTINCT FROM ARRAY[foreign_id] THEN
        RAISE EXCEPTION 'Expected exactly the other tenant row under its own binding';
    END IF;
    PERFORM set_config('oa.tenant_id', t::text, true);
    SELECT array_agg(r.id ORDER BY r.ordinality) INTO seen_ids
    FROM ops.read_grant_audit_page(t, c, lo, hi, NULL, NULL, 101) WITH ORDINALITY AS r;
    IF seen_ids IS DISTINCT FROM ARRAY[first_id, tie_low, tie_high, last_id] THEN
        RAISE EXCEPTION 'Grant audit tenant/company/stream/actor/action/outcome/window filter or order failed';
    END IF;
    SELECT to_jsonb(r) INTO STRICT seen_row
    FROM ops.read_grant_audit_page(t, c, lo, hi, NULL, NULL, 2) AS r WHERE r.id = first_id;
    IF seen_row IS DISTINCT FROM jsonb_build_object('tenant_id', t, 'scoped_company', c::text, 'id', first_id,
            'action_code', 'grant.activate', 'outcome', 'ALLOW', 'occurred_at', lo) THEN
        RAISE EXCEPTION 'Grant audit metadata projection is not exact';
    END IF;
    IF (SELECT array_agg(r.id) FROM ops.read_grant_audit_page(t, other_c, lo, hi, NULL, NULL, 101) AS r)
        IS DISTINCT FROM ARRAY[other_c_id] THEN
        RAISE EXCEPTION 'Historical company filtering failed on the same synthetic actor';
    END IF;

    -- Inspect emitted order, not a re-sort of the results. Cross PostgreSQL's
    -- unsigned UUID byte-order boundary at the exact same microsecond.
    IF (SELECT array_agg(r.id ORDER BY r.ordinality)
        FROM ops.read_grant_audit_page(t, c, lo, hi, NULL, NULL, 2) WITH ORDINALITY AS r)
        IS DISTINCT FROM ARRAY[first_id, tie_low]
       OR (SELECT array_agg(r.id ORDER BY r.ordinality)
        FROM ops.read_grant_audit_page(t, c, lo, hi, tie_at, tie_low, 2) WITH ORDINALITY AS r)
        IS DISTINCT FROM ARRAY[tie_high, last_id]
       OR EXISTS (SELECT FROM ops.read_grant_audit_page(t, c, lo, hi, last_at, last_id, 2))
       OR (SELECT array_agg(r.id ORDER BY r.ordinality)
        FROM ops.read_grant_audit_page(t, c, lo, hi, lo, tie_low, 2) WITH ORDINALITY AS r)
        IS DISTINCT FROM ARRAY[first_id, tie_low] THEN
        RAISE EXCEPTION 'Exclusive cursor or UUID keyset order failed';
    END IF;
    -- Exact elapsed 31 days spans spring DST in the session time zone. The
    -- row one second after lo qualifies; the row exactly at wide_hi does not.
    IF (SELECT count(*) FROM ops.read_grant_audit_page(t, c, lo, wide_hi, NULL, NULL, 101)) <> 5 THEN
        RAISE EXCEPTION '31 absolute days at the DST transition or half-open upper endpoint failed';
    END IF;

    INSERT INTO ops.audit_record (tenant_id, id, actor_type, actor_id, action_code, resource_ref, policy_version,
        outcome, reason_code, trace_id, occurred_at, stream_key, seq, prev_hash, record_hash,
        created_at, created_by, created_actor_type)
    SELECT t, ('3a120000-0000-4000-8001-' || lpad(n::text, 12, '0'))::uuid, 'HUMAN', synthetic_actor,
        'grant.activate', refs, 7, 'ALLOW', 'SYNTHETIC', synthetic_actor::text, bulk_lo, stream, n + 100,
        digest_stub, digest_stub, bulk_lo, synthetic_actor, 'HUMAN'
    FROM generate_series(1, 103) AS s(n);
    IF (SELECT count(*) FROM ops.read_grant_audit_page(t, c, bulk_lo, bulk_hi, NULL, NULL, 101)) <> 101
       OR (SELECT array_agg(r.id ORDER BY r.ordinality)
        FROM ops.read_grant_audit_page(t, c, bulk_lo, bulk_hi, bulk_lo, '3a120000-0000-4000-8001-000000000101', 101)
            WITH ORDINALITY AS r)
        IS DISTINCT FROM ARRAY['3a120000-0000-4000-8001-000000000102'::uuid, '3a120000-0000-4000-8001-000000000103'::uuid] THEN
        RAISE EXCEPTION 'Upper page cap or continuation from a full page failed';
    END IF;

    FOR test IN SELECT label, binding, tenant, company, from_at, to_at, after_at, after_id, page_limit, state
    FROM (VALUES
        ('unbound tenant', '', t, c, lo, hi, NULL::timestamptz, NULL::uuid, 2, '42501'),
        ('malformed binding', 'not a UUID', t, c, lo, hi, NULL, NULL, 2, '42501'),
        ('zero binding', nil_id::text, t, c, lo, hi, NULL, NULL, 2, '42501'),
        ('wrong tenant', other_t::text, t, c, lo, hi, NULL, NULL, 2, '42501'),
        ('null tenant argument', t::text, NULL, c, lo, hi, NULL, NULL, 2, '42501'),
        ('zero tenant argument', t::text, nil_id, c, lo, hi, NULL, NULL, 2, '22023'),
        ('null company', t::text, t, NULL, lo, hi, NULL, NULL, 2, '22023'),
        ('zero company', t::text, t, nil_id, lo, hi, NULL, NULL, 2, '22023'),
        ('missing lower bound', t::text, t, c, NULL, hi, NULL, NULL, 2, '22023'),
        ('missing upper bound', t::text, t, c, lo, NULL, NULL, NULL, 2, '22023'),
        ('empty window', t::text, t, c, lo, lo, NULL, NULL, 2, '22023'),
        ('inverted window', t::text, t, c, hi, lo, NULL, NULL, 2, '22023'),
        ('negative infinity', t::text, t, c, '-infinity', hi, NULL, NULL, 2, '22023'),
        ('positive infinity', t::text, t, c, lo, 'infinity', NULL, NULL, 2, '22023'),
        ('wide window by 1 us', t::text, t, c, lo, wide_hi + interval '1 microsecond', NULL, NULL, 2, '22023'),
        ('null limit', t::text, t, c, lo, hi, NULL, NULL, NULL, '22023'),
        ('too few rows', t::text, t, c, lo, hi, NULL, NULL, 1, '22023'),
        ('too many rows', t::text, t, c, lo, hi, NULL, NULL, 102, '22023'),
        ('time-only cursor', t::text, t, c, lo, hi, lo, NULL, 2, '22023'),
        ('id-only cursor', t::text, t, c, lo, hi, NULL, tie_low, 2, '22023'),
        ('zero cursor id', t::text, t, c, lo, hi, lo, nil_id, 2, '22023'),
        ('infinite cursor time', t::text, t, c, lo, hi, 'infinity', tie_low, 2, '22023'),
        ('cursor below window', t::text, t, c, lo, hi, lo - interval '1 microsecond', tie_low, 2, '22023'),
        ('cursor at end', t::text, t, c, lo, hi, hi, tie_low, 2, '22023')
    ) AS cases(label, binding, tenant, company, from_at, to_at, after_at, after_id, page_limit, state) LOOP
        PERFORM set_config('oa.tenant_id', test.binding, true);
        BEGIN
            PERFORM 1 FROM ops.read_grant_audit_page(test.tenant, test.company, test.from_at, test.to_at,
                                                    test.after_at, test.after_id, test.page_limit);
        EXCEPTION WHEN OTHERS THEN
            IF SQLSTATE <> test.state THEN
                RAISE EXCEPTION 'Unexpected SQLSTATE for %: expected %, got %', test.label, test.state, SQLSTATE;
            END IF;
            CONTINUE;
        END;
        RAISE EXCEPTION 'Expected projection rejection for %', test.label;
    END LOOP;
END $fixture$;
\endif
ROLLBACK;
