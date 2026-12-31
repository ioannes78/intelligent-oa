-- NOT-RUN. After V001–V007, use psql in an authorized, disposable database,
-- connecting directly as the dedicated migration owner. Synthetic data only;
-- this single-connection verifier rolls back and does not test concurrent lock waits.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;
SET LOCAL TIME ZONE 'Pacific/Honolulu';

DO $acl$
DECLARE
    org CONSTANT regprocedure := 'ops.append_org_audit(uuid,uuid,uuid,text,uuid,bigint,bigint,text,text,text)'::regprocedure;
    identity_audit CONSTANT regprocedure := 'ops.append_identity_audit(uuid,uuid,uuid,text,uuid,bigint,text,text,text)'::regprocedure;
    audit_table CONSTANT regclass := 'ops.audit_record'::regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Verifier requires a direct, non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_proc WHERE oid = org AND proowner = current_user::regrole
                   AND NOT prosecdef AND provolatile = 'v' AND prorettype = 'void'::regtype)
       OR NOT has_function_privilege(current_user, org, 'EXECUTE') OR has_function_privilege('oa_runtime', org, 'EXECUTE')
       OR EXISTS (
           SELECT FROM pg_proc AS p
           CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
           WHERE p.oid = org AND acl.grantee <> p.proowner
       ) THEN
        RAISE EXCEPTION 'Expected a volatile owner-only SECURITY INVOKER organization audit function';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_proc WHERE oid = identity_audit AND proowner = current_user::regrole AND prosecdef)
       OR NOT has_function_privilege('oa_runtime', identity_audit, 'EXECUTE')
       OR EXISTS (
           SELECT FROM pg_proc AS p
           CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
           WHERE p.oid = identity_audit AND acl.grantee <> p.proowner
             AND (acl.grantee <> 'oa_runtime'::regrole OR acl.is_grantable)
       ) THEN
        RAISE EXCEPTION 'Expected PM-01 to retain its original SECURITY DEFINER and runtime-only grant';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_class WHERE oid = audit_table AND relowner = current_user::regrole
                   AND relrowsecurity AND relforcerowsecurity)
       OR has_any_column_privilege('oa_runtime', audit_table, 'SELECT, INSERT, UPDATE, REFERENCES')
       OR has_table_privilege('oa_runtime', audit_table, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
       OR EXISTS (
           SELECT FROM pg_class AS c
           CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
           WHERE c.oid = audit_table AND acl.grantee <> c.relowner
       ) OR EXISTS (
           SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
           WHERE a.attrelid = audit_table AND acl.grantee <> current_user::regrole::oid
       ) THEN
        RAISE EXCEPTION 'Expected the existing owner-only audit table with FORCE RLS';
    END IF;
END $acl$;

DO $verify$
<<verify_org_audit>>
DECLARE
    t CONSTANT uuid := '3a070000-0000-4000-8000-000000000001';
    other_t CONSTANT uuid := '3a070000-0000-4000-8000-000000000002';
    company CONSTANT uuid := '3a070000-0000-4000-8000-000000000010';
    dept CONSTANT uuid := '3a070000-0000-4000-8000-000000000020';
    pos CONSTANT uuid := '3a070000-0000-4000-8000-000000000030';
    person CONSTANT uuid := '3a070000-0000-4000-8000-000000000040';
    other_person CONSTANT uuid := '3a070000-0000-4000-8000-000000000041';
    acct CONSTANT uuid := '3a070000-0000-4000-8000-000000000050';
    foreign_acct CONSTANT uuid := '3a070000-0000-4000-8000-000000000051';
    ap CONSTANT uuid := '3a070000-0000-4000-8000-000000000060';
    wrong_person_ap CONSTANT uuid := '3a070000-0000-4000-8000-000000000061';
    foreign_ap CONSTANT uuid := '3a070000-0000-4000-8000-000000000062';
    id_prefix CONSTANT text := '3a070000-0000-4000-8000-';
    first_id CONSTANT uuid := '3a070000-0000-4000-8000-000000000101';
    rejected_id CONSTANT uuid := '3a070000-0000-4000-8000-000000000190';
    identity_first CONSTANT uuid := '3a070000-0000-4000-8000-000000000191';
    identity_last CONSTANT uuid := '3a070000-0000-4000-8000-000000000192';
    trace CONSTANT text := '3a070000-0abc-4def-80ab-000000000099';
    actions CONSTANT text[] := ARRAY['account.update', 'appointment.end', 'org.create', 'org.update',
                                     'org.deactivate', 'person.create', 'appointment.create'];
    resources CONSTANT uuid[] := ARRAY[acct, ap, company, company, dept, person, ap];
    versions CONSTANT bigint[] := ARRAY[1, 1, 0, 1, 2, 0, 0];
    reasons CONSTANT text[] := ARRAY['ACCESS_DENIED', 'IDEMPOTENCY_CONFLICT', 'INVALID_REQUEST',
                                     'POLICY_CONFLICT', 'VALIDATION_FAILED', 'VERSION_CONFLICT'];
    genesis CONSTANT bytea := decode(repeat('00', 32), 'hex');
    fixture_t uuid;
    i integer;
    bad record;
    a ops.audit_record%ROWTYPE;
    n integer;
    prior bytea;
    expected_action text;
    expected_reason text;
    expected_outcome text;
    expected_refs jsonb;
    failed_constraint text;
BEGIN
    -- Reuse the principal and first audit UUIDs in both tenants. The additional
    -- principals let us reject a mixed-tenant pair and a local person mismatch.
    FOREACH fixture_t IN ARRAY ARRAY[t, other_t] LOOP
        PERFORM set_config('oa.tenant_id', fixture_t::text, true);
        INSERT INTO iam.tenant (id, code, name, state, effective_from)
        VALUES (fixture_t, 'V007-' || fixture_t::text, 'Synthetic V007 tenant', 'ACTIVE', '2000-01-01T00:00:00Z');
        INSERT INTO iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, company, 'V007-C', 'Synthetic company', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, dept, company, 'V007-D', 'Synthetic department', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, pos, company, 'V007-POS', 'Synthetic position', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, person, 'V007-P', 'Synthetic person', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE'),
               (fixture_t, other_person, 'V007-Q', 'Synthetic other person', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, acct, person, 'https://fixture.invalid/v007', 'actor', 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        IF fixture_t = other_t THEN
            INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
            VALUES (fixture_t, foreign_acct, person, 'https://fixture.invalid/v007', 'other', 'DISABLED', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
        END IF;
        INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag,
                                     valid_from, valid_to, state, created_by, created_actor_type, updated_by, updated_actor_type)
        VALUES (fixture_t, ap, person, company, dept, pos, true, '2000-01-01T00:00:00Z',
                CASE WHEN fixture_t = other_t THEN '2001-01-01T00:00:00Z'::timestamptz END, 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE'),
               (fixture_t, CASE WHEN fixture_t = t THEN wrong_person_ap ELSE foreign_ap END,
                CASE WHEN fixture_t = t THEN other_person ELSE person END, company, dept, pos, false,
                '2000-01-01T00:00:00Z', NULL, 'ACTIVE', fixture_t, 'FIXTURE', fixture_t, 'FIXTURE');
    END LOOP;
    -- An expired but historically owned appointment may still be audited.
    PERFORM ops.append_org_audit(first_id, acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', trace);

    PERFORM set_config('oa.tenant_id', t::text, true);
    PERFORM ops.append_identity_audit(identity_first, acct, NULL, 'profile.read', NULL, 7, 'ALLOW', 'AUTHORIZED', trace);
    UPDATE iam.account SET state = 'DISABLED', row_version = 1 WHERE tenant_id = t AND id = acct;
    IF NOT FOUND THEN RAISE EXCEPTION 'Synthetic actor account was not disabled'; END IF;
    PERFORM ops.append_org_audit(first_id, acct, ap, actions[1], resources[1], versions[1], 7, 'ALLOW', 'AUTHORIZED', trace);
    UPDATE iam.appointment SET state = 'ENDED', valid_to = '2001-01-01T00:00:00Z', row_version = 1
    WHERE tenant_id = t AND id = ap;
    IF NOT FOUND THEN RAISE EXCEPTION 'Synthetic actor appointment was not ended'; END IF;
    FOR i IN 2..cardinality(actions) LOOP
        PERFORM ops.append_org_audit((id_prefix || lpad((100+i)::text, 12, '0'))::uuid, acct, ap,
            actions[i], resources[i], versions[i], 7, 'ALLOW', 'AUTHORIZED', trace);
    END LOOP;
    FOR i IN 1..cardinality(reasons) LOOP
        PERFORM ops.append_org_audit((id_prefix || lpad((100+cardinality(actions)+i)::text, 12, '0'))::uuid, acct, ap,
            'org.update', NULL, NULL, 7, 'DENY', reasons[i], trace);
    END LOOP;
    PERFORM ops.append_identity_audit(identity_last, acct, NULL, 'profile.read', NULL, 7, 'ALLOW', 'AUTHORIZED', trace);

    FOR bad IN SELECT * FROM (VALUES
        ('unsupported action', acct, ap, 'context.switch', NULL::uuid, NULL::bigint, 7::bigint, 'DENY', 'ACCESS_DENIED', trace, '22023'),
        ('wrong action case', acct, ap, 'ORG.UPDATE', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', trace, '22023'),
        ('unsupported outcome', acct, ap, 'org.update', NULL, NULL, 7, 'SUCCESS', 'AUTHORIZED', trace, '22023'),
        ('free-form reason', acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'payload-like text', trace, '22023'),
        ('dependency reason', acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'DEPENDENCY_UNAVAILABLE', trace, '22023'),
        ('wrong deny reason', acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'AUTHORIZED', trace, '22023'),
        ('wrong allow reason', acct, ap, 'org.update', company, 1, 7, 'ALLOW', 'ACCESS_DENIED', trace, '22023'),
        ('deny with target', acct, ap, 'org.update', company, NULL, 7, 'DENY', 'ACCESS_DENIED', trace, '22023'),
        ('deny with version', acct, ap, 'org.update', NULL, 1, 7, 'DENY', 'ACCESS_DENIED', trace, '22023'),
        ('allow without target', acct, ap, 'org.update', NULL, 1, 7, 'ALLOW', 'AUTHORIZED', trace, '22023'),
        ('allow without version', acct, ap, 'org.update', company, NULL, 7, 'ALLOW', 'AUTHORIZED', trace, '22023'),
        ('negative result version', acct, ap, 'org.update', company, -1, 7, 'ALLOW', 'AUTHORIZED', trace, '22023'),
        ('negative policy version', acct, ap, 'org.update', NULL, NULL, -1, 'DENY', 'ACCESS_DENIED', trace, '22023'),
        ('null policy version', acct, ap, 'org.update', NULL, NULL, NULL, 'DENY', 'ACCESS_DENIED', trace, '22023'),
        ('upper-case trace', acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', upper(trace), '22023'),
        ('trace with newline', acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', trace || chr(10), '22023'),
        ('opaque trace', acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', 'bad-trace', '22023'),
        ('null account', NULL, ap, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', trace, '22023'),
        ('null appointment', acct, NULL, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', trace, '22023'),
        ('foreign account', foreign_acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', trace, '42501'),
        ('foreign appointment', acct, foreign_ap, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', trace, '42501'),
        ('appointment of another person', acct, wrong_person_ap, 'org.update', company, 1, 7, 'ALLOW', 'AUTHORIZED', trace, '42501')
    ) AS cases(label, actor, assignment, action, resource, version, policy, verdict, reason, tracing, expected_state) LOOP
        BEGIN
            PERFORM ops.append_org_audit(rejected_id, bad.actor, bad.assignment, bad.action,
                bad.resource, bad.version, bad.policy, bad.verdict, bad.reason, bad.tracing);
        EXCEPTION WHEN OTHERS THEN
            IF SQLSTATE <> bad.expected_state THEN RAISE; END IF;
            CONTINUE;
        END;
        RAISE EXCEPTION 'Expected rejection for %', bad.label;
    END LOOP;

    -- An audit persistence failure must not silently succeed (or swallow the
    -- uniqueness error). Catch at the enclosing subtransaction: the tentative
    -- business update must roll back with the failed audit append.
    BEGIN
        UPDATE iam.person SET row_version = 1 WHERE tenant_id = t AND id = verify_org_audit.person;
        PERFORM ops.append_org_audit(first_id, acct, ap, 'person.create', person, 1, 7, 'ALLOW', 'AUTHORIZED', trace);
        RAISE EXCEPTION 'Expected duplicate audit row to fail';
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS failed_constraint = CONSTRAINT_NAME;
        IF failed_constraint <> 'audit_record_pkey' THEN RAISE; END IF;
    END;
    IF (SELECT row_version FROM iam.person WHERE tenant_id = t AND id = verify_org_audit.person) IS DISTINCT FROM 0::bigint THEN
        RAISE EXCEPTION 'Business change survived failed audit persistence';
    END IF;

    -- Independently reconstruct each record from persisted values and the prior
    -- row's hash; assert exact projection, tenant filtering and stream genesis.
    FOREACH fixture_t IN ARRAY ARRAY[t, other_t] LOOP
        PERFORM set_config('oa.tenant_id', fixture_t::text, true);
        IF EXISTS (SELECT FROM ops.audit_record AS r WHERE r.tenant_id <> fixture_t) THEN
            RAISE EXCEPTION 'Audit tenant isolation failed';
        END IF;
        prior := genesis;
        n := 0;
        FOR a IN SELECT * FROM ops.audit_record AS r WHERE r.stream_key = 'organization-v1' ORDER BY r.seq LOOP
            n := n + 1;
            IF fixture_t = t AND n <= cardinality(actions) THEN
                expected_outcome := 'ALLOW';
                expected_reason := 'AUTHORIZED';
                expected_action := actions[n];
                expected_refs := jsonb_build_object('resourceId', resources[n], 'rowVersion', versions[n]);
            ELSE
                expected_outcome := 'DENY';
                expected_reason := CASE WHEN fixture_t = t THEN reasons[n-cardinality(actions)] ELSE 'ACCESS_DENIED' END;
                expected_action := 'org.update';
                expected_refs := '{}'::jsonb;
            END IF;
            IF (a.seq, a.id, a.actor_id, a.assignment_id, a.actor_type, a.action_code, a.resource_ref,
                a.policy_version, a.outcome, a.reason_code, a.trace_id, a.created_at, a.created_by, a.created_actor_type, a.prev_hash)
                IS DISTINCT FROM (n::bigint, (id_prefix || lpad((100+n)::text, 12, '0'))::uuid, acct, ap, 'HUMAN',
                                  expected_action, expected_refs, 7::bigint, expected_outcome, expected_reason,
                                  trace, a.occurred_at, acct, 'HUMAN', prior) THEN
                RAISE EXCEPTION 'Unexpected organization audit metadata or link at tenant %, sequence %', fixture_t, n;
            END IF;
            IF a.record_hash <> sha256(convert_to(jsonb_build_array(
                'OA-AUDIT-V1', a.tenant_id, a.stream_key, a.seq, encode(prior, 'hex'),
                a.id, a.actor_id, a.assignment_id, a.actor_type, a.action_code, a.resource_ref,
                a.policy_version, a.outcome, a.reason_code, a.trace_id,
                to_char(a.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text, 'UTF8')) THEN
                RAISE EXCEPTION 'OA-AUDIT-V1 hash mismatch at tenant %, sequence %', fixture_t, n;
            END IF;
            prior := a.record_hash;
        END LOOP;
        IF n <> (CASE WHEN fixture_t = t THEN cardinality(actions) + cardinality(reasons) ELSE 1 END)
           OR EXISTS (SELECT FROM ops.audit_record AS r WHERE r.id = rejected_id) THEN
            RAISE EXCEPTION 'Unexpected organization audit stream length or rejected event';
        END IF;
    END LOOP;

    PERFORM set_config('oa.tenant_id', t::text, true);
    IF (SELECT count(*) FROM ops.audit_record AS r WHERE r.stream_key = 'identity-v1') <> 2 OR NOT EXISTS (
        SELECT FROM ops.audit_record AS h JOIN ops.audit_record AS j ON j.tenant_id = h.tenant_id
        WHERE h.id = identity_first AND j.id = identity_last AND h.seq = 1 AND j.seq = 2
          AND h.stream_key = 'identity-v1' AND j.stream_key = 'identity-v1'
          AND h.prev_hash = genesis AND j.prev_hash = h.record_hash
    ) THEN
        RAISE EXCEPTION 'Organization audit changed PM-01 stream sequencing';
    END IF;
    PERFORM set_config('oa.tenant_id', '', true);
    IF EXISTS (SELECT FROM ops.audit_record) THEN
        RAISE EXCEPTION 'An audit row is visible without tenant context';
    END IF;
    BEGIN
        PERFORM ops.append_org_audit(rejected_id, acct, ap, 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED', trace);
        RAISE EXCEPTION 'Append succeeded without tenant context';
    EXCEPTION WHEN insufficient_privilege THEN
        IF SQLERRM <> 'Organization audit requires the bound tenant' THEN RAISE; END IF;
    END;
END $verify$;
ROLLBACK;

BEGIN ISOLATION LEVEL REPEATABLE READ;
SET LOCAL search_path = pg_catalog;
DO $isolation$
BEGIN
    BEGIN
        PERFORM ops.append_org_audit(
            '3a070000-0000-4000-8000-000000000101', '3a070000-0000-4000-8000-000000000050',
            '3a070000-0000-4000-8000-000000000060', 'org.update', NULL, NULL, 7, 'DENY', 'ACCESS_DENIED',
            '3a070000-0abc-4def-80ab-000000000099');
        RAISE EXCEPTION 'Append accepted REPEATABLE READ';
    EXCEPTION WHEN SQLSTATE '25000' THEN
        IF SQLERRM <> 'Organization audit requires READ COMMITTED' THEN RAISE; END IF;
    END;
END $isolation$;
ROLLBACK;
