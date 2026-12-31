-- NOT-RUN. Apply only as the dedicated V001/V002/V005/V008/V009 owner.
-- TX-01 success evidence only; not an authorization, replay, or execution path.
-- The coordinator calls this after the seq-2 INSERT, grant CAS and tenant epoch
-- CAS have each affected exactly one row on the SAME bound transaction. Abort
-- the whole transaction on any error. This function verifies matching current
-- facts, not their write transaction or a previous epoch; raw owner SQL is
-- not a TX-01 guard. There is no event or independent audit anchor here.
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $preflight$
DECLARE rel regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'V011 requires a direct, non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'ops' AND nspowner = current_user::regrole) THEN
        RAISE EXCEPTION 'V011 requires ownership of schema ops';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant', 'iam.org_write_guard', 'iam.account', 'iam.appointment',
        'iam.grant_review_request', 'iam.grant_review_transition', 'iam.grant_proposal',
        'iam.versioned_grant', 'ops.audit_record']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V011 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = 'ops.audit_record'::regclass AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = 'ops.audit_record'::regclass AND acl.grantee <> current_user::regrole::oid
    ) OR has_any_column_privilege('oa_runtime', 'ops.audit_record', 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', 'ops.audit_record', 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
        RAISE EXCEPTION 'V011 requires the existing audit table to retain its owner-only ACL';
    END IF;
END $preflight$;

CREATE FUNCTION ops.append_grant_execution_audit(
    p_tenant uuid, p_execution uuid, p_actor_account uuid, p_actor_appointment uuid,
    p_next_epoch bigint, p_trace_id text
) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog
SET row_security = on
AS $append$
DECLARE
    stream CONSTANT text := 'grant-execution-v1';
    v_tenant iam.tenant%ROWTYPE;
    v_actor_person uuid;
    v_action text;
    v_policy bigint;
    refs jsonb;
    serial bigint;
    prior bytea;
    happened timestamptz;
    record_bytes bytea;
    inserted bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION USING ERRCODE = '25000', MESSAGE = 'Grant execution audit requires READ COMMITTED';
    END IF;
    IF p_tenant IS NULL OR p_tenant IS DISTINCT FROM iam.current_tenant() THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant execution audit requires the bound tenant';
    END IF;
    IF p_execution IS NULL OR p_actor_account IS NULL OR p_actor_appointment IS NULL
       OR p_next_epoch IS NULL OR p_next_epoch < 1 OR p_trace_id IS NULL OR length(p_trace_id) <> 36
       OR p_trace_id COLLATE pg_catalog."C" !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Invalid grant execution audit metadata';
    END IF;

    -- Follow the coordinator's lock order: V005 guard, tenant row, audit stream.
    -- This function does not flip the guard or update the tenant epoch.
    PERFORM 1 FROM iam.org_write_guard AS g WHERE g.tenant_id = p_tenant FOR NO KEY UPDATE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', CONSTRAINT = 'org_write_guard_present',
            MESSAGE = 'Organization write fence missing or not visible';
    END IF;
    SELECT t.* INTO v_tenant FROM iam.tenant AS t WHERE t.id = p_tenant FOR NO KEY UPDATE NOWAIT;
    happened := clock_timestamp();
    IF NOT FOUND OR v_tenant.state COLLATE pg_catalog."C" <> 'ACTIVE' OR v_tenant.effective_from > happened
       OR (v_tenant.effective_to IS NOT NULL AND happened >= v_tenant.effective_to) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant execution audit requires an active, effective tenant';
    END IF;
    IF v_tenant.authz_epoch IS DISTINCT FROM p_next_epoch THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Grant execution audit requires the expected tenant epoch';
    END IF;

    -- V008 guarantees sequence and actor separation. V009 additionally checks
    -- the write's exact execution link and immutable original terms on revoke.
    -- Verify the current head, not a detached marker or historical issue after revocation.
    SELECT j.actor_person_id, j.action_code, j.policy_revision,
           jsonb_build_object('resourceId', h.id, 'rowVersion', h.row_version,
                              'companyId', p.company_id, 'approvalId', approval.transition_id)
      INTO v_actor_person, v_action, v_policy, refs
    FROM iam.grant_review_transition AS j
    JOIN iam.grant_review_request AS r ON (r.tenant_id, r.id, r.proposal_ref, r.proposal_version) =
                                         (j.tenant_id, j.request_id, j.proposal_ref, j.proposal_version)
    JOIN iam.grant_review_transition AS approval
      ON (approval.tenant_id, approval.request_id, approval.proposal_ref, approval.proposal_version) =
         (j.tenant_id, j.request_id, j.proposal_ref, j.proposal_version)
      AND approval.transition_seq = 1 AND approval.transition_id = j.approval_id AND approval.action_code = 'grant.approve'
    JOIN iam.grant_proposal AS p ON (p.tenant_id, p.request_id, p.proposal_ref, p.proposal_version) =
                                    (j.tenant_id, j.request_id, j.proposal_ref, j.proposal_version)
    JOIN iam.versioned_grant AS h ON (h.tenant_id, h.id) = (r.tenant_id, r.proposed_grant_id)
    WHERE j.tenant_id = p_tenant AND j.transition_id = p_execution AND j.transition_seq = 2
      AND ((j.action_code = 'grant.activate' AND r.proposal_type = 'ISSUE' AND r.expected_grant_version IS NULL
            AND h.state = 'ACTIVE' AND h.row_version = 0
            AND (h.issue_request_id, h.issue_transition_id) = (j.request_id, j.transition_id))
        OR (j.action_code = 'grant.revoke' AND r.proposal_type = 'REVOKE' AND r.expected_grant_version = 0
            AND h.state = 'REVOKED' AND h.row_version = 1
            AND (h.revoke_request_id, h.revoke_transition_id) = (j.request_id, j.transition_id)));
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Grant execution audit requires matching execution and grant facts';
    END IF;
    -- Confirm exact human attribution. V005 makes appointment attribution
    -- immutable but does not fence account reassignment; hold the account link
    -- through commit without waiting. Authentication and authorization remain upstream.
    PERFORM 1 FROM iam.account AS a
    JOIN iam.appointment AS ap ON (ap.tenant_id, ap.person_id) = (a.tenant_id, a.person_id)
    WHERE a.tenant_id = p_tenant AND a.id = p_actor_account AND ap.id = p_actor_appointment
      AND a.person_id = v_actor_person
    FOR SHARE OF a NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Invalid grant execution audit actor or appointment';
    END IF;

    -- Lock separately from the tail read to get a fresh READ COMMITTED snapshot
    -- after any wait, and use the post-lock audit timestamp for the tenant window.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant::text || ':' || stream, 0));
    SELECT a.seq + 1, a.record_hash INTO serial, prior FROM ops.audit_record AS a
    WHERE a.tenant_id = p_tenant AND a.stream_key = stream ORDER BY a.seq DESC LIMIT 1;
    serial := coalesce(serial, 1);
    prior := coalesce(prior, decode(repeat('00', 32), 'hex'));
    happened := clock_timestamp();
    IF v_tenant.effective_from > happened OR (v_tenant.effective_to IS NOT NULL AND happened >= v_tenant.effective_to) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant execution audit requires an active, effective tenant';
    END IF;

    -- V002 OA-AUDIT-V1 ordering, PostgreSQL JSON rendering, UTF-8 and UTC time.
    -- No reason ID/body, proposal terms, receipt data, or beneficiary identity.
    record_bytes := convert_to(jsonb_build_array('OA-AUDIT-V1', p_tenant, stream, serial, encode(prior, 'hex'),
        p_execution, p_actor_account, p_actor_appointment, 'HUMAN', v_action, refs, v_policy, 'ALLOW', 'AUTHORIZED',
        p_trace_id, to_char(happened AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text, 'UTF8');
    INSERT INTO ops.audit_record (tenant_id, id, actor_type, actor_id, assignment_id, action_code, resource_ref,
                                  policy_version, outcome, reason_code, trace_id, occurred_at, stream_key, seq,
                                  prev_hash, record_hash, created_at, created_by, created_actor_type)
    VALUES (p_tenant, p_execution, 'HUMAN', p_actor_account, p_actor_appointment, v_action, refs, v_policy,
            'ALLOW', 'AUTHORIZED', p_trace_id, happened, stream, serial, prior, sha256(record_bytes), happened,
            p_actor_account, 'HUMAN');
    -- The existing (tenant_id, id) PK rejects duplicate execution IDs; never
    -- convert an ignored or failed append into a successful return.
    GET DIAGNOSTICS inserted = ROW_COUNT;
    IF inserted <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Grant execution audit append not confirmed';
    END IF;
    RETURN 1;
END $append$;

REVOKE ALL ON FUNCTION ops.append_grant_execution_audit(uuid, uuid, uuid, uuid, bigint, text) FROM PUBLIC, oa_runtime;
-- Fail closed on customized default privileges rather than changing any existing ACL.
DO $acl$
DECLARE f CONSTANT regprocedure := 'ops.append_grant_execution_audit(uuid,uuid,uuid,uuid,bigint,text)'::regprocedure;
BEGIN
    IF EXISTS (
        SELECT FROM pg_proc AS p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
        WHERE p.oid = f AND acl.grantee <> p.proowner
    ) OR has_function_privilege('oa_runtime', f, 'EXECUTE') THEN
        RAISE EXCEPTION 'V011 requires an owner-only grant execution audit function ACL';
    END IF;
END $acl$;
COMMIT;
