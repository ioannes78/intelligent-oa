-- NOT-RUN. Apply only in an authorized OA database as the dedicated V001/V005 owner.
-- PM-07/08 evidence only: journal already-authorized upstream requests and outcomes.
-- These rows grant no authority and must not independently authorize or execute a
-- transition. No runtime access, API, live grant writes, epoch changes, or outbox.
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = on;

DO $$
DECLARE rel regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime'
       OR pg_has_role('oa_runtime', current_user, 'MEMBER') OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'V008 requires a direct, non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'iam' AND nspowner = current_user::regrole) THEN
        RAISE EXCEPTION 'V008 requires ownership of schema iam';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant', 'iam.person', 'iam.appointment', 'iam.org_write_guard']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V008 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
END $$;

CREATE TABLE iam.grant_review_request (
    tenant_id uuid NOT NULL REFERENCES iam.tenant (id),
    id uuid NOT NULL,
    requester_person_id uuid NOT NULL,
    beneficiary_appointment_id uuid NOT NULL,
    beneficiary_person_id uuid NOT NULL,
    proposal_type text COLLATE pg_catalog."C" NOT NULL,
    proposed_grant_id uuid NOT NULL,
    expected_grant_version bigint,
    proposal_ref uuid NOT NULL,
    proposal_version bigint NOT NULL CHECK (proposal_version >= 0),
    requested_at timestamptz NOT NULL CHECK (isfinite(requested_at)),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT grant_review_request_proposal_once UNIQUE (tenant_id, proposal_ref, proposal_version),
    CONSTRAINT grant_review_request_version_key UNIQUE (tenant_id, id, proposal_ref, proposal_version),
    FOREIGN KEY (tenant_id, requester_person_id) REFERENCES iam.person (tenant_id, id),
    FOREIGN KEY (tenant_id, beneficiary_person_id) REFERENCES iam.person (tenant_id, id),
    FOREIGN KEY (tenant_id, beneficiary_appointment_id) REFERENCES iam.appointment (tenant_id, id),
    CONSTRAINT grant_review_request_kind_version CHECK (
        (proposal_type = 'ISSUE' AND expected_grant_version IS NULL)
        OR (proposal_type = 'REVOKE' AND expected_grant_version IS NOT NULL AND expected_grant_version >= 0)
    )
);

CREATE TABLE iam.grant_review_transition (
    tenant_id uuid NOT NULL,
    request_id uuid NOT NULL,
    transition_seq smallint NOT NULL,
    transition_id uuid NOT NULL,
    approval_id uuid,
    proposal_ref uuid NOT NULL,
    proposal_version bigint NOT NULL,
    action_code text COLLATE pg_catalog."C" NOT NULL,
    actor_person_id uuid NOT NULL,
    policy_revision bigint NOT NULL CHECK (policy_revision >= 0),
    occurred_at timestamptz NOT NULL CHECK (isfinite(occurred_at)),
    PRIMARY KEY (tenant_id, request_id, transition_seq),
    CONSTRAINT grant_review_transition_id_key UNIQUE (tenant_id, transition_id),
    CONSTRAINT grant_review_transition_request_id_key UNIQUE (tenant_id, request_id, transition_id),
    CONSTRAINT grant_review_transition_request_version_fk
        FOREIGN KEY (tenant_id, request_id, proposal_ref, proposal_version)
        REFERENCES iam.grant_review_request (tenant_id, id, proposal_ref, proposal_version),
    CONSTRAINT grant_review_transition_approval_fk
        FOREIGN KEY (tenant_id, request_id, approval_id)
        REFERENCES iam.grant_review_transition (tenant_id, request_id, transition_id),
    FOREIGN KEY (tenant_id, actor_person_id) REFERENCES iam.person (tenant_id, id),
    CONSTRAINT grant_review_transition_step CHECK (
        (transition_seq = 1 AND action_code IN ('grant.approve', 'grant.reject') AND approval_id IS NULL)
        OR (transition_seq = 2 AND action_code IN ('grant.activate', 'grant.revoke') AND approval_id IS NOT NULL)
    )
);

-- Append under the same tenant write fence as V005, before journal validation.
-- Use ordered statements (request, then decision, then optional execution).
-- Retry the whole transaction on lock contention. No existing table/trigger is
-- altered; the fence flip is not a business write.
CREATE FUNCTION iam.check_grant_review_append() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog
SET row_security = on
AS $$
DECLARE
    v_tenant iam.tenant%ROWTYPE;
    checked_at timestamptz;
    v_request iam.grant_review_request%ROWTYPE;
    v_approval iam.grant_review_transition%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION USING ERRCODE = '25000', MESSAGE = 'Grant review appends require READ COMMITTED';
    END IF;
    IF NEW.tenant_id IS NULL OR NEW.tenant_id IS DISTINCT FROM iam.current_tenant() THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant review appends require the bound tenant';
    END IF;

    PERFORM 1 FROM iam.org_write_guard AS g
    WHERE g.tenant_id = NEW.tenant_id FOR NO KEY UPDATE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', CONSTRAINT = 'org_write_guard_present',
            MESSAGE = 'Organization write fence missing or not visible';
    END IF;
    UPDATE iam.org_write_guard AS g SET write_flip = NOT g.write_flip WHERE g.tenant_id = NEW.tenant_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', CONSTRAINT = 'org_write_guard_present',
            MESSAGE = 'Organization write fence could not be updated';
    END IF;

    -- V005 does not fence tenant state/window updates. Share-lock the tenant
    -- separately so its active binding cannot be changed concurrently with the
    -- append. Use NOWAIT here too, since a tenant updater may lock it first.
    -- The check is at write time, not at an input evidence timestamp.
    SELECT t.* INTO v_tenant FROM iam.tenant AS t
    WHERE t.id = NEW.tenant_id FOR SHARE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant review appends require an active, effective tenant';
    END IF;
    checked_at := clock_timestamp();
    IF v_tenant.state COLLATE pg_catalog."C" <> 'ACTIVE' OR v_tenant.effective_from > checked_at
       OR (v_tenant.effective_to IS NOT NULL AND checked_at >= v_tenant.effective_to) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant review appends require an active, effective tenant';
    END IF;

    -- These VOLATILE queries use fresh READ COMMITTED snapshots after the
    -- fence. V001 has no triple appointment key, and V005 prevents reattribution.
    IF TG_RELID = 'iam.grant_review_request'::regclass THEN
        IF NOT EXISTS (
            SELECT FROM iam.appointment AS a
            WHERE (a.tenant_id, a.id, a.person_id) = (NEW.tenant_id, NEW.beneficiary_appointment_id, NEW.beneficiary_person_id)
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23503', CONSTRAINT = 'grant_review_request_beneficiary_pair',
                MESSAGE = 'Grant review beneficiary must be the person of the exact appointment';
        END IF;
        RETURN NEW;
    ELSIF TG_RELID <> 'iam.grant_review_transition'::regclass THEN
        RAISE EXCEPTION 'Grant review append trigger is attached to an unexpected table';
    END IF;

    SELECT r.* INTO v_request FROM iam.grant_review_request AS r
    WHERE (r.tenant_id, r.id, r.proposal_ref, r.proposal_version) =
          (NEW.tenant_id, NEW.request_id, NEW.proposal_ref, NEW.proposal_version);
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503', CONSTRAINT = 'grant_review_transition_request_version_fk',
            MESSAGE = 'Grant review transition must reference the exact request and proposal version';
    END IF;
    -- Apply the same separation to rejections as to approvals. Identity FKs
    -- establish person identity, not an actor's current authority or policy.
    IF NEW.actor_person_id IN (v_request.requester_person_id, v_request.beneficiary_person_id) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_review_transition_actor_separation',
            MESSAGE = 'Grant review actor must differ from requester and beneficiary';
    END IF;
    IF NEW.occurred_at < v_request.requested_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_review_transition_time_order',
            MESSAGE = 'Grant review transition must not precede the request';
    END IF;

    IF NEW.transition_seq = 2 THEN
        IF (v_request.proposal_type COLLATE pg_catalog."C" = 'ISSUE'
               AND NEW.action_code COLLATE pg_catalog."C" <> 'grant.activate')
           OR (v_request.proposal_type COLLATE pg_catalog."C" = 'REVOKE'
               AND NEW.action_code COLLATE pg_catalog."C" <> 'grant.revoke') THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_review_transition_execution_kind',
                MESSAGE = 'Grant review execution action must match the proposal type';
        END IF;

        SELECT a.* INTO v_approval FROM iam.grant_review_transition AS a
        WHERE (a.tenant_id, a.request_id, a.transition_seq) = (NEW.tenant_id, NEW.request_id, 1)
          AND a.transition_id = NEW.approval_id AND a.action_code = 'grant.approve';
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_review_transition_requires_approval',
                MESSAGE = 'Grant review execution requires the exact preceding approval';
        END IF;
        -- Conservative: executor is also a different natural person from the approver.
        IF NEW.actor_person_id = v_approval.actor_person_id THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_review_transition_actor_separation',
                MESSAGE = 'Grant review executor must differ from the approver';
        END IF;
        IF NEW.occurred_at < v_approval.occurred_at THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_review_transition_time_order',
                MESSAGE = 'Grant review execution must not precede its approval';
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION iam.protect_grant_review_journal() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_review_journal_immutable',
        MESSAGE = 'Grant review evidence cannot be updated, deleted, or truncated';
END $$;

REVOKE ALL ON FUNCTION iam.check_grant_review_append(), iam.protect_grant_review_journal() FROM PUBLIC, oa_runtime;
REVOKE ALL ON TABLE iam.grant_review_request, iam.grant_review_transition FROM PUBLIC, oa_runtime;

-- Fail closed for customized defaults or other effective runtime ACLs. The
-- dedicated owner still has DDL powers; this is not an independent audit anchor.
DO $$
DECLARE
    rel regclass;
    f regprocedure;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.grant_review_request', 'iam.grant_review_transition']::regclass[] LOOP
        IF EXISTS (
            SELECT FROM pg_class AS c
            CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
            WHERE c.oid = rel AND acl.grantee <> c.relowner
        ) OR EXISTS (
            SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
            WHERE a.attrelid = rel AND acl.grantee <> current_user::regrole::oid
        ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
          OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'V008 requires an owner-only ACL on %', rel;
        END IF;
    END LOOP;
    FOREACH f IN ARRAY ARRAY['iam.check_grant_review_append()', 'iam.protect_grant_review_journal()']::regprocedure[] LOOP
        IF EXISTS (
            SELECT FROM pg_proc AS p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
            WHERE p.oid = f AND acl.grantee <> p.proowner
        ) OR has_function_privilege('oa_runtime', f, 'EXECUTE') THEN
            RAISE EXCEPTION 'V008 requires an owner-only ACL on %', f;
        END IF;
    END LOOP;
END $$;

ALTER TABLE iam.grant_review_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.grant_review_request FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_select ON iam.grant_review_request FOR SELECT TO CURRENT_USER
    USING (tenant_id = iam.current_tenant());
CREATE POLICY tenant_owner_insert ON iam.grant_review_request FOR INSERT TO CURRENT_USER
    WITH CHECK (tenant_id = iam.current_tenant());
ALTER TABLE iam.grant_review_transition ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.grant_review_transition FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_select ON iam.grant_review_transition FOR SELECT TO CURRENT_USER
    USING (tenant_id = iam.current_tenant());
CREATE POLICY tenant_owner_insert ON iam.grant_review_transition FOR INSERT TO CURRENT_USER
    WITH CHECK (tenant_id = iam.current_tenant());

CREATE TRIGGER grant_review_check_append BEFORE INSERT ON iam.grant_review_request
    FOR EACH ROW EXECUTE FUNCTION iam.check_grant_review_append();
CREATE TRIGGER grant_review_check_append BEFORE INSERT ON iam.grant_review_transition
    FOR EACH ROW EXECUTE FUNCTION iam.check_grant_review_append();
CREATE TRIGGER grant_review_protect_journal BEFORE UPDATE OR DELETE OR TRUNCATE ON iam.grant_review_request
    FOR EACH STATEMENT EXECUTE FUNCTION iam.protect_grant_review_journal();
CREATE TRIGGER grant_review_protect_journal BEFORE UPDATE OR DELETE OR TRUNCATE ON iam.grant_review_transition
    FOR EACH STATEMENT EXECUTE FUNCTION iam.protect_grant_review_journal();

COMMENT ON TABLE iam.grant_review_request IS
    'Owner-only journal of already-authorized upstream requests; the proposal reference is not authoritative evidence. A new proposal reference or version is needed for a fresh request.';
COMMENT ON COLUMN iam.grant_review_request.expected_grant_version IS
    'Upstream expectation only: NULL for ISSUE; required for REVOKE. No binding to V004 live grants, which have no row version.';
COMMENT ON TABLE iam.grant_review_transition IS
    'Owner-only decision/execution metadata. A recorded transition is not an authorization, execution path, or proof of a live grant mutation.';
COMMENT ON COLUMN iam.grant_review_transition.policy_revision IS
    'Revision reported by upstream for this action; it may differ across steps and has no authority or policy-table FK here.';
COMMIT;
