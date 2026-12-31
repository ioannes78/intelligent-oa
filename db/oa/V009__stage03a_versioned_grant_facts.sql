-- NOT-RUN. Apply explicitly as the dedicated V001/V005/V008 owner in an authorized OA database.
-- PM-07/08 candidate facts only, independent of PM-01. No runtime access or business entrypoint.
-- Order: append V008 request, insert these immutable terms, then append V008 decision.
-- Execution order (one transaction): lock/re-read under the tenant fence, append V008
-- sequence 2, then INSERT (issue) or UPDATE ... WHERE tenant_id/id/row_version/state
-- (revoke). A zero-row CAS or any failure must roll back the whole transaction.
-- The adapter must bind trusted identity, recheck authority, eligibility, explicit denials,
-- delegation, published release and exact approval, and atomically orchestrate the receipt,
-- journal, grant CAS, epoch, critical audit and approved Outbox. None of those companion
-- writes or Outbox event semantics are supplied here. Raw owner SQL is not a TX-01 guard:
-- in particular V008 alone still permits a journal-only append; the adapter must not commit it.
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
        RAISE EXCEPTION 'V009 requires a direct, non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'iam' AND nspowner = current_user::regrole) THEN
        RAISE EXCEPTION 'V009 requires ownership of schema iam';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant', 'iam.company', 'iam.appointment', 'iam.org_write_guard',
                              'iam.grant_review_request', 'iam.grant_review_transition']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V009 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
END $$;

-- The exact V008 request supplies the beneficiary appointment/person, operation,
-- target grant ID and expected version. No alternate subject, scope or condition
-- can be expressed. Both issue and revoke proposals describe the same S2 HUMAN shape.
CREATE TABLE iam.grant_proposal (
    tenant_id uuid NOT NULL,
    request_id uuid NOT NULL,
    proposal_ref uuid NOT NULL,
    proposal_version bigint NOT NULL,
    company_id uuid NOT NULL,
    published_role_release_id uuid NOT NULL,
    purpose text COLLATE pg_catalog."C" NOT NULL,
    valid_from timestamptz NOT NULL,
    valid_to timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, request_id),
    CONSTRAINT grant_proposal_exact_request_fk
        FOREIGN KEY (tenant_id, request_id, proposal_ref, proposal_version)
        REFERENCES iam.grant_review_request (tenant_id, id, proposal_ref, proposal_version),
    FOREIGN KEY (tenant_id, company_id) REFERENCES iam.company (tenant_id, id),
    CONSTRAINT grant_proposal_purpose_token CHECK (purpose ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'),
    CONSTRAINT grant_proposal_finite_window CHECK (isfinite(valid_from) AND isfinite(valid_to) AND valid_from < valid_to)
);

-- Terms are normalized: join issue_request_id to the immutable proposal and its
-- V008 request; join each (request_id, transition_id) to the exact sequence 2
-- for its approval_id and occurred_at. Revoking adds evidence, not replacement terms.
CREATE TABLE iam.versioned_grant (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    row_version bigint NOT NULL,
    state text COLLATE pg_catalog."C" NOT NULL,
    issue_request_id uuid NOT NULL,
    issue_transition_id uuid NOT NULL,
    revoke_request_id uuid,
    revoke_transition_id uuid,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, issue_request_id),
    UNIQUE (tenant_id, revoke_request_id),
    FOREIGN KEY (tenant_id, issue_request_id) REFERENCES iam.grant_proposal (tenant_id, request_id),
    FOREIGN KEY (tenant_id, revoke_request_id) REFERENCES iam.grant_proposal (tenant_id, request_id),
    FOREIGN KEY (tenant_id, issue_request_id, issue_transition_id)
        REFERENCES iam.grant_review_transition (tenant_id, request_id, transition_id),
    FOREIGN KEY (tenant_id, revoke_request_id, revoke_transition_id)
        REFERENCES iam.grant_review_transition (tenant_id, request_id, transition_id),
    CONSTRAINT versioned_grant_state_version CHECK (
        (state = 'ACTIVE' AND row_version = 0 AND revoke_request_id IS NULL AND revoke_transition_id IS NULL)
        OR (state = 'REVOKED' AND row_version = 1 AND revoke_request_id IS NOT NULL AND revoke_transition_id IS NOT NULL)
    )
);

-- Same fence/lock order as V005/V008: guard before tenant. This before-statement
-- check runs before the grant target row locks; the row check revalidates in case
-- owner SQL changed its tenant setting while evaluating the statement. A coordinator
-- must also acquire the fence before JIT reads and use NOWAIT for target locks. Ordinary
-- statement/table/FK locks are not all NOWAIT; retry the whole transaction on contention.
CREATE FUNCTION iam.fence_versioned_grant_write() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog SET row_security = on
AS $$
DECLARE
    bound_tenant uuid := iam.current_tenant();
    t iam.tenant%ROWTYPE;
    checked_at timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION USING ERRCODE = '25000', MESSAGE = 'Versioned grant facts require READ COMMITTED';
    END IF;
    IF bound_tenant IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Versioned grant facts require a bound tenant';
    END IF;
    IF TG_LEVEL = 'ROW' THEN
        IF NEW.tenant_id IS DISTINCT FROM bound_tenant THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Grant fact tenant must match the bound tenant';
        END IF;
    END IF;
    PERFORM 1 FROM iam.org_write_guard AS g WHERE g.tenant_id = bound_tenant FOR NO KEY UPDATE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '55000', CONSTRAINT = 'org_write_guard_present',
            MESSAGE = 'Organization write fence missing or not visible';
    END IF;
    SELECT t0.* INTO t FROM iam.tenant AS t0 WHERE t0.id = bound_tenant FOR SHARE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Versioned grant facts require an active, effective tenant';
    END IF;
    checked_at := clock_timestamp();
    IF t.state COLLATE pg_catalog."C" <> 'ACTIVE' OR t.effective_from > checked_at
       OR (t.effective_to IS NOT NULL AND checked_at >= t.effective_to) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Versioned grant facts require an active, effective tenant';
    END IF;
    IF TG_LEVEL = 'ROW' THEN RETURN NEW; END IF;
    RETURN NULL;
END $$;

CREATE FUNCTION iam.check_grant_proposal_insert() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog SET row_security = on
AS $$
BEGIN
    -- Fresh READ COMMITTED snapshots after the fence. V005 keeps an appointment's
    -- tenant, person and company immutable; V008 keeps the exact request immutable.
    IF NOT EXISTS (
        SELECT FROM iam.grant_review_request AS r
        JOIN iam.appointment AS a ON (a.tenant_id, a.id, a.person_id) =
                                    (r.tenant_id, r.beneficiary_appointment_id, r.beneficiary_person_id)
        WHERE (r.tenant_id, r.id, r.proposal_ref, r.proposal_version) =
              (NEW.tenant_id, NEW.request_id, NEW.proposal_ref, NEW.proposal_version)
          AND a.company_id = NEW.company_id
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23503', CONSTRAINT = 'grant_proposal_exact_beneficiary',
            MESSAGE = 'Grant proposal needs the exact request and beneficiary appointment company/person';
    END IF;
    IF EXISTS (SELECT FROM iam.grant_review_transition AS j
               WHERE (j.tenant_id, j.request_id) = (NEW.tenant_id, NEW.request_id)) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_proposal_before_decision',
            MESSAGE = 'Grant proposal terms must be fixed before any journal decision';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION iam.check_versioned_grant_write() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog SET row_security = on
AS $$
DECLARE
    checked_at timestamptz := clock_timestamp();
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state IS DISTINCT FROM 'ACTIVE' OR NEW.row_version IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'versioned_grant_issue_version',
                MESSAGE = 'Issuance must insert ACTIVE version 0';
        END IF;
        IF NOT EXISTS (
            SELECT FROM iam.grant_proposal AS p
            JOIN iam.grant_review_request AS r ON (r.tenant_id, r.id, r.proposal_ref, r.proposal_version) =
                                                 (p.tenant_id, p.request_id, p.proposal_ref, p.proposal_version)
            JOIN iam.grant_review_transition AS j ON (j.tenant_id, j.request_id, j.proposal_ref, j.proposal_version) =
                                                     (p.tenant_id, p.request_id, p.proposal_ref, p.proposal_version)
            WHERE (p.tenant_id, p.request_id) = (NEW.tenant_id, NEW.issue_request_id)
              AND r.proposed_grant_id = NEW.id AND r.proposal_type = 'ISSUE' AND r.expected_grant_version IS NULL
              AND j.transition_seq = 2 AND j.transition_id = NEW.issue_transition_id AND j.action_code = 'grant.activate'
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'versioned_grant_exact_issue',
                MESSAGE = 'Issuance requires the exact ISSUE proposal and its already appended sequence-2 activation';
        END IF;
        -- Current appointment and an unexpired proposed window are issuance
        -- backstops only; effective beneficiary/published-release eligibility is adapter-owned.
        IF NOT EXISTS (
            SELECT FROM iam.grant_proposal AS p
            JOIN iam.grant_review_request AS r ON (r.tenant_id, r.id) = (p.tenant_id, p.request_id)
            JOIN iam.appointment AS a ON (a.tenant_id, a.id, a.person_id, a.company_id) =
                                        (r.tenant_id, r.beneficiary_appointment_id, r.beneficiary_person_id, p.company_id)
            WHERE (p.tenant_id, p.request_id) = (NEW.tenant_id, NEW.issue_request_id)
              AND a.state COLLATE pg_catalog."C" = 'ACTIVE' AND a.valid_from <= checked_at
              AND (a.valid_to IS NULL OR checked_at < a.valid_to) AND checked_at < p.valid_to
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'versioned_grant_issue_current',
                MESSAGE = 'Issuance requires a current beneficiary appointment and unexpired terms';
        END IF;
        RETURN NEW;
    END IF;

    IF (NEW.tenant_id, NEW.id, NEW.issue_request_id, NEW.issue_transition_id)
        IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.issue_request_id, OLD.issue_transition_id) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'versioned_grant_identity_immutable',
            MESSAGE = 'Grant identity, issue terms and original approval cannot change';
    END IF;
    IF OLD.state <> 'ACTIVE' OR NEW.state IS DISTINCT FROM 'REVOKED'
       OR NEW.row_version IS DISTINCT FROM OLD.row_version + 1 THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'versioned_grant_revoke_version',
            MESSAGE = 'Only ACTIVE to REVOKED with exactly one version increment is supported';
    END IF;
    -- No current appointment or term expiry check here: historical beneficiaries
    -- retain their identity while ended or expired grants are still revocable.
    IF NOT EXISTS (
        SELECT FROM iam.grant_proposal AS p
        JOIN iam.grant_review_request AS r ON (r.tenant_id, r.id, r.proposal_ref, r.proposal_version) =
                                             (p.tenant_id, p.request_id, p.proposal_ref, p.proposal_version)
        JOIN iam.grant_review_transition AS j ON (j.tenant_id, j.request_id, j.proposal_ref, j.proposal_version) =
                                                 (p.tenant_id, p.request_id, p.proposal_ref, p.proposal_version)
        JOIN iam.grant_proposal AS original ON (original.tenant_id, original.request_id) = (OLD.tenant_id, OLD.issue_request_id)
        JOIN iam.grant_review_request AS recipient ON (recipient.tenant_id, recipient.id) = (original.tenant_id, original.request_id)
        JOIN iam.grant_review_transition AS issued ON (issued.tenant_id, issued.request_id, issued.transition_id) =
                                                      (OLD.tenant_id, OLD.issue_request_id, OLD.issue_transition_id)
        WHERE (p.tenant_id, p.request_id) = (NEW.tenant_id, NEW.revoke_request_id)
          AND r.proposed_grant_id = OLD.id AND r.proposal_type = 'REVOKE' AND r.expected_grant_version = OLD.row_version
          AND j.transition_seq = 2 AND j.transition_id = NEW.revoke_transition_id AND j.action_code = 'grant.revoke'
          AND j.occurred_at >= issued.occurred_at
          AND (r.beneficiary_appointment_id, r.beneficiary_person_id) = (recipient.beneficiary_appointment_id, recipient.beneficiary_person_id)
          AND (p.company_id, p.published_role_release_id, p.purpose, p.valid_from, p.valid_to) =
              (original.company_id, original.published_role_release_id, original.purpose, original.valid_from, original.valid_to)
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'versioned_grant_exact_revoke',
            MESSAGE = 'Revocation requires the exact REVOKE sequence-2 entry not before issuance, prior version and original beneficiary/terms';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION iam.protect_versioned_grant_history() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'versioned_grant_history_preserved',
        MESSAGE = 'Grant proposal and grant history cannot be rewritten, deleted or truncated';
END $$;

REVOKE ALL ON TABLE iam.grant_proposal, iam.versioned_grant FROM PUBLIC, oa_runtime;
REVOKE ALL ON FUNCTION iam.fence_versioned_grant_write(), iam.check_grant_proposal_insert(),
    iam.check_versioned_grant_write(), iam.protect_versioned_grant_history() FROM PUBLIC, oa_runtime;

-- Fail closed even if schema or database default ACLs would admit other roles.
DO $$
DECLARE
    rel regclass;
    f regprocedure;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.grant_proposal', 'iam.versioned_grant']::regclass[] LOOP
        IF EXISTS (
            SELECT FROM pg_class AS c
            CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
            WHERE c.oid = rel AND acl.grantee <> c.relowner
        ) OR EXISTS (
            SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
            WHERE a.attrelid = rel AND acl.grantee <> current_user::regrole::oid
        ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
          OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
            RAISE EXCEPTION 'V009 requires an owner-only ACL on %', rel;
        END IF;
    END LOOP;
    FOREACH f IN ARRAY ARRAY['iam.fence_versioned_grant_write()', 'iam.check_grant_proposal_insert()',
                              'iam.check_versioned_grant_write()', 'iam.protect_versioned_grant_history()']::regprocedure[] LOOP
        IF EXISTS (
            SELECT FROM pg_proc AS p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
            WHERE p.oid = f AND acl.grantee <> p.proowner
        ) OR has_function_privilege('oa_runtime', f, 'EXECUTE') THEN
            RAISE EXCEPTION 'V009 requires an owner-only ACL on %', f;
        END IF;
    END LOOP;
END $$;

ALTER TABLE iam.grant_proposal ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.grant_proposal FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_select ON iam.grant_proposal FOR SELECT TO CURRENT_USER USING (tenant_id = iam.current_tenant());
CREATE POLICY tenant_owner_insert ON iam.grant_proposal FOR INSERT TO CURRENT_USER WITH CHECK (tenant_id = iam.current_tenant());
ALTER TABLE iam.versioned_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.versioned_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_select ON iam.versioned_grant FOR SELECT TO CURRENT_USER USING (tenant_id = iam.current_tenant());
CREATE POLICY tenant_owner_insert ON iam.versioned_grant FOR INSERT TO CURRENT_USER WITH CHECK (tenant_id = iam.current_tenant());
CREATE POLICY tenant_owner_update ON iam.versioned_grant FOR UPDATE TO CURRENT_USER
    USING (tenant_id = iam.current_tenant()) WITH CHECK (tenant_id = iam.current_tenant());

CREATE TRIGGER grant_proposal_fence BEFORE INSERT ON iam.grant_proposal
    FOR EACH STATEMENT EXECUTE FUNCTION iam.fence_versioned_grant_write();
CREATE TRIGGER grant_proposal_fence_row BEFORE INSERT ON iam.grant_proposal
    FOR EACH ROW EXECUTE FUNCTION iam.fence_versioned_grant_write();
CREATE TRIGGER grant_proposal_validate BEFORE INSERT ON iam.grant_proposal
    FOR EACH ROW EXECUTE FUNCTION iam.check_grant_proposal_insert();
CREATE TRIGGER grant_proposal_protect BEFORE UPDATE OR DELETE OR TRUNCATE ON iam.grant_proposal
    FOR EACH STATEMENT EXECUTE FUNCTION iam.protect_versioned_grant_history();
CREATE TRIGGER versioned_grant_fence BEFORE INSERT OR UPDATE ON iam.versioned_grant
    FOR EACH STATEMENT EXECUTE FUNCTION iam.fence_versioned_grant_write();
CREATE TRIGGER versioned_grant_fence_row BEFORE INSERT OR UPDATE ON iam.versioned_grant
    FOR EACH ROW EXECUTE FUNCTION iam.fence_versioned_grant_write();
CREATE TRIGGER versioned_grant_validate BEFORE INSERT OR UPDATE ON iam.versioned_grant
    FOR EACH ROW EXECUTE FUNCTION iam.check_versioned_grant_write();
CREATE TRIGGER versioned_grant_protect BEFORE DELETE OR TRUNCATE ON iam.versioned_grant
    FOR EACH STATEMENT EXECUTE FUNCTION iam.protect_versioned_grant_history();

COMMENT ON TABLE iam.grant_proposal IS 'Exact immutable V008 request/version terms; HUMAN appointment and same-company S2 only; validity is [valid_from, valid_to).';
COMMENT ON COLUMN iam.grant_proposal.published_role_release_id IS 'Opaque candidate reference, not publication or authorization evidence until an authoritative adapter verifies it.';
COMMENT ON TABLE iam.versioned_grant IS 'Owner-only normalized S2 candidate facts, not authorization or a complete TX-01 guard. Both executions link to exact V008 approvals through their sequence-2 rows.';
COMMIT;
