-- NOT-RUN. Apply only in an authorized OA database as the dedicated V001–V009 owner.
-- PM-08 candidate success receipts. Append after V008 sequence 2 and the V009
-- grant CAS in the same transaction. A receipt is not authorization, an audit
-- anchor, or a complete TX-01 guard; the trusted coordinator still must validate
-- the current session/authority/reason and orchestrate all companion writes.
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
        RAISE EXCEPTION 'V010 requires a direct, non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'ops' AND nspowner = current_user::regrole) THEN
        RAISE EXCEPTION 'V010 requires ownership of schema ops';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant', 'iam.org_write_guard', 'iam.account', 'iam.appointment',
                              'iam.grant_review_request', 'iam.grant_review_transition', 'iam.versioned_grant']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V010 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
    IF NOT EXISTS (
        SELECT FROM pg_proc WHERE oid = 'iam.fence_versioned_grant_write()'::regprocedure
          AND proowner = current_user::regrole AND NOT prosecdef
    ) THEN
        RAISE EXCEPTION 'V010 requires the owner invoker fence from V009';
    END IF;
END $$;

CREATE TABLE ops.grant_execution_receipt (
    tenant_id uuid NOT NULL,
    account_id uuid NOT NULL,
    appointment_id uuid NOT NULL,
    command_key text COLLATE pg_catalog."C" NOT NULL,
    request_id uuid NOT NULL,
    grant_id uuid NOT NULL,
    action_code text COLLATE pg_catalog."C" NOT NULL,
    approval_id uuid NOT NULL,
    expected_grant_version bigint,
    reason_ref uuid NOT NULL,
    execution_id uuid NOT NULL,
    result_version bigint NOT NULL,
    result_state text COLLATE pg_catalog."C" NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT grant_execution_receipt_pkey PRIMARY KEY (tenant_id, account_id, appointment_id, command_key),
    CONSTRAINT grant_execution_receipt_execution_key UNIQUE (tenant_id, execution_id),
    CONSTRAINT grant_execution_receipt_account_fk
        FOREIGN KEY (tenant_id, account_id) REFERENCES iam.account (tenant_id, id),
    CONSTRAINT grant_execution_receipt_appointment_fk
        FOREIGN KEY (tenant_id, appointment_id) REFERENCES iam.appointment (tenant_id, id),
    CONSTRAINT grant_execution_receipt_request_fk
        FOREIGN KEY (tenant_id, request_id) REFERENCES iam.grant_review_request (tenant_id, id),
    CONSTRAINT grant_execution_receipt_execution_fk
        FOREIGN KEY (tenant_id, request_id, execution_id)
        REFERENCES iam.grant_review_transition (tenant_id, request_id, transition_id),
    CONSTRAINT grant_execution_receipt_approval_fk
        FOREIGN KEY (tenant_id, request_id, approval_id)
        REFERENCES iam.grant_review_transition (tenant_id, request_id, transition_id),
    CONSTRAINT grant_execution_receipt_grant_fk
        FOREIGN KEY (tenant_id, grant_id) REFERENCES iam.versioned_grant (tenant_id, id),
    CONSTRAINT grant_execution_receipt_key_format CHECK (command_key ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    CONSTRAINT grant_execution_receipt_reason_ref CHECK (reason_ref <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT grant_execution_receipt_action_result CHECK (
        (action_code = 'grant.activate' AND expected_grant_version IS NULL AND result_state = 'ACTIVE' AND result_version = 0)
        OR (action_code = 'grant.revoke' AND expected_grant_version IS NOT DISTINCT FROM 0 AND result_state = 'REVOKED' AND result_version = 1)
    )
);

CREATE FUNCTION ops.check_grant_execution_receipt_insert() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog SET row_security = on
AS $$
DECLARE
    journal_actor uuid;
    account_person uuid;
BEGIN
    -- The V009 fence triggers run first (guard, then tenant), and the following
    -- VOLATILE queries see fresh READ COMMITTED snapshots and earlier statements
    -- of this transaction. V008 and V009 keep journal and grant history intact.
    SELECT j.actor_person_id INTO journal_actor
    FROM iam.grant_review_transition AS j
    JOIN iam.grant_review_request AS r ON (r.tenant_id, r.id, r.proposal_ref, r.proposal_version) =
                                         (j.tenant_id, j.request_id, j.proposal_ref, j.proposal_version)
    JOIN iam.grant_review_transition AS a ON (a.tenant_id, a.request_id, a.transition_seq) =
                                             (j.tenant_id, j.request_id, 1)
        AND a.transition_id = j.approval_id AND a.action_code = 'grant.approve'
    WHERE (j.tenant_id, j.request_id, j.transition_id) = (NEW.tenant_id, NEW.request_id, NEW.execution_id)
      AND j.transition_seq = 2 AND j.action_code = NEW.action_code AND j.approval_id = NEW.approval_id
      AND r.proposed_grant_id = NEW.grant_id AND r.expected_grant_version IS NOT DISTINCT FROM NEW.expected_grant_version
      AND ((NEW.action_code = 'grant.activate' AND r.proposal_type = 'ISSUE')
           OR (NEW.action_code = 'grant.revoke' AND r.proposal_type = 'REVOKE'));
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_execution_receipt_exact_execution',
            MESSAGE = 'Receipt requires the exact request, sequence-2 execution and its original approval';
    END IF;

    -- V005 fences appointment changes and prohibits reattribution. Account
    -- person changes are not guarded by V005: share-lock the exact account row
    -- after the tenant lock, so it cannot be reattributed concurrently.
    SELECT a.person_id INTO account_person FROM iam.account AS a
    WHERE (a.tenant_id, a.id) = (NEW.tenant_id, NEW.account_id) FOR SHARE NOWAIT;
    IF NOT FOUND OR account_person IS DISTINCT FROM journal_actor OR NOT EXISTS (
        SELECT FROM iam.appointment AS a
        WHERE (a.tenant_id, a.id, a.person_id) = (NEW.tenant_id, NEW.appointment_id, journal_actor)
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_execution_receipt_actor',
            MESSAGE = 'Receipt account and exact appointment must belong to the execution actor';
    END IF;

    -- Match the actual CAS result and linkage only on INSERT. In particular,
    -- an old activation cannot be backfilled after a revoke, but an existing
    -- activation receipt remains readable without joining the live grant.
    IF NOT EXISTS (
        SELECT FROM iam.versioned_grant AS g
        WHERE (g.tenant_id, g.id) = (NEW.tenant_id, NEW.grant_id)
          AND (g.row_version, g.state) = (NEW.result_version, NEW.result_state)
          AND ((NEW.action_code = 'grant.activate' AND (g.issue_request_id, g.issue_transition_id) = (NEW.request_id, NEW.execution_id))
               OR (NEW.action_code = 'grant.revoke' AND (g.revoke_request_id, g.revoke_transition_id) = (NEW.request_id, NEW.execution_id)))
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_execution_receipt_exact_result',
            MESSAGE = 'Receipt requires the current grant result linked to this execution';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION ops.protect_grant_execution_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'grant_execution_receipt_immutable',
        MESSAGE = 'Grant execution receipts cannot be updated, deleted, or truncated';
END $$;

REVOKE ALL ON TABLE ops.grant_execution_receipt FROM PUBLIC, oa_runtime;
REVOKE ALL ON FUNCTION ops.check_grant_execution_receipt_insert(), ops.protect_grant_execution_receipt() FROM PUBLIC, oa_runtime;

-- Fail closed under customized default ACLs. The dedicated owner retains DDL
-- powers; the append-only protections concern DML, not a privileged operator.
DO $$
DECLARE
    rel constant regclass := 'ops.grant_execution_receipt'::regclass;
    f regprocedure;
BEGIN
    IF EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = rel AND acl.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute AS a CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
        WHERE a.attrelid = rel AND acl.grantee <> current_user::regrole::oid
    ) OR has_any_column_privilege('oa_runtime', rel, 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', rel, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
        RAISE EXCEPTION 'V010 requires an owner-only ACL on %', rel;
    END IF;
    FOREACH f IN ARRAY ARRAY['ops.check_grant_execution_receipt_insert()', 'ops.protect_grant_execution_receipt()']::regprocedure[] LOOP
        IF EXISTS (
            SELECT FROM pg_proc AS p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
            WHERE p.oid = f AND acl.grantee <> p.proowner
        ) OR has_function_privilege('oa_runtime', f, 'EXECUTE') THEN
            RAISE EXCEPTION 'V010 requires an owner-only ACL on %', f;
        END IF;
    END LOOP;
END $$;

ALTER TABLE ops.grant_execution_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.grant_execution_receipt FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_select ON ops.grant_execution_receipt FOR SELECT TO CURRENT_USER
    USING (tenant_id = iam.current_tenant() AND current_setting('transaction_isolation') = 'read committed');
CREATE POLICY tenant_owner_insert ON ops.grant_execution_receipt FOR INSERT TO CURRENT_USER
    WITH CHECK (tenant_id = iam.current_tenant());

-- Same fence as V009 (including zero-row statements and a row-time rebinding
-- check). PostgreSQL fires same-kind triggers in name order: fence before validate.
CREATE TRIGGER grant_execution_receipt_fence BEFORE INSERT ON ops.grant_execution_receipt
    FOR EACH STATEMENT EXECUTE FUNCTION iam.fence_versioned_grant_write();
CREATE TRIGGER grant_execution_receipt_fence_row BEFORE INSERT ON ops.grant_execution_receipt
    FOR EACH ROW EXECUTE FUNCTION iam.fence_versioned_grant_write();
CREATE TRIGGER grant_execution_receipt_validate BEFORE INSERT ON ops.grant_execution_receipt
    FOR EACH ROW EXECUTE FUNCTION ops.check_grant_execution_receipt_insert();
CREATE TRIGGER grant_execution_receipt_protect BEFORE UPDATE OR DELETE OR TRUNCATE ON ops.grant_execution_receipt
    FOR EACH STATEMENT EXECUTE FUNCTION ops.protect_grant_execution_receipt();

COMMENT ON TABLE ops.grant_execution_receipt IS
    'Owner-only historical PM-08 success receipts. Reauthorize replay in the trusted coordinator; the historical result is not a live grant.';
COMMENT ON COLUMN ops.grant_execution_receipt.reason_ref IS
    'Opaque nonnil internal UUID only; resolve under the trusted reason policy, never expose as a result or store reason text here.';
COMMIT;
