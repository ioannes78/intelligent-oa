-- First draft / NOT-RUN. Apply only in an authorized OA database as the
-- dedicated V001 owner. This records successful PM-04/05 command results;
-- it does not authorize commands or grant access to the runtime role.
BEGIN;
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
        RAISE EXCEPTION 'V006 requires a direct, non-superuser, non-BYPASSRLS owner independent of oa_runtime';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.account', 'iam.appointment']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V006 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'ops' AND nspowner = current_user::regrole) THEN
        RAISE EXCEPTION 'V006 requires ownership of schema ops';
    END IF;
END $$;

CREATE TABLE ops.org_command_receipt (
    tenant_id uuid NOT NULL,
    account_id uuid NOT NULL,
    appointment_id uuid NOT NULL,
    command_key text COLLATE pg_catalog."C" NOT NULL,
    action_code text COLLATE pg_catalog."C" NOT NULL,
    input_digest bytea NOT NULL,
    resource_id uuid NOT NULL,
    result_version bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT org_command_receipt_pkey PRIMARY KEY (tenant_id, account_id, appointment_id, command_key),
    CONSTRAINT org_command_receipt_account_fk
        FOREIGN KEY (tenant_id, account_id) REFERENCES iam.account (tenant_id, id),
    CONSTRAINT org_command_receipt_appointment_fk
        FOREIGN KEY (tenant_id, appointment_id) REFERENCES iam.appointment (tenant_id, id),
    CONSTRAINT org_command_receipt_key_format CHECK (command_key ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    CONSTRAINT org_command_receipt_action CHECK (action_code IN (
        'org.create', 'org.update', 'org.deactivate', 'person.create',
        'account.update', 'appointment.create', 'appointment.end'
    )),
    CONSTRAINT org_command_receipt_digest_size CHECK (octet_length(input_digest) = 32),
    CONSTRAINT org_command_receipt_result_version CHECK (result_version >= 0)
);

REVOKE ALL ON TABLE ops.org_command_receipt FROM PUBLIC, oa_runtime;
-- Do not silently keep grants to other roles from customized default ACLs.
DO $$
BEGIN
    IF EXISTS (
        SELECT FROM pg_class AS c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
        WHERE c.oid = 'ops.org_command_receipt'::regclass AND acl.grantee <> c.relowner
    ) OR has_any_column_privilege('oa_runtime', 'ops.org_command_receipt', 'SELECT, INSERT, UPDATE, REFERENCES')
      OR has_table_privilege('oa_runtime', 'ops.org_command_receipt', 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
        RAISE EXCEPTION 'V006 requires an owner-only receipt ACL with no effective runtime privileges';
    END IF;
END $$;

ALTER TABLE ops.org_command_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.org_command_receipt FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_select ON ops.org_command_receipt FOR SELECT TO CURRENT_USER
    USING (tenant_id = iam.current_tenant());
CREATE POLICY tenant_owner_insert ON ops.org_command_receipt FOR INSERT TO CURRENT_USER
    WITH CHECK (tenant_id = iam.current_tenant());

-- The service must verify the caller's exact current, effective appointment
-- for this account/person and reauthorize replay. These FKs only establish
-- same-tenant existence. Compare both action_code and the canonical input's
-- standard SHA-256 bytes; a different action/input is a key conflict. Insert
-- the receipt in the same transaction as the successful change and audit.
COMMENT ON TABLE ops.org_command_receipt IS 'Successful PM-04/05 command results; one replay key per tenant/account/current appointment across all actions.';
COMMENT ON COLUMN ops.org_command_receipt.input_digest IS 'Raw 32 bytes of standard SHA-256 over the canonical service-defined command input.';
COMMENT ON COLUMN ops.org_command_receipt.resource_id IS 'Result UUID; action_code determines the result resource type.';
COMMIT;
