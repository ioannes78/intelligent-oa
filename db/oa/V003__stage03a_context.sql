-- OA-selected context, not IdP authentication or a bearer credential.
-- The trusted HTTP/authentication adapter must generate and revoke session keys.
BEGIN;

CREATE TABLE iam.context_session (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    account_id uuid NOT NULL,
    appointment_id uuid NOT NULL,
    account_epoch bigint NOT NULL CHECK (account_epoch >= 0),
    tenant_epoch bigint NOT NULL CHECK (tenant_epoch >= 0),
    row_version bigint NOT NULL CHECK (row_version BETWEEN 1 AND 9007199254740991),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL DEFAULT 'HUMAN' CHECK (created_actor_type = 'HUMAN'),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by uuid NOT NULL,
    updated_actor_type varchar(32) NOT NULL DEFAULT 'HUMAN' CHECK (updated_actor_type = 'HUMAN'),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, id, account_id),
    FOREIGN KEY (tenant_id, account_id) REFERENCES iam.account (tenant_id, id),
    FOREIGN KEY (tenant_id, appointment_id) REFERENCES iam.appointment (tenant_id, id),
    CHECK (created_by = account_id AND updated_by = account_id)
);

CREATE TABLE iam.context_switch_command (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    session_id uuid NOT NULL,
    account_id uuid NOT NULL,
    idempotency_key varchar(64) NOT NULL,
    appointment_id uuid NOT NULL,
    input_version bigint NOT NULL CHECK (input_version >= 0),
    result_version bigint NOT NULL CHECK (result_version = input_version + 1),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL DEFAULT 'HUMAN' CHECK (created_actor_type = 'HUMAN'),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, account_id, session_id, idempotency_key),
    FOREIGN KEY (tenant_id, session_id, account_id) REFERENCES iam.context_session (tenant_id, id, account_id),
    FOREIGN KEY (tenant_id, appointment_id) REFERENCES iam.appointment (tenant_id, id),
    CHECK (created_by = account_id)
);

ALTER TABLE iam.context_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.context_session FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON iam.context_session USING (tenant_id = iam.current_tenant()) WITH CHECK (tenant_id = iam.current_tenant());
ALTER TABLE iam.context_switch_command ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.context_switch_command FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON iam.context_switch_command USING (tenant_id = iam.current_tenant()) WITH CHECK (tenant_id = iam.current_tenant());

REVOKE ALL ON iam.context_session, iam.context_switch_command FROM PUBLIC;
GRANT SELECT, INSERT ON iam.context_session, iam.context_switch_command TO oa_runtime;
GRANT UPDATE (appointment_id, account_epoch, tenant_epoch, row_version, updated_by, updated_at)
    ON iam.context_session TO oa_runtime;
COMMIT;
