-- Explicit migration; execute only in an authorized, dedicated OA database.
-- The migration connection owns these schemas and tables; oa_runtime must not.
BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'oa_runtime')
    THEN
        RAISE EXCEPTION 'Create an independent oa_runtime role before migration';
    END IF;
    IF EXISTS (
        SELECT FROM pg_roles runtime CROSS JOIN pg_roles r
        WHERE runtime.rolname = 'oa_runtime' AND pg_has_role(runtime.oid, r.oid, 'MEMBER')
        AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
             OR r.rolname = current_user)
    ) THEN
        RAISE EXCEPTION 'Provide an independent non-privileged oa_runtime role before migration';
    END IF;
END $$;

CREATE SCHEMA iam;
CREATE SCHEMA ops;
REVOKE ALL ON SCHEMA iam, ops FROM PUBLIC;
GRANT USAGE ON SCHEMA iam, ops TO oa_runtime;

-- This GUC is NOT a trusted input by itself. Set it transaction-locally, using a
-- bound UUID from the server's trusted issuer→tenant mapping, never from HTTP.
CREATE FUNCTION iam.current_tenant() RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog
AS $$ SELECT NULLIF(current_setting('oa.tenant_id', true), '')::uuid $$;
REVOKE ALL ON FUNCTION iam.current_tenant() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam.current_tenant() TO oa_runtime;

CREATE TABLE iam.tenant (
    id uuid PRIMARY KEY,
    code varchar(64) NOT NULL UNIQUE,
    name varchar(200) NOT NULL,
    state varchar(32) NOT NULL CHECK (state IN ('ACTIVE', 'SUSPENDED')),
    effective_from timestamptz NOT NULL,
    effective_to timestamptz,
    authz_epoch bigint NOT NULL DEFAULT 0 CHECK (authz_epoch >= 0),
    CHECK (effective_to IS NULL OR effective_from < effective_to)
);

CREATE TABLE iam.company (
    tenant_id uuid NOT NULL REFERENCES iam.tenant(id),
    id uuid NOT NULL,
    parent_id uuid,
    code varchar(64) NOT NULL,
    name varchar(200) NOT NULL,
    state varchar(32) NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL,
    row_version bigint NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by uuid NOT NULL,
    updated_actor_type varchar(32) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, code),
    FOREIGN KEY (tenant_id, parent_id) REFERENCES iam.company (tenant_id, id),
    CHECK (parent_id IS DISTINCT FROM id)
);
CREATE INDEX company_parent_idx ON iam.company (tenant_id, parent_id);

CREATE TABLE iam.department (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    company_id uuid NOT NULL,
    parent_id uuid,
    code varchar(64) NOT NULL,
    name varchar(200) NOT NULL,
    state varchar(32) NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL,
    row_version bigint NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by uuid NOT NULL,
    updated_actor_type varchar(32) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, company_id, id),
    UNIQUE (tenant_id, company_id, code),
    FOREIGN KEY (tenant_id, company_id) REFERENCES iam.company (tenant_id, id),
    FOREIGN KEY (tenant_id, company_id, parent_id) REFERENCES iam.department (tenant_id, company_id, id),
    CHECK (parent_id IS DISTINCT FROM id)
);
CREATE INDEX department_parent_idx ON iam.department (tenant_id, company_id, parent_id);

CREATE TABLE iam.person (
    tenant_id uuid NOT NULL REFERENCES iam.tenant(id),
    id uuid NOT NULL,
    person_no varchar(64) NOT NULL,
    name varchar(100) NOT NULL,
    state varchar(32) NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL,
    row_version bigint NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by uuid NOT NULL,
    updated_actor_type varchar(32) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, person_no)
);

CREATE TABLE iam.account (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    person_id uuid NOT NULL,
    issuer varchar(255) NOT NULL,
    subject varchar(255) NOT NULL,
    state varchar(32) NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED')),
    authz_epoch bigint NOT NULL DEFAULT 0 CHECK (authz_epoch >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL,
    row_version bigint NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by uuid NOT NULL,
    updated_actor_type varchar(32) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, issuer, subject),
    FOREIGN KEY (tenant_id, person_id) REFERENCES iam.person (tenant_id, id)
);
-- No multi-account exception workflow in this slice.
CREATE UNIQUE INDEX account_one_active_idx ON iam.account (tenant_id, person_id) WHERE state = 'ACTIVE';

CREATE TABLE iam.position (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    company_id uuid NOT NULL,
    code varchar(64) NOT NULL,
    name varchar(100) NOT NULL,
    state varchar(32) NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL,
    row_version bigint NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by uuid NOT NULL,
    updated_actor_type varchar(32) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, company_id, id),
    UNIQUE (tenant_id, company_id, code),
    FOREIGN KEY (tenant_id, company_id) REFERENCES iam.company (tenant_id, id)
);

CREATE TABLE iam.appointment (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    person_id uuid NOT NULL,
    company_id uuid NOT NULL,
    department_id uuid NOT NULL,
    position_id uuid NOT NULL,
    primary_flag boolean NOT NULL,
    valid_from timestamptz NOT NULL,
    valid_to timestamptz,
    state varchar(32) NOT NULL CHECK (state IN ('ACTIVE', 'ENDED')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL,
    row_version bigint NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by uuid NOT NULL,
    updated_actor_type varchar(32) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, person_id) REFERENCES iam.person (tenant_id, id),
    FOREIGN KEY (tenant_id, company_id, department_id) REFERENCES iam.department (tenant_id, company_id, id),
    FOREIGN KEY (tenant_id, company_id, position_id) REFERENCES iam.position (tenant_id, company_id, id),
    CHECK (valid_to IS NULL OR valid_from < valid_to)
);
CREATE INDEX appointment_person_idx ON iam.appointment (tenant_id, person_id, company_id, state, valid_from, valid_to);

ALTER TABLE iam.tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON iam.tenant USING (id = iam.current_tenant()) WITH CHECK (id = iam.current_tenant());
DO $$
DECLARE rel regclass;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.company','iam.department','iam.person','iam.account','iam.position','iam.appointment']::regclass[] LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', rel);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', rel);
        EXECUTE format('CREATE POLICY tenant_isolation ON %s USING (tenant_id = iam.current_tenant()) WITH CHECK (tenant_id = iam.current_tenant())', rel);
    END LOOP;
END $$;

-- Read-only initial runtime surface. Add narrowly scoped write privileges only
-- with reviewed commands, lock order, hierarchy/primary-appointment invariants,
-- compare-and-set, transactional audit, and (where applicable) TX-01 outbox.
GRANT SELECT ON iam.tenant, iam.company, iam.department, iam.person, iam.account, iam.position, iam.appointment TO oa_runtime;
COMMIT;
