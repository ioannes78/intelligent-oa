-- DEL-10/DEL-13: PM-01 S0 only. No initial authority and no runtime provisioning.
BEGIN;
SET LOCAL search_path = pg_catalog;

CREATE TABLE iam.role (
    tenant_id uuid NOT NULL REFERENCES iam.tenant (id),
    id uuid NOT NULL,
    code varchar(64) COLLATE pg_catalog."C" NOT NULL,
    template_code varchar(32) COLLATE pg_catalog."C" NOT NULL,
    state varchar(32) COLLATE pg_catalog."C" NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED')),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, code),
    CONSTRAINT role_pm01_human_template CHECK (template_code IN (
        'R01', 'R02', 'R03', 'R04', 'R05', 'R06', 'R07', 'R08', 'R09', 'R10',
        'R11', 'R12', 'R13', 'R14', 'R15', 'R16', 'R17', 'R18', 'R19'
    ))
);

-- A grant pins a release, never a mutable current/latest role pointer.
CREATE TABLE iam.role_version (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    role_id uuid NOT NULL,
    version_no integer NOT NULL CHECK (version_no > 0),
    actions jsonb NOT NULL,
    release_state varchar(32) COLLATE pg_catalog."C" NOT NULL CHECK (release_state = 'PUBLISHED'),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, role_id, version_no),
    FOREIGN KEY (tenant_id, role_id) REFERENCES iam.role (tenant_id, id),
    CONSTRAINT role_version_pm01_single_action CHECK (actions IN ('["profile.read"]'::jsonb, '["context.switch"]'::jsonb))
);

CREATE TABLE iam.scope_rule (
    tenant_id uuid NOT NULL REFERENCES iam.tenant (id),
    id uuid NOT NULL,
    scope_kind varchar(32) COLLATE pg_catalog."C" NOT NULL CHECK (scope_kind = 'S0'),
    condition_ast jsonb NOT NULL CHECK (condition_ast = '{}'::jsonb),
    state varchar(32) COLLATE pg_catalog."C" NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED')),
    PRIMARY KEY (tenant_id, id)
);

-- The appointment determines the grant's company; there is no company-wide,
-- account-wide, delegated or service grant. PM-01 has no extra purpose/condition.
CREATE TABLE iam.role_grant (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    principal_kind varchar(32) COLLATE pg_catalog."C" NOT NULL CHECK (principal_kind = 'HUMAN'),
    principal_id uuid NOT NULL,
    role_version_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    purpose varchar(32) COLLATE pg_catalog."C" NOT NULL CHECK (purpose = 'PM-01'),
    approved_by uuid NOT NULL,
    valid_from timestamptz NOT NULL,
    valid_to timestamptz,
    revoked_at timestamptz,
    state varchar(32) COLLATE pg_catalog."C" NOT NULL CHECK (state IN ('ACTIVE', 'REVOKED')),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, principal_id) REFERENCES iam.appointment (tenant_id, id),
    FOREIGN KEY (tenant_id, approved_by) REFERENCES iam.account (tenant_id, id),
    FOREIGN KEY (tenant_id, role_version_id) REFERENCES iam.role_version (tenant_id, id),
    FOREIGN KEY (tenant_id, scope_id) REFERENCES iam.scope_rule (tenant_id, id),
    CHECK (valid_to IS NULL OR valid_from < valid_to),
    CHECK ((state = 'REVOKED') = (revoked_at IS NOT NULL))
);
CREATE INDEX role_grant_pm01_eligible_idx ON iam.role_grant (tenant_id, principal_id, valid_from)
    WHERE state = 'ACTIVE' AND revoked_at IS NULL;

-- Both actions are evaluated per eligible appointment. An account deny applies
-- to all of that account's own appointments; an appointment deny to exactly one.
CREATE TABLE iam.deny_policy (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    subject_appointment_id uuid,
    subject_account_id uuid,
    action_code varchar(80) COLLATE pg_catalog."C" NOT NULL CHECK (action_code IN ('profile.read', 'context.switch')),
    scope_id uuid NOT NULL,
    valid_from timestamptz NOT NULL,
    valid_to timestamptz,
    state varchar(32) COLLATE pg_catalog."C" NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED')),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, subject_appointment_id) REFERENCES iam.appointment (tenant_id, id),
    FOREIGN KEY (tenant_id, subject_account_id) REFERENCES iam.account (tenant_id, id),
    FOREIGN KEY (tenant_id, scope_id) REFERENCES iam.scope_rule (tenant_id, id),
    CHECK ((subject_appointment_id IS NOT NULL) <> (subject_account_id IS NOT NULL)),
    CHECK (valid_to IS NULL OR valid_from < valid_to)
);
CREATE INDEX deny_policy_pm01_appointment_idx ON iam.deny_policy (tenant_id, subject_appointment_id, action_code, valid_from)
    WHERE state = 'ACTIVE' AND subject_appointment_id IS NOT NULL;
CREATE INDEX deny_policy_pm01_account_idx ON iam.deny_policy (tenant_id, subject_account_id, action_code, valid_from)
    WHERE state = 'ACTIVE' AND subject_account_id IS NOT NULL;

DO $$
DECLARE rel regclass;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.role','iam.role_version','iam.scope_rule','iam.role_grant','iam.deny_policy']::regclass[] LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', rel);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', rel);
        IF rel = 'iam.role_version'::regclass THEN
            -- Published releases allow tenant-bound inserts and reads, never normal update/delete.
            EXECUTE format('CREATE POLICY tenant_read ON %s FOR SELECT USING (tenant_id = iam.current_tenant())', rel);
            EXECUTE format('CREATE POLICY tenant_insert ON %s FOR INSERT WITH CHECK (tenant_id = iam.current_tenant())', rel);
        ELSE
            EXECUTE format('CREATE POLICY tenant_isolation ON %s USING (tenant_id = iam.current_tenant()) WITH CHECK (tenant_id = iam.current_tenant())', rel);
        END IF;
    END LOOP;
END $$;

REVOKE ALL ON iam.role, iam.role_version, iam.scope_rule, iam.role_grant, iam.deny_policy FROM PUBLIC, oa_runtime;
GRANT SELECT (tenant_id, id, template_code, state) ON iam.role TO oa_runtime;
GRANT SELECT (tenant_id, id, role_id, actions, release_state) ON iam.role_version TO oa_runtime;
GRANT SELECT (tenant_id, id, scope_kind, condition_ast, state) ON iam.scope_rule TO oa_runtime;
GRANT SELECT (tenant_id, principal_kind, principal_id, role_version_id, scope_id, purpose, approved_by,
              valid_from, valid_to, revoked_at, state) ON iam.role_grant TO oa_runtime;
GRANT SELECT (tenant_id, subject_appointment_id, subject_account_id, action_code, scope_id, valid_from, valid_to, state)
    ON iam.deny_policy TO oa_runtime;

-- Inputs come from the trusted human identity adapter, not from HTTP fields.
-- This independently rechecks identity/epochs and uses one statement snapshot/time.
CREATE FUNCTION iam.pm01_allowed_appointments(
    p_tenant uuid, p_account uuid, p_person uuid, p_account_epoch bigint, p_tenant_epoch bigint, p_action text
) RETURNS TABLE (appointment_id uuid)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog
AS $$
    WITH request_time AS (SELECT pg_catalog.statement_timestamp() AS at)
    SELECT ap.id
    FROM iam.account AS a
    JOIN iam.tenant AS t ON t.id = a.tenant_id
    JOIN iam.person AS p ON (p.tenant_id, p.id) = (a.tenant_id, a.person_id)
    JOIN iam.appointment AS ap ON (ap.tenant_id, ap.person_id) = (a.tenant_id, p.id)
    JOIN iam.company AS c ON (c.tenant_id, c.id) = (ap.tenant_id, ap.company_id)
    JOIN iam.department AS d ON (d.tenant_id, d.company_id, d.id) = (ap.tenant_id, ap.company_id, ap.department_id)
    JOIN iam.position AS pos ON (pos.tenant_id, pos.company_id, pos.id) = (ap.tenant_id, ap.company_id, ap.position_id)
    CROSS JOIN request_time AS rt
    WHERE a.tenant_id = p_tenant AND p_tenant = iam.current_tenant()
      AND a.id = p_account AND p.id = p_person
      AND a.authz_epoch = p_account_epoch AND t.authz_epoch = p_tenant_epoch
      AND p_action COLLATE pg_catalog."C" IN ('profile.read', 'context.switch')
      AND a.state = 'ACTIVE' AND p.state = 'ACTIVE' AND t.state = 'ACTIVE'
      AND t.effective_from <= rt.at AND (t.effective_to IS NULL OR rt.at < t.effective_to)
      AND ap.state = 'ACTIVE' AND c.state = 'ACTIVE' AND d.state = 'ACTIVE' AND pos.state = 'ACTIVE'
      AND ap.valid_from <= rt.at AND (ap.valid_to IS NULL OR rt.at < ap.valid_to)
      AND EXISTS (
          SELECT 1
          FROM iam.role_grant AS g
          JOIN iam.role_version AS v ON (v.tenant_id, v.id) = (g.tenant_id, g.role_version_id)
          JOIN iam.role AS r ON (r.tenant_id, r.id) = (v.tenant_id, v.role_id)
          JOIN iam.scope_rule AS s ON (s.tenant_id, s.id) = (g.tenant_id, g.scope_id)
          JOIN iam.account AS approver ON (approver.tenant_id, approver.id) = (g.tenant_id, g.approved_by)
          WHERE (g.tenant_id, g.principal_id) = (ap.tenant_id, ap.id)
            -- Identity separation is a backstop, not verification of historical approval authority.
            AND approver.person_id <> p.id
            AND g.principal_kind = 'HUMAN' AND g.purpose = 'PM-01' AND g.state = 'ACTIVE' AND g.revoked_at IS NULL
            AND g.valid_from <= rt.at AND (g.valid_to IS NULL OR rt.at < g.valid_to)
            AND r.state = 'ACTIVE' AND r.template_code IN (
                'R01', 'R02', 'R03', 'R04', 'R05', 'R06', 'R07', 'R08', 'R09', 'R10',
                'R11', 'R12', 'R13', 'R14', 'R15', 'R16', 'R17', 'R18', 'R19'
            )
            AND v.release_state = 'PUBLISHED' AND v.actions = pg_catalog.jsonb_build_array(p_action)
            AND s.state = 'ACTIVE' AND s.scope_kind = 'S0' AND s.condition_ast = '{}'::jsonb
      )
      AND NOT EXISTS (
          SELECT 1
          FROM iam.deny_policy AS deny
          JOIN iam.scope_rule AS s ON (s.tenant_id, s.id) = (deny.tenant_id, deny.scope_id)
          WHERE deny.tenant_id = ap.tenant_id
            AND (deny.subject_appointment_id = ap.id OR deny.subject_account_id = a.id)
            AND deny.action_code = p_action COLLATE pg_catalog."C" AND deny.state = 'ACTIVE'
            AND deny.valid_from <= rt.at AND (deny.valid_to IS NULL OR rt.at < deny.valid_to)
            AND s.state = 'ACTIVE' AND s.scope_kind = 'S0' AND s.condition_ast = '{}'::jsonb
      );
$$;
REVOKE ALL ON FUNCTION iam.pm01_allowed_appointments(uuid, uuid, uuid, bigint, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam.pm01_allowed_appointments(uuid, uuid, uuid, bigint, bigint, text) TO oa_runtime;
COMMIT;
