-- Synthetic only. Load once as the dedicated non-BYPASSRLS migration owner
-- after the identity fixture and V004. Do not load from oa_runtime.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = pg_catalog;
SELECT pg_catalog.set_config('oa.tenant_id', '11111111-0000-4000-8000-000000000001', true);

INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '11111111-0000-4000-8000-000000000041', 'SYN-001-APPROVER', 'Synthetic approver one',
        'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '11111111-0000-4000-8000-000000000051', '11111111-0000-4000-8000-000000000041',
        'https://fixture.invalid/realms/syn-one', 'synthetic-approver-one', 'ACTIVE',
        iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');

INSERT INTO iam.role (tenant_id, id, code, template_code, state) VALUES
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000070', 'SYN-SELF', 'R05', 'ACTIVE'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000071', 'SYN-OTHER', 'R06', 'ACTIVE');
INSERT INTO iam.role_version (tenant_id, id, role_id, version_no, actions, release_state) VALUES
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000080', '11111111-0000-4000-8000-000000000070', 1, '["profile.read"]', 'PUBLISHED'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000081', '11111111-0000-4000-8000-000000000070', 2, '["context.switch"]', 'PUBLISHED'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000082', '11111111-0000-4000-8000-000000000071', 1, '["context.switch"]', 'PUBLISHED');
INSERT INTO iam.scope_rule (tenant_id, id, scope_kind, condition_ast, state) VALUES
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000090', 'S0', '{}', 'ACTIVE'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000091', 'S0', '{}', 'ACTIVE');
INSERT INTO iam.role_grant (tenant_id, id, principal_kind, principal_id, role_version_id, scope_id, purpose, approved_by, valid_from, state)
SELECT iam.current_tenant(), id::uuid, 'HUMAN', appointment_id::uuid, version_id::uuid,
       '11111111-0000-4000-8000-000000000090', 'PM-01', '11111111-0000-4000-8000-000000000051',
       '2020-01-01T00:00:00Z', 'ACTIVE'
FROM (VALUES
    ('11111111-0000-4000-8000-000000000100', '11111111-0000-4000-8000-000000000060', '11111111-0000-4000-8000-000000000080'),
    ('11111111-0000-4000-8000-000000000101', '11111111-0000-4000-8000-000000000061', '11111111-0000-4000-8000-000000000080'),
    ('11111111-0000-4000-8000-000000000102', '11111111-0000-4000-8000-000000000062', '11111111-0000-4000-8000-000000000080'),
    ('11111111-0000-4000-8000-000000000103', '11111111-0000-4000-8000-000000000060', '11111111-0000-4000-8000-000000000081'),
    ('11111111-0000-4000-8000-000000000104', '11111111-0000-4000-8000-000000000061', '11111111-0000-4000-8000-000000000081'),
    ('11111111-0000-4000-8000-000000000105', '11111111-0000-4000-8000-000000000061', '11111111-0000-4000-8000-000000000082')
) AS grant_rows (id, appointment_id, version_id);
INSERT INTO iam.deny_policy (tenant_id, id, subject_appointment_id, subject_account_id, action_code, scope_id, valid_from, valid_to, state) VALUES
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000110', '11111111-0000-4000-8000-000000000061', NULL,
     'context.switch', '11111111-0000-4000-8000-000000000091', '2020-01-01T00:00:00Z', NULL, 'ACTIVE'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000111', NULL, '11111111-0000-4000-8000-000000000050',
     'profile.read', '11111111-0000-4000-8000-000000000090', '2020-01-01T00:00:00Z', '2021-01-01T00:00:00Z', 'ACTIVE');

DO $$
BEGIN
    BEGIN
        INSERT INTO iam.role (tenant_id, id, code, template_code, state)
        VALUES (iam.current_tenant(), '11111111-0000-4000-8000-000000000072', 'SYN-UNSUPPORTED', 'R20', 'ACTIVE');
        RAISE EXCEPTION 'Expected the R20 template to be rejected';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;
    BEGIN
        INSERT INTO iam.role_version (tenant_id, id, role_id, version_no, actions, release_state)
        VALUES (iam.current_tenant(), '11111111-0000-4000-8000-000000000083', '11111111-0000-4000-8000-000000000070',
                3, '["profile.read", "context.switch"]', 'PUBLISHED');
        RAISE EXCEPTION 'Expected a multi-action release to be rejected';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;
    UPDATE iam.role_version SET actions = '["context.switch"]'
    WHERE tenant_id = iam.current_tenant() AND id = '11111111-0000-4000-8000-000000000080';
    IF FOUND THEN
        RAISE EXCEPTION 'Expected the published release to be immutable';
    END IF;
END $$;

-- Tenant two: a current account deny defeats a profile grant; independently,
-- switch grant candidates are expired, revoked or self-approved. No authority crosses tenants.
SELECT pg_catalog.set_config('oa.tenant_id', '22222222-0000-4000-8000-000000000002', true);
INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '22222222-0000-4000-8000-000000000020', '22222222-0000-4000-8000-000000000010',
        'SYN-OPS', 'Synthetic department C', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '22222222-0000-4000-8000-000000000030', '22222222-0000-4000-8000-000000000010',
        'SYN-POS', 'Synthetic position C', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '22222222-0000-4000-8000-000000000040', 'SYN-002', 'Synthetic person two',
        'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '22222222-0000-4000-8000-000000000050', '22222222-0000-4000-8000-000000000040',
        'https://fixture.invalid/realms/syn-two', 'synthetic-two', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '22222222-0000-4000-8000-000000000041', 'SYN-002-APPROVER', 'Synthetic approver two',
        'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000051', '22222222-0000-4000-8000-000000000041',
     'https://fixture.invalid/realms/syn-two', 'synthetic-approver-two', 'ACTIVE',
     iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE'),
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000052', '22222222-0000-4000-8000-000000000040',
     'https://fixture.invalid/realms/syn-two', 'synthetic-two-old-account', 'DISABLED',
     iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag,
                             valid_from, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '22222222-0000-4000-8000-000000000060', '22222222-0000-4000-8000-000000000040',
        '22222222-0000-4000-8000-000000000010', '22222222-0000-4000-8000-000000000020', '22222222-0000-4000-8000-000000000030',
        true, '2020-01-01T00:00:00Z', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.role (tenant_id, id, code, template_code, state) VALUES
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000070', 'SYN-SELF', 'R05', 'ACTIVE');
INSERT INTO iam.role_version (tenant_id, id, role_id, version_no, actions, release_state) VALUES
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000080', '22222222-0000-4000-8000-000000000070', 1, '["profile.read"]', 'PUBLISHED'),
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000081', '22222222-0000-4000-8000-000000000070', 2, '["context.switch"]', 'PUBLISHED');
INSERT INTO iam.scope_rule (tenant_id, id, scope_kind, condition_ast, state) VALUES
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000090', 'S0', '{}', 'ACTIVE');
INSERT INTO iam.role_grant (tenant_id, id, principal_kind, principal_id, role_version_id, scope_id, purpose,
                            approved_by, valid_from, valid_to, revoked_at, state) VALUES
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000100', 'HUMAN', '22222222-0000-4000-8000-000000000060',
     '22222222-0000-4000-8000-000000000080', '22222222-0000-4000-8000-000000000090', 'PM-01',
     '22222222-0000-4000-8000-000000000051', '2020-01-01T00:00:00Z', NULL, NULL, 'ACTIVE'),
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000101', 'HUMAN', '22222222-0000-4000-8000-000000000060',
     '22222222-0000-4000-8000-000000000081', '22222222-0000-4000-8000-000000000090', 'PM-01',
     '22222222-0000-4000-8000-000000000051', '2020-01-01T00:00:00Z', '2021-01-01T00:00:00Z', NULL, 'ACTIVE'),
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000102', 'HUMAN', '22222222-0000-4000-8000-000000000060',
     '22222222-0000-4000-8000-000000000081', '22222222-0000-4000-8000-000000000090', 'PM-01',
     '22222222-0000-4000-8000-000000000051', '2020-01-01T00:00:00Z', NULL, '2021-01-01T00:00:00Z', 'REVOKED'),
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000103', 'HUMAN', '22222222-0000-4000-8000-000000000060',
     '22222222-0000-4000-8000-000000000081', '22222222-0000-4000-8000-000000000090', 'PM-01',
     '22222222-0000-4000-8000-000000000052', '2020-01-01T00:00:00Z', NULL, NULL, 'ACTIVE');
INSERT INTO iam.deny_policy (tenant_id, id, subject_account_id, action_code, scope_id, valid_from, state) VALUES
    (iam.current_tenant(), '22222222-0000-4000-8000-000000000110', '22222222-0000-4000-8000-000000000050',
     'profile.read', '22222222-0000-4000-8000-000000000090', '2020-01-01T00:00:00Z', 'ACTIVE');
COMMIT;
