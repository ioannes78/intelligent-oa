-- Isolated PostgreSQL fixture only; the issuer is intentionally non-routable.
-- No Keycloak accounts, passwords, credentials, or real personnel.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_catalog.set_config('oa.tenant_id', '11111111-0000-4000-8000-000000000001', true);
INSERT INTO iam.tenant (id, code, name, state, effective_from)
VALUES (iam.current_tenant(), 'SYN-T1', 'Synthetic tenant one', 'ACTIVE', '2020-01-01T00:00:00Z');
INSERT INTO iam.company (tenant_id, id, parent_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000010', NULL,
     'SYN-ROOT', 'Synthetic company A', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000011', '11111111-0000-4000-8000-000000000010',
     'SYN-CHILD', 'Synthetic company B', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.department (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000020', '11111111-0000-4000-8000-000000000010',
     'SYN-OPS', 'Synthetic department A', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000021', '11111111-0000-4000-8000-000000000011',
     'SYN-OPS', 'Synthetic department B', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.position (tenant_id, id, company_id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000030', '11111111-0000-4000-8000-000000000010',
     'SYN-POS', 'Synthetic position A', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000031', '11111111-0000-4000-8000-000000000011',
     'SYN-POS', 'Synthetic position B', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.person (tenant_id, id, person_no, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '11111111-0000-4000-8000-000000000040',
     'SYN-001', 'Synthetic person one', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.account (tenant_id, id, person_id, issuer, subject, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '11111111-0000-4000-8000-000000000050', '11111111-0000-4000-8000-000000000040',
     'https://fixture.invalid/realms/syn-one', 'synthetic-one', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
INSERT INTO iam.appointment (tenant_id, id, person_id, company_id, department_id, position_id, primary_flag,
                             valid_from, valid_to, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000060', '11111111-0000-4000-8000-000000000040',
     '11111111-0000-4000-8000-000000000010', '11111111-0000-4000-8000-000000000020', '11111111-0000-4000-8000-000000000030',
     true, '2020-01-01T00:00:00Z', NULL, 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000061', '11111111-0000-4000-8000-000000000040',
     '11111111-0000-4000-8000-000000000011', '11111111-0000-4000-8000-000000000021', '11111111-0000-4000-8000-000000000031',
     false, '2020-01-01T00:00:00Z', NULL, 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE'),
    (iam.current_tenant(), '11111111-0000-4000-8000-000000000062', '11111111-0000-4000-8000-000000000040',
     '11111111-0000-4000-8000-000000000011', '11111111-0000-4000-8000-000000000021', '11111111-0000-4000-8000-000000000031',
     false, '2020-01-01T00:00:00Z', '2021-01-01T00:00:00Z', 'ENDED', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');

SELECT pg_catalog.set_config('oa.tenant_id', '22222222-0000-4000-8000-000000000002', true);
INSERT INTO iam.tenant (id, code, name, state, effective_from)
VALUES (iam.current_tenant(), 'SYN-T2', 'Synthetic tenant two', 'ACTIVE', '2020-01-01T00:00:00Z');
INSERT INTO iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
VALUES (iam.current_tenant(), '22222222-0000-4000-8000-000000000010',
     'SYN-ROOT', 'Synthetic company C', 'ACTIVE', iam.current_tenant(), 'FIXTURE', iam.current_tenant(), 'FIXTURE');
COMMIT;
