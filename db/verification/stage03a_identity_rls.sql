-- psql, run as oa_runtime against an isolated, migrated database, after the
-- separate fixture was loaded by the authorized fixture operator. No service provisioning.
\set ON_ERROR_STOP on
DO $$
BEGIN
    IF current_user <> 'oa_runtime' THEN
        RAISE EXCEPTION 'This verifier must run directly as oa_runtime';
    END IF;
    IF EXISTS (SELECT FROM iam.tenant) OR EXISTS (SELECT FROM iam.company) THEN
        RAISE EXCEPTION 'Tenant data is visible without a bound context';
    END IF;
    IF has_table_privilege(current_user, 'iam.company', 'UPDATE') OR
       has_table_privilege(current_user, 'iam.account', 'INSERT') OR
       has_table_privilege(current_user, 'iam.appointment', 'DELETE') THEN
        RAISE EXCEPTION 'Runtime unexpectedly has write privileges';
    END IF;
END $$;

BEGIN;
SELECT pg_catalog.set_config('oa.tenant_id', '11111111-0000-4000-8000-000000000001', true);
DO $$
BEGIN
    IF (SELECT count(*) FROM iam.company WHERE code IN ('SYN-ROOT', 'SYN-CHILD')) <> 2 THEN
        RAISE EXCEPTION 'Expected both same-tenant synthetic companies';
    END IF;
    IF EXISTS (SELECT FROM iam.tenant WHERE id = '22222222-0000-4000-8000-000000000002') OR
       EXISTS (SELECT FROM iam.company WHERE id = '22222222-0000-4000-8000-000000000010') THEN
        RAISE EXCEPTION 'Unexpected cross-tenant visibility';
    END IF;
END $$;
COMMIT;

-- Same physical connection, now without context, then with another tenant.
DO $$
BEGIN
    IF iam.current_tenant() IS NOT NULL OR EXISTS (SELECT FROM iam.company) THEN
        RAISE EXCEPTION 'Commit retained tenant context';
    END IF;
END $$;
BEGIN;
SELECT pg_catalog.set_config('oa.tenant_id', '22222222-0000-4000-8000-000000000002', true);
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM iam.company WHERE id = '22222222-0000-4000-8000-000000000010') OR
       EXISTS (SELECT FROM iam.company WHERE id = '11111111-0000-4000-8000-000000000010') THEN
        RAISE EXCEPTION 'Incorrect visibility after changing tenant';
    END IF;
END $$;
ROLLBACK;
DO $$
BEGIN
    IF iam.current_tenant() IS NOT NULL OR EXISTS (SELECT FROM iam.company) THEN
        RAISE EXCEPTION 'Rollback retained tenant context';
    END IF;
END $$;
