-- PM-04/05 integrity only. Apply as the dedicated V001 owner in an authorized
-- OA database. This migration does not admit organization or appointment writes
-- from oa_runtime and supplies no business authorization, audit or outbox path.
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;

DO $$
DECLARE rel regclass;
BEGIN
    IF current_user <> session_user OR current_user = 'oa_runtime' OR EXISTS (
        SELECT FROM pg_roles AS r
        WHERE pg_has_role(r.oid, 'MEMBER') AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'V005 requires a direct, non-superuser, non-BYPASSRLS owner connection';
    END IF;
    FOREACH rel IN ARRAY ARRAY['iam.tenant','iam.company','iam.department','iam.appointment']::regclass[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_class WHERE oid = rel AND relowner = current_user::regrole
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'V005 requires ownership and existing FORCE RLS on %', rel;
        END IF;
    END LOOP;
END $$;

-- No write may race the preflight or the installation of the triggers. Keep
-- FORCE RLS enabled; use an owner-only SELECT policy within the locked migration
-- transaction, then remove it before any other connection can see it.
LOCK TABLE iam.tenant, iam.company, iam.department, iam.appointment IN ACCESS EXCLUSIVE MODE;
SET LOCAL row_security = on;
DO $$
DECLARE rel regclass;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.tenant','iam.company','iam.department','iam.appointment']::regclass[] LOOP
        IF EXISTS (
            SELECT FROM pg_policy WHERE polrelid = rel AND NOT polpermissive AND polcmd IN ('r', '*')
        ) THEN
            RAISE EXCEPTION 'V005 cannot guarantee an unfiltered preflight on %', rel;
        END IF;
        EXECUTE format('CREATE POLICY v005_preflight_read ON %s FOR SELECT TO CURRENT_USER USING (true)', rel);
    END LOOP;
END $$;

-- Timestamps are finite except for the explicit NULL upper bound of an open
-- appointment. ENDED is a historical interval, not a way to ignore overlap.
ALTER TABLE iam.appointment ADD CONSTRAINT appointment_valid_history CHECK (
    isfinite(valid_from) AND (valid_to IS NULL OR isfinite(valid_to))
    AND (state <> 'ENDED' OR valid_to IS NOT NULL)
);

DO $$
BEGIN
    -- Under the scoped parent FKs, every acyclic component has a root. Walking
    -- down from all roots detects even cycles disconnected from any root.
    IF EXISTS (
        WITH RECURSIVE rooted(tenant_id, id) AS (
            SELECT tenant_id, id FROM iam.company WHERE parent_id IS NULL
            UNION
            SELECT c.tenant_id, c.id FROM iam.company AS c
            JOIN rooted AS r ON (c.tenant_id, c.parent_id) = (r.tenant_id, r.id)
        )
        SELECT FROM iam.company AS c WHERE NOT EXISTS (
            SELECT FROM rooted AS r WHERE (r.tenant_id, r.id) = (c.tenant_id, c.id)
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'company_parent_acyclic',
            MESSAGE = 'Existing company tree contains a cycle or an unrooted component';
    END IF;

    IF EXISTS (
        WITH RECURSIVE rooted(tenant_id, company_id, id) AS (
            SELECT tenant_id, company_id, id FROM iam.department WHERE parent_id IS NULL
            UNION
            SELECT d.tenant_id, d.company_id, d.id FROM iam.department AS d
            JOIN rooted AS r ON (d.tenant_id, d.company_id, d.parent_id) = (r.tenant_id, r.company_id, r.id)
        )
        SELECT FROM iam.department AS d WHERE NOT EXISTS (
            SELECT FROM rooted AS r WHERE (r.tenant_id, r.company_id, r.id) = (d.tenant_id, d.company_id, d.id)
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'department_parent_acyclic',
            MESSAGE = 'Existing department tree contains a cycle or an unrooted component';
    END IF;

    IF EXISTS (SELECT FROM iam.appointment WHERE state = 'ENDED' AND valid_to > statement_timestamp()) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'appointment_end_not_future',
            MESSAGE = 'An existing ended appointment has a future end';
    END IF;

    -- Sorting by lower bound reduces a full history scan to one window pass.
    -- Strict '>' means two [from,to) intervals may touch without overlapping.
    IF EXISTS (
        SELECT FROM (
            SELECT valid_from, max(coalesce(valid_to, 'infinity'::timestamptz)) OVER (
                PARTITION BY tenant_id, person_id, company_id ORDER BY valid_from, id
                ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
            ) AS prior_end
            FROM iam.appointment WHERE primary_flag
        ) AS history
        WHERE history.prior_end > history.valid_from
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23P01', CONSTRAINT = 'appointment_primary_no_overlap',
            MESSAGE = 'Existing primary appointment windows overlap';
    END IF;
END $$;

CREATE INDEX appointment_primary_window_idx
    ON iam.appointment (tenant_id, person_id, company_id, valid_from, id) WHERE primary_flag;

-- Dedicated write fence; do not use the tenant business row or reuse a runtime
-- permission. Backfill under the same lock, and initialize with future tenants.
CREATE TABLE iam.org_write_guard (
    tenant_id uuid PRIMARY KEY REFERENCES iam.tenant (id) ON DELETE CASCADE,
    write_flip boolean NOT NULL DEFAULT false
);
REVOKE ALL ON iam.org_write_guard FROM PUBLIC, oa_runtime;
INSERT INTO iam.org_write_guard (tenant_id) SELECT id FROM iam.tenant;
ALTER TABLE iam.org_write_guard ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.org_write_guard FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_owner_isolation ON iam.org_write_guard TO CURRENT_USER
    USING (tenant_id = iam.current_tenant()) WITH CHECK (tenant_id = iam.current_tenant());

DROP POLICY v005_preflight_read ON iam.tenant;
DROP POLICY v005_preflight_read ON iam.company;
DROP POLICY v005_preflight_read ON iam.department;
DROP POLICY v005_preflight_read ON iam.appointment;

CREATE FUNCTION iam.initialize_org_write_guard() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    INSERT INTO iam.org_write_guard (tenant_id) VALUES (NEW.id);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION iam.initialize_org_write_guard() FROM PUBLIC, oa_runtime;

CREATE FUNCTION iam.fence_org_write() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION USING ERRCODE = '25000', MESSAGE = 'Organization writes require READ COMMITTED';
    END IF;
    IF NEW.tenant_id IS NULL OR NEW.tenant_id IS DISTINCT FROM iam.current_tenant() THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Organization writes require the bound tenant';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.tenant_id, NEW.id) IS DISTINCT FROM (OLD.tenant_id, OLD.id) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'org_identity_immutable',
                MESSAGE = 'Organization and appointment identities cannot change';
        END IF;
        IF TG_RELID = 'iam.department'::regclass THEN
            IF NEW.company_id IS DISTINCT FROM OLD.company_id THEN
                RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'department_company_immutable',
                    MESSAGE = 'A department cannot be reassigned to another company';
            END IF;
        ELSIF TG_RELID = 'iam.appointment'::regclass THEN
            IF (NEW.person_id, NEW.company_id, NEW.department_id, NEW.position_id, NEW.primary_flag, NEW.valid_from)
                IS DISTINCT FROM
               (OLD.person_id, OLD.company_id, OLD.department_id, OLD.position_id, OLD.primary_flag, OLD.valid_from) THEN
                RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'appointment_history_immutable',
                    MESSAGE = 'An appointment cannot be reattributed or rewritten';
            END IF;
            IF (NEW.state, NEW.valid_to) IS DISTINCT FROM (OLD.state, OLD.valid_to) AND NOT (
                OLD.state = 'ACTIVE' AND NEW.state = 'ENDED' AND NEW.valid_to IS NOT NULL
                AND (OLD.valid_to IS NULL OR NEW.valid_to <= OLD.valid_to)
            ) THEN
                RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'appointment_end_transition',
                    MESSAGE = 'Only permanent closure without extending validity is supported';
            END IF;
        END IF;
    END IF;

    -- The isolated owner can import bounded historical ENDED rows. There is
    -- no runtime grant to import them. Closing an active row takes effect at
    -- once, so neither path can claim a future end under the ENDED state.
    IF TG_RELID = 'iam.appointment'::regclass THEN
        IF NEW.state = 'ENDED' AND NEW.valid_to > statement_timestamp() THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'appointment_end_not_future',
                MESSAGE = 'An ended appointment cannot have a future end';
        END IF;
    END IF;

    -- Before every relevant row mutation acquire the one tenant fence, then
    -- actually update it. NOWAIT prevents waiting on another tenant's fence in
    -- an opposite order (including transactions switching tenant context). SQL
    -- may still contend/deadlock on ordinary target/FK locks; it must abort, not
    -- skip checks. Retry an entire transaction on contention, not one write.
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
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION iam.fence_org_write() FROM PUBLIC, oa_runtime;

CREATE FUNCTION iam.check_org_invariants() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    -- AFTER ROW timing sees the statement's final graph, including rows later
    -- in VALUES/UPDATE, not just rows visited before the current row. Each
    -- VOLATILE PL/pgSQL query gets a fresh READ COMMITTED snapshot after the
    -- BEFORE trigger has fenced the tenant, rather than the outer DML snapshot.
    IF NEW.tenant_id IS DISTINCT FROM iam.current_tenant() THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Organization tenant context changed during the write';
    END IF;
    IF TG_RELID = 'iam.company'::regclass THEN
        IF EXISTS (
            WITH RECURSIVE ancestors(id) AS (
                SELECT NEW.parent_id WHERE NEW.parent_id IS NOT NULL
                UNION
                SELECT c.parent_id FROM iam.company AS c JOIN ancestors AS a ON c.id = a.id
                WHERE c.tenant_id = NEW.tenant_id AND c.parent_id IS NOT NULL
            )
            SELECT FROM ancestors WHERE id = NEW.id
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'company_parent_acyclic',
                MESSAGE = 'Company reparenting creates a cycle';
        END IF;
    ELSIF TG_RELID = 'iam.department'::regclass THEN
        IF EXISTS (
            WITH RECURSIVE ancestors(id) AS (
                SELECT NEW.parent_id WHERE NEW.parent_id IS NOT NULL
                UNION
                SELECT d.parent_id FROM iam.department AS d JOIN ancestors AS a ON d.id = a.id
                WHERE d.tenant_id = NEW.tenant_id AND d.company_id = NEW.company_id AND d.parent_id IS NOT NULL
            )
            SELECT FROM ancestors WHERE id = NEW.id
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'department_parent_acyclic',
                MESSAGE = 'Department reparenting creates a cycle';
        END IF;
    ELSIF TG_RELID = 'iam.appointment'::regclass THEN
        IF NEW.primary_flag AND EXISTS (
            SELECT FROM iam.appointment AS a
            WHERE (a.tenant_id, a.person_id, a.company_id) = (NEW.tenant_id, NEW.person_id, NEW.company_id)
              AND a.id <> NEW.id AND a.primary_flag
              AND (NEW.valid_to IS NULL OR a.valid_from < NEW.valid_to)
              AND tstzrange(a.valid_from, a.valid_to, '[)') && tstzrange(NEW.valid_from, NEW.valid_to, '[)')
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23P01', CONSTRAINT = 'appointment_primary_no_overlap',
                MESSAGE = 'Primary appointment windows overlap in this person and company';
        END IF;
    ELSE
        RAISE EXCEPTION 'Organization invariant trigger is attached to an unexpected table';
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION iam.check_org_invariants() FROM PUBLIC, oa_runtime;

CREATE FUNCTION iam.protect_org_history() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'org_history_preserved',
        MESSAGE = 'Organization or appointment history cannot be deleted or truncated';
END $$;
REVOKE ALL ON FUNCTION iam.protect_org_history() FROM PUBLIC, oa_runtime;

CREATE TRIGGER tenant_initialize_org_write_guard AFTER INSERT ON iam.tenant
    FOR EACH ROW EXECUTE FUNCTION iam.initialize_org_write_guard();
DO $$
DECLARE rel regclass;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.company','iam.department','iam.appointment']::regclass[] LOOP
        EXECUTE format('CREATE TRIGGER org_write_fence BEFORE INSERT OR UPDATE ON %s
                        FOR EACH ROW EXECUTE FUNCTION iam.fence_org_write()', rel);
        EXECUTE format('CREATE TRIGGER org_invariants AFTER INSERT OR UPDATE ON %s
                        FOR EACH ROW EXECUTE FUNCTION iam.check_org_invariants()', rel);
        EXECUTE format('CREATE TRIGGER org_protect_history BEFORE DELETE OR TRUNCATE ON %s
                        FOR EACH STATEMENT EXECUTE FUNCTION iam.protect_org_history()', rel);
    END LOOP;
END $$;
COMMIT;
