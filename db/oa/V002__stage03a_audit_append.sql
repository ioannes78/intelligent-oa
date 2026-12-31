-- Internal append-only audit stream for the 03-A identity slice; no export,
-- retention, signer, network delivery or independently stored anchor is configured.
BEGIN;

DO $$
BEGIN
    IF current_user = 'oa_runtime' OR EXISTS (
        SELECT FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
    ) OR pg_has_role('oa_runtime', current_user, 'MEMBER') THEN
        RAISE EXCEPTION 'Use the dedicated non-superuser and non-BYPASSRLS migration owner';
    END IF;
END $$;

CREATE TABLE ops.audit_record (
    tenant_id uuid NOT NULL REFERENCES iam.tenant(id),
    id uuid NOT NULL,
    actor_type varchar(32) NOT NULL CHECK (actor_type IN ('HUMAN', 'SERVICE', 'SYSTEM')),
    actor_id uuid NOT NULL,
    assignment_id uuid,
    action_code varchar(80) NOT NULL,
    resource_ref jsonb NOT NULL,
    policy_version bigint NOT NULL CHECK (policy_version >= 0),
    outcome varchar(32) NOT NULL CHECK (outcome IN ('ALLOW', 'DENY')),
    reason_code varchar(32) NOT NULL,
    trace_id varchar(64) NOT NULL,
    occurred_at timestamptz NOT NULL,
    stream_key varchar(128) NOT NULL,
    seq bigint NOT NULL CHECK (seq > 0),
    prev_hash bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
    record_hash bytea NOT NULL CHECK (octet_length(record_hash) = 32),
    created_at timestamptz NOT NULL,
    created_by uuid NOT NULL,
    created_actor_type varchar(32) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, stream_key, seq),
    FOREIGN KEY (tenant_id, assignment_id) REFERENCES iam.appointment (tenant_id, id)
);
CREATE INDEX audit_record_time_idx ON ops.audit_record (tenant_id, occurred_at, id);
ALTER TABLE ops.audit_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.audit_record FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ops.audit_record USING (tenant_id = iam.current_tenant()) WITH CHECK (tenant_id = iam.current_tenant());
REVOKE ALL ON ops.audit_record FROM PUBLIC, oa_runtime;

-- A transaction-scoped lock serializes this stream. Hash format V1 is an ordered
-- JSON array in PostgreSQL UTF-8 with UTC time rendered to six fractional digits.
-- Hash chaining without an independently trusted checkpoint does not prove an unchanged prefix.
CREATE FUNCTION ops.append_identity_audit(
    p_id uuid, p_actor_id uuid, p_assignment_id uuid, p_action text,
    p_appointment_id uuid, p_policy_version bigint, p_outcome text, p_reason text, p_trace_id text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    tenant uuid := iam.current_tenant();
    stream CONSTANT text := 'identity-v1';
    prior bytea;
    serial bigint;
    happened timestamptz;
    record_bytes bytea;
    refs jsonb;
BEGIN
    IF tenant IS NULL OR p_id IS NULL OR p_actor_id IS NULL OR p_policy_version IS NULL OR p_policy_version < 0
       OR p_action IS NULL OR p_outcome IS NULL OR p_reason IS NULL OR p_trace_id IS NULL
       OR p_action NOT IN ('profile.read', 'context.switch')
       OR p_outcome NOT IN ('ALLOW', 'DENY')
       OR (p_outcome = 'ALLOW' AND p_reason <> 'AUTHORIZED')
       OR (p_outcome = 'DENY' AND p_reason NOT IN ('ACCESS_DENIED', 'CONTEXT_INVALID', 'REPLAY_CONFLICT'))
       OR (p_outcome = 'DENY' AND p_appointment_id IS NOT NULL)
       OR (p_action = 'profile.read' AND p_appointment_id IS NOT NULL)
       OR (p_action = 'context.switch' AND p_outcome = 'ALLOW' AND p_appointment_id IS NULL)
       OR length(p_trace_id) <> 36 OR p_trace_id !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION 'Invalid identity audit metadata';
    END IF;
    IF NOT EXISTS (SELECT FROM iam.account a WHERE a.tenant_id = tenant AND a.id = p_actor_id)
       OR (p_appointment_id IS NOT NULL AND NOT EXISTS (
           SELECT FROM iam.account a JOIN iam.appointment x ON (x.tenant_id, x.person_id) = (a.tenant_id, a.person_id)
           WHERE a.tenant_id = tenant AND a.id = p_actor_id AND x.id = p_appointment_id
       )) THEN
        RAISE EXCEPTION 'Invalid identity audit actor or appointment';
    END IF;
    -- Serialize by tenant; the key space is reserved for this audit stream.
    PERFORM pg_advisory_xact_lock(hashtextextended(tenant::text || ':' || stream, 0));
    SELECT a.seq + 1, a.record_hash INTO serial, prior
        FROM ops.audit_record a WHERE a.tenant_id = tenant AND a.stream_key = stream ORDER BY a.seq DESC LIMIT 1;
    serial := coalesce(serial, 1);
    prior := coalesce(prior, decode(repeat('00', 32), 'hex'));
    happened := clock_timestamp();
    refs := CASE WHEN p_appointment_id IS NULL THEN '{}'::jsonb
                 ELSE jsonb_build_object('appointmentId', p_appointment_id) END;
    record_bytes := convert_to(jsonb_build_array('OA-AUDIT-V1', tenant, stream, serial, encode(prior, 'hex'),
        p_id, p_actor_id, p_assignment_id, 'HUMAN', p_action, refs, p_policy_version, p_outcome, p_reason, p_trace_id,
        to_char(happened AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text, 'UTF8');
    INSERT INTO ops.audit_record (tenant_id, id, actor_type, actor_id, assignment_id, action_code, resource_ref,
                                  policy_version, outcome, reason_code, trace_id, occurred_at, stream_key, seq,
                                  prev_hash, record_hash, created_at, created_by, created_actor_type)
    VALUES (tenant, p_id, 'HUMAN', p_actor_id, p_assignment_id, p_action, refs, p_policy_version, p_outcome, p_reason,
            p_trace_id, happened, stream, serial, prior, sha256(record_bytes), happened, p_actor_id, 'HUMAN');
END $$;
REVOKE ALL ON FUNCTION ops.append_identity_audit(uuid, uuid, uuid, text, uuid, bigint, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops.append_identity_audit(uuid, uuid, uuid, text, uuid, bigint, text, text, text) TO oa_runtime;
COMMIT;
