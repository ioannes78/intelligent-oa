package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.id;
import static internal.intelligentoa.audit.AuditAccess.timestamp;
import static internal.intelligentoa.audit.AuditExportExecution.VerifiedWorker;
import static internal.intelligentoa.audit.JdbcAuditExportAttempts.*;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

/** Owner-only V016 adapter. No INSERT, attempt issuance, or authority fallback. */
final class JdbcAuditExportAttemptStore implements Leases, AuditExportExecution.Consumption {
    private static final String READ = """
            select tenant_id, job_id, attempt_id, service_id, authentication_revision,
                   state, available_from, available_until
              from ops.audit_export_attempt
             where tenant_id = iam.current_tenant() and tenant_id = ?::uuid and job_id = ?::uuid
               and attempt_id = ?::uuid and state = 'AVAILABLE'
             for update nowait
            """;
    private static final String CONSUME = """
            select ops.consume_audit_export_attempt(?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::timestamptz)
            """;

    @Override public Lease readLocked(Connection c, UUID tenant, UUID job, UUID attempt) throws SQLException {
        check(c, tenant, job, attempt);
        try (var q = c.prepareStatement(READ)) {
            q.setObject(1, tenant); q.setObject(2, job); q.setObject(3, attempt);
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                if (!tenant.equals(uuid(r, "tenant_id")) || !job.equals(uuid(r, "job_id"))
                        || !attempt.equals(uuid(r, "attempt_id")) || !"AVAILABLE".equals(r.getString("state"))) throw invalid();
                var worker = new VerifiedWorker(tenant, uuid(r, "service_id"), uuid(r, "authentication_revision"));
                var from = instant(r, "available_from"); var until = instant(r, "available_until");
                if (!from.isBefore(until) || java.time.Duration.between(from, until).compareTo(java.time.Duration.ofSeconds(300)) > 0
                        || r.next()) throw invalid();
                return new Lease(worker, job, attempt, State.AVAILABLE, from, until);
            }
        }
    }

    @Override public int consume(Connection c, VerifiedWorker worker, UUID job, UUID attempt, Instant deadline) throws SQLException {
        if (worker == null || !id(worker.service()) || !id(worker.authenticationRevision()) || !timestamp(deadline)) throw invalid();
        check(c, worker.tenant(), job, attempt);
        try (var q = c.prepareStatement(CONSUME)) {
            q.setObject(1, worker.tenant()); q.setObject(2, job); q.setObject(3, attempt);
            q.setObject(4, worker.service()); q.setObject(5, worker.authenticationRevision());
            q.setObject(6, deadline.atOffset(ZoneOffset.UTC));
            try (var r = q.executeQuery()) {
                if (!r.next()) throw invalid();
                int changed = r.getInt(1);
                if (r.wasNull() || (changed != 0 && changed != 1) || r.next()) throw invalid();
                return changed;
            }
        }
    }

    private static void check(Connection c, UUID tenant, UUID job, UUID attempt) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED
                || !id(tenant) || !id(job) || !id(attempt)) throw invalid();
    }
    private static UUID uuid(ResultSet r, String col) throws SQLException {
        var value = r.getObject(col, UUID.class);
        if (!id(value)) throw invalid();
        return value;
    }
    private static Instant instant(ResultSet r, String col) throws SQLException {
        var v = r.getObject(col, OffsetDateTime.class);
        if (v == null || !timestamp(v.toInstant())) throw invalid();
        return v.toInstant();
    }
    private static SQLException invalid() { return new SQLException("Unconfirmed audit export attempt"); }
}
