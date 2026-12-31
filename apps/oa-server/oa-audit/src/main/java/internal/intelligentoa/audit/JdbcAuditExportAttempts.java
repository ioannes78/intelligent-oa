package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static internal.intelligentoa.audit.AuditExportExecution.*;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Unwired owner-side adapter: prove queue/audit and fence the job, not grant execution. */
final class JdbcAuditExportAttempts implements Attempts {
    private static final String LOCK = """
            select pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended(
                       'oa:audit-export-execution:v1:' || ?::uuid::text || ':' || ?::uuid::text, 0)) as locked
             where iam.current_tenant() = ?::uuid
            """;
    private static final String READ = """
            select tenant_id, id, requested_account_id, requested_appointment_id, requested_person_id,
                   requested_session_id, company_id, context_version, account_epoch, tenant_epoch, window_from, window_to,
                   approval_ref, approval_version, approver_person_id, read_version, export_version, export_policy_revision
              from ops.audit_export_job
             where tenant_id = iam.current_tenant() and tenant_id = ?::uuid and id = ?::uuid and status = 'QUEUED'
               and ops.has_audit_export_queue_proof(tenant_id, id)
             limit 2
            """;
    private final Leases leases;

    JdbcAuditExportAttempts(Leases leases) { this.leases = Objects.requireNonNull(leases); }

    @Override public Attempt lock(Connection c, VerifiedWorker worker, UUID job, UUID attempt) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED
                || worker == null || !id(worker.tenant()) || !id(worker.service()) || !id(worker.authenticationRevision())
                || !id(job) || !id(attempt)) throw invalid();
        var tenant = worker.tenant();
        lockJob(c, tenant, job);
        // V015 and the queue row are evaluated by the same statement in the fresh execution transaction.
        Receipt queued;
        try (var q = c.prepareStatement(READ)) {
            q.setObject(1, tenant); q.setObject(2, job);
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                queued = JdbcAuditExportJobs.read(r);
                if (!job.equals(queued.jobId()) || !tenant.equals(queued.command().target().context().tenant()) || r.next()) {
                    throw invalid();
                }
            }
        }
        var lease = leases.readLocked(c, tenant, job, attempt);
        if (lease == null || !worker.equals(lease.worker()) || !job.equals(lease.job()) || !attempt.equals(lease.attempt())
                || lease.state() != State.AVAILABLE || lease.from() == null || lease.until() == null
                || !lease.from().isBefore(lease.until())) return null;
        return new Attempt(attempt, worker, queued, lease.from(), lease.until());
    }

    private static void lockJob(Connection c, UUID tenant, UUID job) throws SQLException {
        try (var q = c.prepareStatement(LOCK)) {
            q.setObject(1, tenant); q.setObject(2, job); q.setObject(3, tenant);
            try (var r = q.executeQuery()) {
                if (!r.next()) throw new SQLException("Audit export execution requires a tenant binding", "42501");
                boolean acquired = r.getBoolean("locked");
                if (r.wasNull() || r.next()) throw invalid();
                if (!acquired) throw new SQLException("Audit export job busy", "55P03");
            }
        }
    }

    enum State { AVAILABLE, CONSUMED, REVOKED }
    record Lease(VerifiedWorker worker, UUID job, UUID attempt, State state, Instant from, Instant until) {}

    /** Governed lease lookup must prove the current exclusive lease and hold it through final CAS; never issue or take one here. */
    interface Leases { Lease readLocked(Connection c, UUID tenant, UUID job, UUID attempt) throws SQLException; }

    private static SQLException invalid() { return new SQLException("Unconfirmed audit export execution facts"); }
}
