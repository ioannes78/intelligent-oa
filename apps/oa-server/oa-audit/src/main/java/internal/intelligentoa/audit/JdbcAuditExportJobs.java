package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.regex.Pattern;

/** Owner-only V013/V014 queue/receipt adapter. Only AuditAccess may authorize a request or reveal a replay. */
final class JdbcAuditExportJobs implements Exports {
    private static final Pattern KEY = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
    private static final String LOCK = """
            select pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended(
                     'oa:audit-export:v1:' || ?::uuid::text || ':' || ?::uuid::text || ':' || ?::uuid::text || ':' || ?::text,
                     0)) as locked
             where iam.current_tenant() = ?::uuid
            """;
    private static final String FIND = """
            select tenant_id, requested_account_id, requested_appointment_id, command_key, id, requested_person_id,
                   requested_session_id, company_id, context_version, account_epoch, tenant_epoch, window_from, window_to,
                   approval_ref, approval_version, approver_person_id, read_version, export_version, export_policy_revision, status
              from ops.audit_export_job
             where tenant_id = iam.current_tenant() and tenant_id = ? and requested_account_id = ?
               and requested_appointment_id = ? and command_key = ? limit 2
            """;
    private static final String INSERT = """
            insert into ops.audit_export_job (tenant_id, requested_account_id, requested_appointment_id, command_key, id,
                   requested_person_id, requested_session_id, company_id, context_version, account_epoch, tenant_epoch,
                   window_from, window_to, approval_ref, approval_version, approver_person_id, read_version, export_version,
                    export_policy_revision)
            select ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? where iam.current_tenant() = ?::uuid
            """;

    @Override public Receipt lockAndFind(Connection c, Current current, String key) throws SQLException {
        check(c, current, key);
        lock(c, current, key);
        // A separate statement has a fresh READ COMMITTED snapshot after taking the key lock.
        try (var q = c.prepareStatement(FIND)) {
            q.setObject(1, current.tenant());
            q.setObject(2, current.account());
            q.setObject(3, current.appointment());
            q.setString(4, key);
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                var found = read(r);
                var original = found.command().target().context();
                if (!current.tenant().equals(original.tenant()) || !current.account().equals(original.account())
                        || !current.appointment().equals(original.appointment()) || !key.equals(r.getString("command_key"))
                        || !"QUEUED".equals(r.getString("status")) || r.next()) throw invalid();
                return found;
            }
        }
    }

    @Override public int insertQueuedJobAndReceipt(Connection c, Current current, String key, Receipt effect) throws SQLException {
        check(c, current, key);
        if (effect == null || !id(effect.jobId()) || !valid(effect.command())
                || !current.equals(effect.command().target().context())) throw invalid();
        var command = effect.command();
        var criteria = command.target().criteria();
        // Idempotent for a lock already held in this transaction. Also guard direct adapter use.
        lock(c, current, key);
        try (var q = c.prepareStatement(INSERT)) {
            q.setObject(1, current.tenant()); q.setObject(2, current.account()); q.setObject(3, current.appointment());
            q.setString(4, key); q.setObject(5, effect.jobId()); q.setObject(6, current.person());
            q.setObject(7, current.session()); q.setObject(8, current.company());
            q.setLong(9, current.contextVersion()); q.setLong(10, current.accountEpoch()); q.setLong(11, current.tenantEpoch());
            q.setObject(12, criteria.from().atOffset(ZoneOffset.UTC)); q.setObject(13, criteria.to().atOffset(ZoneOffset.UTC));
            q.setObject(14, command.approvalRef()); q.setObject(15, command.approvalVersion());
            q.setObject(16, command.approverPerson()); q.setObject(17, command.readVersion()); q.setObject(18, command.exportVersion());
            q.setLong(19, command.exportPolicyRevision()); q.setObject(20, current.tenant());
            int count = q.executeUpdate(); // No upsert or duplicate-key recovery; callers must roll back on error.
            if (count != 1) throw invalid();
            return count;
        }
    }

    private static void lock(Connection c, Current current, String key) throws SQLException {
        try (var q = c.prepareStatement(LOCK)) {
            q.setObject(1, current.tenant()); q.setObject(2, current.account()); q.setObject(3, current.appointment());
            q.setString(4, key); q.setObject(5, current.tenant());
            try (var r = q.executeQuery()) {
                if (!r.next()) throw new SQLException("Audit export requires the bound tenant", "42501");
                boolean acquired = r.getBoolean("locked");
                if (r.wasNull() || r.next()) throw invalid();
                if (!acquired) throw new SQLException("Audit export command is busy", "55P03");
            }
        }
    }

    static Receipt read(ResultSet r) throws SQLException {
        // Do not substitute present context or rejoin live facts: that could hide a replay mismatch.
        var original = new Current(uuid(r, "tenant_id"), uuid(r, "requested_session_id"), uuid(r, "requested_account_id"),
                uuid(r, "requested_person_id"), uuid(r, "requested_appointment_id"), uuid(r, "company_id"),
                number(r, "context_version"), number(r, "account_epoch"), number(r, "tenant_epoch"));
        var criteria = new Criteria(Scope.CURRENT_COMPANY, instant(r, "window_from"), instant(r, "window_to"));
        var command = new Command(new Target(original, Action.EXPORT, criteria, PROJECTION), uuid(r, "approval_ref"),
                uuid(r, "approval_version"), uuid(r, "approver_person_id"), uuid(r, "read_version"), uuid(r, "export_version"),
                number(r, "export_policy_revision"));
        if (!valid(command)) throw invalid();
        return new Receipt(command, uuid(r, "id"));
    }

    private static boolean valid(Command cmd) {
        if (cmd == null || cmd.target() == null) return false;
        var target = cmd.target();
        return target.action() == Action.EXPORT && valid(target.context()) && validCriteria(target.criteria())
                && PROJECTION.equals(target.fields()) && id(cmd.approvalRef()) && id(cmd.approvalVersion()) && id(cmd.approverPerson())
                && !target.context().person().equals(cmd.approverPerson()) && id(cmd.readVersion()) && id(cmd.exportVersion())
                && cmd.exportPolicyRevision() >= 0;
    }

    private static boolean valid(Current current) {
        return current != null && id(current.tenant()) && id(current.account()) && id(current.appointment())
                && id(current.company()) && id(current.session()) && id(current.person()) && current.contextVersion() > 0
                && current.tenantEpoch() >= 0 && current.accountEpoch() >= 0;
    }

    private static void check(Connection c, Current current, String key) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED
                || !valid(current) || key == null || !KEY.matcher(key).matches()) throw invalid();
    }

    private static UUID uuid(ResultSet r, String col) throws SQLException {
        var value = r.getObject(col, UUID.class);
        if (!id(value)) throw invalid();
        return value;
    }
    private static long number(ResultSet r, String col) throws SQLException {
        var value = r.getObject(col, Long.class);
        if (value == null) throw invalid();
        return value;
    }
    private static Instant instant(ResultSet r, String col) throws SQLException {
        var value = r.getObject(col, OffsetDateTime.class);
        if (value == null) throw invalid();
        return value.toInstant();
    }
    private static SQLException invalid() { return new SQLException("Invalid audit export job or receipt"); }
}
