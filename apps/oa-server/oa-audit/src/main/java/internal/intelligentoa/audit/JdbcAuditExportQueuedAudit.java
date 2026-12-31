package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;

import internal.intelligentoa.common.ApiProtocol.RequestIds;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;
import java.util.regex.Pattern;

/** Unwired owner-only TX-15 append, called after the queue INSERT on the same connection. */
final class JdbcAuditExportQueuedAudit implements ExportAudit {
    private static final Pattern TRACE = Pattern.compile("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    private static final String APPEND = "select ops.append_audit_export_queued(?::uuid, ?::uuid, ?::text)";

    @Override public int recordQueued(Connection c, Receipt effect, RequestIds ids) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED
                || effect == null || !id(effect.jobId()) || effect.command() == null || ids == null
                || !TRACE.matcher(ids.traceId()).matches() || !id(UUID.fromString(ids.traceId()))) throw invalid();
        var target = effect.command().target();
        if (target == null || target.action() != Action.EXPORT || target.context() == null
                || !id(target.context().tenant()) || !PROJECTION.equals(target.fields()) || !validCriteria(target.criteria())
                || effect.command().exportPolicyRevision() < 0) throw invalid();

        // Actor, scope and policy come from the exact V013/V014 row inside the DB. No metadata supplied by HTTP.
        try (var q = c.prepareStatement(APPEND)) {
            q.setObject(1, target.context().tenant());
            q.setObject(2, effect.jobId());
            q.setString(3, ids.traceId());
            try (var r = q.executeQuery()) {
                if (!r.next() || r.getInt(1) != 1 || r.wasNull() || r.next()) throw invalid();
                return 1;
            }
        }
    }

    private static SQLException invalid() { return new SQLException("Audit export queue append not confirmed"); }
}
