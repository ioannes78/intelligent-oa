package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantExecution.Change;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/** V011 critical audit candidate. Passes references only, not caller-supplied action, reason or resource text. */
final class JdbcGrantExecutionAudit implements GrantExecution.CriticalAudit {
    @Override public int append(Connection c, Change change, UUID traceId) throws SQLException {
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED
                || change == null || change.actor() == null || change.execution() == null || !id(traceId)
                || !id(change.actor().tenant()) || !change.actor().tenant().equals(change.execution().tenant())
                || !id(change.actor().account()) || !id(change.actor().appointment()) || !id(change.execution().id())
                || change.previousEpoch() < 0 || change.nextEpoch() <= 0 || change.nextEpoch() - 1 != change.previousEpoch()) {
            throw invalid();
        }
        try (var s = c.prepareStatement("select ops.append_grant_execution_audit(?, ?, ?, ?, ?, ?)")) {
            s.setObject(1, change.actor().tenant());
            s.setObject(2, change.execution().id());
            s.setObject(3, change.actor().account());
            s.setObject(4, change.actor().appointment());
            s.setLong(5, change.nextEpoch());
            s.setString(6, traceId.toString());
            try (var r = s.executeQuery()) {
                if (!r.next() || r.getInt(1) != 1 || r.wasNull() || r.next()) throw invalid();
                return 1;
            }
        }
    }
    private static boolean id(UUID u) { return u != null && (u.getMostSignificantBits() != 0 || u.getLeastSignificantBits() != 0); }
    private static SQLException invalid() { return new SQLException("Grant execution audit append not confirmed"); }
}
