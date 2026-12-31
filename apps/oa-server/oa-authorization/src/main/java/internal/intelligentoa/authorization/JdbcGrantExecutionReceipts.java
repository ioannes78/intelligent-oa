package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantExecution.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.Action;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.UUID;
import java.util.regex.Pattern;

/** Owner-only V010 adapter. Only GrantExecution may authorize replay; these rows are not permissions. */
final class JdbcGrantExecutionReceipts implements GrantExecution.Receipts {
    private static final Pattern KEY = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

    @Override public Receipt read(Connection c, ReceiptKey key) throws SQLException {
        check(c, key);
        // No live join: the historical effect remains exact after any later revocation.
        try (var s = c.prepareStatement("""
                select tenant_id, account_id, appointment_id, command_key, request_id, grant_id, action_code,
                       approval_id, expected_grant_version, reason_ref, execution_id, result_version, result_state
                  from ops.grant_execution_receipt
                 where tenant_id = iam.current_tenant() and tenant_id = ?
                   and account_id = ? and appointment_id = ? and command_key = ? limit 2
                """)) {
            s.setObject(1, key.tenant());
            s.setObject(2, key.account());
            s.setObject(3, key.appointment());
            s.setString(4, key.key());
            try (var r = s.executeQuery()) {
                if (!r.next()) return null;
                if (!key.tenant().equals(uuid(r, "tenant_id")) || !key.account().equals(uuid(r, "account_id"))
                        || !key.appointment().equals(uuid(r, "appointment_id")) || !key.key().equals(r.getString("command_key"))) {
                    throw invalid();
                }
                var action = switch (r.getString("action_code")) {
                    case "grant.activate" -> Action.ACTIVATE;
                    case "grant.revoke" -> Action.REVOKE;
                    case null, default -> throw invalid();
                };
                var state = switch (r.getString("result_state")) {
                    case "ACTIVE" -> State.ACTIVE;
                    case "REVOKED" -> State.REVOKED;
                    case null, default -> throw invalid();
                };
                var grant = uuid(r, "grant_id");
                var version = r.getObject("result_version", Long.class);
                if (version == null) throw invalid();
                var receipt = new Receipt(new Command(uuid(r, "request_id"), grant, action, uuid(r, "approval_id"),
                        r.getObject("expected_grant_version", Long.class), uuid(r, "reason_ref")),
                        new Effect(grant, version, state, uuid(r, "execution_id")));
                if (r.next()) throw invalid();
                check(receipt);
                return receipt;
            }
        }
    }

    @Override public int save(Connection c, ReceiptKey key, Receipt receipt) throws SQLException {
        check(c, key);
        check(receipt);
        var m = receipt.command();
        var result = receipt.effect();
        try (var s = c.prepareStatement("""
                insert into ops.grant_execution_receipt (tenant_id, account_id, appointment_id, command_key,
                       request_id, grant_id, action_code, approval_id, expected_grant_version, reason_ref,
                       execution_id, result_version, result_state)
                select ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? where iam.current_tenant() = ?
                """)) {
            s.setObject(1, key.tenant());
            s.setObject(2, key.account());
            s.setObject(3, key.appointment());
            s.setString(4, key.key());
            s.setObject(5, m.request());
            s.setObject(6, m.grant());
            s.setString(7, m.action().code());
            s.setObject(8, m.approval());
            if (m.expectedVersion() == null) s.setNull(9, Types.BIGINT);
            else s.setLong(9, m.expectedVersion());
            s.setObject(10, m.reasonRef());
            s.setObject(11, result.execution());
            s.setLong(12, result.version());
            s.setString(13, result.state().name());
            s.setObject(14, key.tenant());
            return s.executeUpdate(); // Never upsert: a collision aborts the entire candidate TX-01.
        }
    }

    private static void check(Connection c, ReceiptKey k) throws SQLException {
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED
                || k == null || !id(k.tenant()) || !id(k.account()) || !id(k.appointment())
                || k.key() == null || !KEY.matcher(k.key()).matches()) throw invalid();
    }
    private static void check(Receipt r) throws SQLException {
        if (r == null || r.command() == null || r.effect() == null) throw invalid();
        var c = r.command(); var e = r.effect();
        if (!id(c.request()) || !id(c.grant()) || !id(c.approval()) || !id(c.reasonRef()) || !id(e.execution())
                || c.approval().equals(e.execution()) || !c.grant().equals(e.grant())) throw invalid();
        if (c.action() == Action.ACTIVATE && c.expectedVersion() == null && e.version() == 0 && e.state() == State.ACTIVE) return;
        if (c.action() == Action.REVOKE && Long.valueOf(0L).equals(c.expectedVersion()) && e.version() == 1 && e.state() == State.REVOKED) return;
        throw invalid();
    }
    private static boolean id(UUID u) { return u != null && (u.getMostSignificantBits() != 0 || u.getLeastSignificantBits() != 0); }
    private static UUID uuid(ResultSet r, String field) throws SQLException {
        var value = r.getObject(field, UUID.class);
        if (!id(value)) throw invalid();
        return value;
    }
    private static SQLException invalid() { return new SQLException("Unconfirmed grant execution receipt"); }
}
