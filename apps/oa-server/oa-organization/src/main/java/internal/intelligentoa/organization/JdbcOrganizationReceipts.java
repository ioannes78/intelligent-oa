package internal.intelligentoa.organization;

import internal.intelligentoa.organization.OrganizationCommands.Action;
import internal.intelligentoa.organization.OrganizationCommands.Effect;
import internal.intelligentoa.organization.OrganizationCommands.Receipt;
import internal.intelligentoa.organization.OrganizationCommands.ReceiptKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.UUID;

/** V006 persistence only. Expects a verified tenant transaction holding the command namespace lock.
 * Does not obtain its own connection, grant a database privilege, or attach to oa_runtime.
 */
public final class JdbcOrganizationReceipts {
    private static final String READ = """
            select action_code, input_digest, resource_id, result_version
            from ops.org_command_receipt where tenant_id = ? and account_id = ?
                and appointment_id = ? and command_key = ?
            """;
    private static final String WRITE = """
            insert into ops.org_command_receipt (tenant_id, account_id, appointment_id, command_key,
                action_code, input_digest, resource_id, result_version)
            values (?, ?, ?, ?, ?, ?, ?, ?)
            """;

    public Receipt read(Connection connection, ReceiptKey key) throws SQLException {
        try (var query = connection.prepareStatement(READ)) {
            bind(query, key);
            try (var rows = query.executeQuery()) {
                if (!rows.next()) return null;
                Action action = parseAction(rows.getString(1));
                byte[] digest = rows.getBytes(2);
                UUID resource = rows.getObject(3, UUID.class);
                long version = rows.getLong(4);
                if (rows.wasNull() || rows.next() || resource == null) throw new SQLException("Invalid organization receipt row");
                try {
                    return new Receipt(action, digest, new Effect(resource, version));
                } catch (IllegalArgumentException corrupt) {
                    throw new SQLException("Invalid organization receipt value", corrupt);
                }
            }
        }
    }

    public void append(Connection connection, ReceiptKey key, Receipt receipt) throws SQLException {
        try (var write = connection.prepareStatement(WRITE)) {
            bind(write, key);
            write.setString(5, receipt.action().code());
            write.setBytes(6, receipt.digest());
            write.setObject(7, receipt.effect().resource());
            write.setLong(8, receipt.effect().version());
            if (write.executeUpdate() != 1) throw new SQLException("Organization command receipt not persisted");
        }
    }

    private static Action parseAction(String code) throws SQLException {
        for (Action action : Action.values()) if (action.code().equals(code)) return action;
        throw new SQLException("Unknown organization receipt action");
    }

    private static void bind(PreparedStatement stmt, ReceiptKey key) throws SQLException {
        stmt.setObject(1, key.tenant());
        stmt.setObject(2, key.account());
        stmt.setObject(3, key.appointment());
        stmt.setString(4, key.key());
    }
}
