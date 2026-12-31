package internal.intelligentoa.common;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/** Transaction-scoped V005 row lock used by governed organization and policy readers/writers. No authentication or ACL. */
public final class OrganizationPolicyFence {
    private OrganizationPolicyFence() {}

    public static void read(Connection c, UUID tenant) throws SQLException { acquire(c, tenant, Mode.READ); }
    public static void write(Connection c, UUID tenant) throws SQLException { acquire(c, tenant, Mode.WRITE); }

    private enum Mode { READ, WRITE }
    private static final String BOUND = """
            select tenant_id from iam.org_write_guard where tenant_id = ? and tenant_id = iam.current_tenant()
            """;

    private static void acquire(Connection c, UUID tenant, Mode mode) throws SQLException {
        if (c == null || tenant == null || (tenant.getMostSignificantBits() == 0 && tenant.getLeastSignificantBits() == 0)
                || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Organization policy fence requires a bound READ COMMITTED transaction");
        }
        // Separate statement before evidence reads. Select only the database-derived tenant; never wait or switch tenant.
        try (var q = c.prepareStatement(BOUND + (mode == Mode.READ ? "for share nowait" : "for no key update nowait"))) {
            q.setObject(1, tenant);
            try (var r = q.executeQuery()) {
                if (!r.next() || !tenant.equals(r.getObject("tenant_id", UUID.class)) || r.next()) {
                    throw new SQLException("Organization policy fence not confirmed");
                }
            }
        }
    }
}
