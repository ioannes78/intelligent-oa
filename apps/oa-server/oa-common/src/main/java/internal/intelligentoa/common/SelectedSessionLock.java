package internal.intelligentoa.common;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Shared transaction lock for selecting or using one OA context. Not an authentication check. */
public final class SelectedSessionLock {
    private SelectedSessionLock() {}

    public static void acquire(Connection connection, UUID tenant, UUID sessionId) throws SQLException {
        var key = key(connection, tenant, sessionId);
        // Acquire in a separate statement so subsequent reads use a fresh READ COMMITTED snapshot.
        try (var lock = connection.prepareStatement("select pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(?, 0))")) {
            lock.setString(1, key);
            lock.execute();
        }
    }

    /** Use the same lock without waiting while already holding a privileged write fence. */
    public static boolean tryAcquire(Connection connection, UUID tenant, UUID sessionId) throws SQLException {
        var key = key(connection, tenant, sessionId);
        try (var lock = connection.prepareStatement("select pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended(?, 0))")) {
            lock.setString(1, key);
            try (var r = lock.executeQuery()) {
                if (!r.next()) throw new SQLException("Selected session lock result missing");
                boolean acquired = r.getBoolean(1);
                if (r.wasNull() || r.next()) throw new SQLException("Invalid selected session lock result");
                return acquired;
            }
        }
    }

    private static String key(Connection connection, UUID tenant, UUID sessionId) throws SQLException {
        Objects.requireNonNull(tenant);
        Objects.requireNonNull(sessionId);
        if (connection.getAutoCommit() || connection.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Selected session lock requires a READ COMMITTED transaction");
        }
        return "oa:context:" + tenant + ":" + sessionId;
    }
}
