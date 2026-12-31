package internal.intelligentoa.common;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;
import javax.sql.DataSource;

/** Owns one transaction and its connection. Only server-verified tenant mappings may call this boundary. */
public final class TenantTransactions {
    private final DataSource dataSource;
    private final ConnectionCheck check;

    public TenantTransactions(DataSource dataSource) {
        this(dataSource, connection -> {});
    }

    public TenantTransactions(DataSource dataSource, ConnectionCheck check) {
        this.dataSource = Objects.requireNonNull(dataSource);
        this.check = Objects.requireNonNull(check);
    }

    public <T> T run(UUID trustedTenant, Work<T> work) throws SQLException {
        Objects.requireNonNull(trustedTenant, "Verified tenant is required");
        Objects.requireNonNull(work);
        try (Connection connection = dataSource.getConnection()) {
            if (!connection.getAutoCommit() || connection.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
                throw new SQLException("Expected a clean auto-commit connection with READ COMMITTED isolation");
            }
            connection.setAutoCommit(false);
            try {
                check.verify(connection);
                try (var statement = connection.prepareStatement(
                        "select nullif(pg_catalog.current_setting('oa.tenant_id', true), '') is null");
                     var rows = statement.executeQuery()) {
                    if (!rows.next() || !rows.getBoolean(1)) {
                        throw new ContaminatedConnection();
                    }
                }
                try (var statement = connection.prepareStatement("select pg_catalog.set_config('oa.tenant_id', ?, true)")) {
                    statement.setString(1, trustedTenant.toString());
                    statement.execute();
                }
                T value = work.execute(connection);
                connection.commit();
                return value;
            } catch (SQLException | RuntimeException | Error ex) {
                boolean discard = ex instanceof ContaminatedConnection;
                try {
                    connection.rollback();
                } catch (SQLException rollbackFailure) {
                    ex.addSuppressed(rollbackFailure);
                    discard = true;
                }
                // Never switch auto-commit on after failure: that could commit unrolled-back writes.
                if (discard) {
                    try {
                        connection.abort(Runnable::run);
                    } catch (SQLException | RuntimeException abortFailure) {
                        ex.addSuppressed(abortFailure);
                    }
                }
                throw ex;
            }
            // SET LOCAL reverts on commit/rollback. The pool must reset standard JDBC state on close.
        }
    }

    private static final class ContaminatedConnection extends SQLException {
        private ContaminatedConnection() { super("Tenant context exists outside its transaction"); }
    }

    /** Check connection identity before any tenant data is accessed or bound. */
    @FunctionalInterface
    public interface ConnectionCheck {
        void verify(Connection connection) throws SQLException;
    }

    /** Borrowed connection; work must not commit, roll back, change tenant, close or return a live cursor. */
    @FunctionalInterface
    public interface Work<T> {
        T execute(Connection connection) throws SQLException;
    }
}
