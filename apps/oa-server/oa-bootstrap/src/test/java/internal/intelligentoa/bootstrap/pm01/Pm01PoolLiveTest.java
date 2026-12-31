package internal.intelligentoa.bootstrap.pm01;

import static org.junit.jupiter.api.Assertions.*;

import com.zaxxer.hikari.HikariDataSource;
import internal.intelligentoa.common.TenantTransactions;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Opt-in connection-pool test only; does not provision a server, roles, seeds, or schema. */
@EnabledIfEnvironmentVariable(named = "OA_STAGE03A_RUN_POOL_FIXTURE", matches = "disposable-loopback")
class Pm01PoolLiveTest {
    private static final String NAME = "oa_stage03a_pool_fixture";
    private static final UUID FIRST = UUID.fromString("11111111-0000-4000-8000-000000000001");
    private static final UUID SECOND = UUID.fromString("22222222-0000-4000-8000-000000000002");

    @Test void pooledPhysicalConnectionKeepsTenantBindingLocalAcrossCommitAndRollback() throws SQLException {
        try (var pool = pool()) {
            int backend = unboundBackend(pool);
            var tx = new TenantTransactions(pool, Pm01Configuration.runtimeRole());
            tx.run(FIRST, c -> { assertScope(c, backend, FIRST, SECOND); return null; });
            assertEquals(backend, unboundBackend(pool));
            var syntheticFailure = new SQLException("Synthetic rollback marker");
            var result = assertThrows(SQLException.class, () -> tx.run(SECOND, c -> {
                assertScope(c, backend, SECOND, FIRST);
                throw syntheticFailure;
            }));
            assertSame(syntheticFailure, result);
            assertEquals(backend, unboundBackend(pool));
            tx.run(SECOND, c -> { assertScope(c, backend, SECOND, FIRST); return null; });
            tx.run(FIRST, c -> { assertScope(c, backend, FIRST, SECOND); return null; });
            assertEquals(backend, unboundBackend(pool));
        }
    }

    private static HikariDataSource pool() {
        String port = System.getenv("OA_STAGE03A_POOL_PORT");
        String password = System.getenv("OA_STAGE03A_POOL_PASSWORD");
        assertTrue(port != null && port.matches("[1-9][0-9]{3,4}"), "explicit disposable pool fixture port required");
        int number = Integer.parseInt(port);
        assertTrue(number >= 1024 && number <= 65535 && number != 5432, "use a dedicated non-default port");
        assertTrue(password != null && !password.isBlank(), "disposable fixture credential required");
        var pg = new PGSimpleDataSource();
        pg.setServerNames(new String[]{"127.0.0.1"});
        pg.setPortNumbers(new int[]{number});
        pg.setDatabaseName(NAME);
        pg.setUser("oa_runtime");
        pg.setPassword(password);
        pg.setSslMode("disable"); // The explicit fixture host is fixed loopback only.
        pg.setConnectTimeout(3);
        pg.setSocketTimeout(5);
        return new HikariDataSource(Pm01Configuration.poolConfig(pg, "oa-stage03a-pool-fixture", 1));
    }

    private static int unboundBackend(HikariDataSource pool) throws SQLException {
        try (var c = pool.getConnection()) {
            assertTrue(c.getAutoCommit());
            assertEquals(Connection.TRANSACTION_READ_COMMITTED, c.getTransactionIsolation());
            Pm01Configuration.runtimeRole().verify(c);
            try (var q = c.prepareStatement("""
                    select pg_catalog.pg_backend_pid(), current_database() = ?,
                           inet_server_addr() = '127.0.0.1'::inet,
                           iam.current_tenant() is null and not exists (select from iam.tenant)
                    """)) {
                q.setString(1, NAME);
                try (var rows = q.executeQuery()) {
                    assertTrue(rows.next());
                    int pid = rows.getInt(1);
                    assertTrue(pid > 0 && rows.getBoolean(2) && rows.getBoolean(3) && rows.getBoolean(4) && !rows.next());
                    return pid;
                }
            }
        }
    }

    private static void assertScope(Connection c, int backend, UUID visible, UUID hidden) throws SQLException {
        assertFalse(c.getAutoCommit());
        try (var q = c.prepareStatement("""
                select pg_catalog.pg_backend_pid(), iam.current_tenant(),
                       exists(select from iam.tenant where id = ?),
                       not exists(select from iam.tenant where id = ?)
                """)) {
            q.setObject(1, visible);
            q.setObject(2, hidden);
            try (var rows = q.executeQuery()) {
                assertTrue(rows.next());
                assertEquals(backend, rows.getInt(1));
                assertEquals(visible, rows.getObject(2, UUID.class));
                assertTrue(rows.getBoolean(3) && rows.getBoolean(4) && !rows.next());
            }
        }
    }
}
