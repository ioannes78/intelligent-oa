package internal.intelligentoa.common;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class OrganizationPolicyFenceTest {
    private static final UUID T = new UUID(0, 1);

    @Test void readAndWriteUseTheSameBoundRowButDifferentConflictingLockModes() throws SQLException {
        var db = new Jdbc(List.of(T));
        OrganizationPolicyFence.read(db.conn, T);
        OrganizationPolicyFence.write(db.conn, T);
        var read = db.sql.getFirst();
        var write = db.sql.getLast();
        assertTrue(read.contains("from iam.org_write_guard where tenant_id = ? and tenant_id = iam.current_tenant()"));
        assertTrue(read.endsWith("for share nowait"));
        assertEquals(read.replace("for share nowait", "for no key update nowait"), write);
        assertEquals(List.of(T, T), db.bound);
    }

    @Test void absentMismatchedNullOrDuplicateRowsDoNotConfirmEitherMode() {
        for (List<UUID> result : List.of(List.<UUID>of(), List.of(new UUID(0, 2)), Collections.<UUID>singletonList(null), List.of(T, T))) {
            var db = new Jdbc(result);
            assertThrows(SQLException.class, () -> OrganizationPolicyFence.read(db.conn, T));
            assertThrows(SQLException.class, () -> OrganizationPolicyFence.write(db.conn, T));
        }
    }

    @Test void malformedContextOrJdbcStateIsRejectedBeforeAnyQuery() {
        var db = new Jdbc(List.of(T));
        assertThrows(SQLException.class, () -> OrganizationPolicyFence.read(db.conn, null));
        assertThrows(SQLException.class, () -> OrganizationPolicyFence.write(db.conn, new UUID(0, 0)));
        assertThrows(SQLException.class, () -> OrganizationPolicyFence.write(null, T));
        db.autoCommit = true;
        assertThrows(SQLException.class, () -> OrganizationPolicyFence.read(db.conn, T));
        db.autoCommit = false;
        db.isolation = Connection.TRANSACTION_REPEATABLE_READ;
        assertThrows(SQLException.class, () -> OrganizationPolicyFence.write(db.conn, T));
        assertTrue(db.sql.isEmpty());
    }

    @Test void contentionPassesThroughWithoutWaitingRetryOrFallback() {
        var db = new Jdbc(List.of(T));
        db.fail = new SQLException("synthetic lock unavailable", "55P03");
        assertSame(db.fail, assertThrows(SQLException.class, () -> OrganizationPolicyFence.write(db.conn, T)));
        assertEquals(1, db.sql.size());
    }

    private static final class Jdbc {
        final List<String> sql = new ArrayList<>();
        final List<UUID> bound = new ArrayList<>();
        boolean autoCommit;
        int isolation = Connection.TRANSACTION_READ_COMMITTED;
        SQLException fail;
        final Connection conn;

        Jdbc(List<UUID> rows) {
            conn = proxy(Connection.class, (p,m,a) -> switch (m.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> isolation;
                case "prepareStatement" -> {
                    sql.add((String)a[0]);
                    yield proxy(PreparedStatement.class, (q,method,values) -> switch (method.getName()) {
                        case "setObject" -> { assertEquals(1, values[0]); bound.add((UUID)values[1]); yield null; }
                        case "executeQuery" -> {
                            if (fail != null) throw fail;
                            var i = new int[]{-1};
                            yield proxy(ResultSet.class, (r,fn,args) -> switch (fn.getName()) {
                                case "next" -> ++i[0] < rows.size();
                                case "getObject" -> { assertEquals("tenant_id", args[0]); yield rows.get(i[0]); }
                                case "close" -> null;
                                default -> throw new AssertionError(fn.getName());
                            });
                        }
                        case "close" -> null;
                        default -> throw new AssertionError(method.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }
    }
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
