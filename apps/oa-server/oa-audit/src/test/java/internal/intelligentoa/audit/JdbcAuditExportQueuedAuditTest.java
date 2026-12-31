package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.RequestIds;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class JdbcAuditExportQueuedAuditTest {
    private static final Instant AT = Instant.parse("2026-12-31T00:00:00Z");
    private static final Current CURRENT = new Current(id(1), id(2), id(3), id(4), id(5), id(6), 1, 2, 3);
    private static final Criteria WINDOW = new Criteria(Scope.CURRENT_COMPANY, AT.minusSeconds(20), AT);
    private static final Receipt RECEIPT = effect(Action.EXPORT, 17L);
    private static final RequestIds IDS = new RequestIds("untrusted-header-01", "fa000000-0000-4000-8000-000000000001");
    private final JdbcAuditExportQueuedAudit writer = new JdbcAuditExportQueuedAudit();

    @Test void bindsOnlyTenantJobAndServerTraceToFixedAppend() throws SQLException {
        var jdbc = new Jdbc();
        assertEquals(1, writer.recordQueued(jdbc.c, RECEIPT, IDS));
        assertEquals("select ops.append_audit_export_queued(?::uuid, ?::uuid, ?::text)", jdbc.sql);
        assertEquals(Map.of(1, CURRENT.tenant(), 2, RECEIPT.jobId(), 3, IDS.traceId()), jdbc.bindings);
        assertFalse(jdbc.bindings.containsValue(IDS.requestId()));
    }

    @Test void invalidTraceOrEffectIsRefusedBeforeSql() {
        var jdbc = new Jdbc();
        for (var trace : List.of("generic-trace", "00000000-0000-0000-0000-000000000000", "FA000000-0000-4000-8000-000000000001")) {
            assertThrows(SQLException.class, () -> writer.recordQueued(jdbc.c, RECEIPT, new RequestIds("test", trace)));
        }
        assertThrows(SQLException.class, () -> writer.recordQueued(jdbc.c, effect(Action.READ, 1L), IDS));
        assertThrows(SQLException.class, () -> writer.recordQueued(jdbc.c, effect(Action.EXPORT, -1L), IDS));
        jdbc.auto = true;
        assertThrows(SQLException.class, () -> writer.recordQueued(jdbc.c, RECEIPT, IDS));
        jdbc.auto = false; jdbc.isolation = Connection.TRANSACTION_REPEATABLE_READ;
        assertThrows(SQLException.class, () -> writer.recordQueued(jdbc.c, RECEIPT, IDS));
        assertNull(jdbc.sql);
    }

    @Test void onlyExactSingletonOneConfirmsAppend() {
        for (var result : List.<List<Integer>>of(List.of(), List.of(0), List.of(2), List.of(1, 1), Arrays.asList((Integer) null))) {
            var jdbc = new Jdbc(); jdbc.result = result;
            assertThrows(SQLException.class, () -> writer.recordQueued(jdbc.c, RECEIPT, IDS));
        }
    }

    @Test void sqlFailurePropagatesWithoutFallbackOrTransactionControl() {
        var jdbc = new Jdbc(); jdbc.failure = new SQLException("synthetic unavailable", "55P03");
        assertSame(jdbc.failure, assertThrows(SQLException.class, () -> writer.recordQueued(jdbc.c, RECEIPT, IDS)));
        assertEquals(1, jdbc.prepared);
    }

    private static Receipt effect(Action action, long revision) {
        return new Receipt(new Command(new Target(CURRENT, action, WINDOW, PROJECTION), id(7), id(8), id(9), id(10), id(11), revision), id(12));
    }
    private static UUID id(long n) { return new UUID(0, n); }
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
    private static final class Jdbc {
        final Connection c = proxy(Connection.class, this::connection);
        final Map<Integer, Object> bindings = new HashMap<>();
        String sql;
        boolean auto;
        int prepared;
        int isolation = Connection.TRANSACTION_READ_COMMITTED;
        List<Integer> result = List.of(1);
        SQLException failure;
        Object connection(Object p, java.lang.reflect.Method m, Object[] a) {
            return switch (m.getName()) {
                case "getAutoCommit" -> auto;
                case "getTransactionIsolation" -> isolation;
                case "prepareStatement" -> {
                    sql = (String) a[0]; prepared++;
                    yield proxy(PreparedStatement.class, (q, method, args) -> switch (method.getName()) {
                        case "setObject", "setString" -> { bindings.put((Integer) args[0], args[1]); yield null; }
                        case "executeQuery" -> { if (failure != null) throw failure; yield result(); }
                        case "close" -> null;
                        default -> throw new AssertionError(method.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            };
        }
        ResultSet result() {
            int[] index = {-1};
            return proxy(ResultSet.class, (r, m, a) -> switch (m.getName()) {
                case "next" -> ++index[0] < result.size();
                case "getInt" -> result.get(index[0]) == null ? 0 : result.get(index[0]);
                case "wasNull" -> result.get(index[0]) == null;
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
    }
}
