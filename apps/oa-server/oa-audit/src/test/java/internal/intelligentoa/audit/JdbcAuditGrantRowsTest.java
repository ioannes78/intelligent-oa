package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.Outcome.ALLOW;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.audit.AuditAccess.*;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class JdbcAuditGrantRowsTest {
    private static final Instant FROM = Instant.parse("2026-12-28T12:00:00Z"), TO = FROM.plusSeconds(1800);
    private static final UUID TENANT = id(1), COMPANY = id(2);
    private static final Current CURRENT = new Current(TENANT, id(3), id(4), id(5), id(6), COMPANY, 1, 2, 3);
    private static final Target TARGET = new Target(CURRENT, Action.READ, new Criteria(Scope.CURRENT_COMPANY, FROM, TO), AuditAccess.PROJECTION);
    private final JdbcAuditGrantRows repository = new JdbcAuditGrantRows();

    @Test void firstPageCallsOnlyTheFixedProjectionWithTypedNullCursor() throws SQLException {
        var f = new Fixture(1);
        var out = repository.read(f.connection, TARGET, null, 21);
        assertEquals(List.of(new ScopedRow(TENANT, COMPANY, id(10), "grant.activate", ALLOW, FROM)), out);
        assertEquals(Map.of(1, TENANT, 2, COMPANY, 3, FROM.atOffset(ZoneOffset.UTC), 4, TO.atOffset(ZoneOffset.UTC), 7, 21), f.bindings);
        assertEquals(Map.of(5, Types.TIMESTAMP_WITH_TIMEZONE, 6, Types.OTHER), f.nullBindings);
        assertTrue(f.sql.contains("from ops.read_grant_audit_page("));
        assertTrue(f.sql.contains("order by a.occurred_at, a.id"));
        for (String sql : List.of("select *", "ops.audit_record", "iam.appointment", "resource_ref", "actor_id", "reason_code", "trace_id", "count(", "offset")) {
            assertFalse(f.sql.contains(sql), sql);
        }
    }

    @Test void keysetUsesTenantCompanyWindowThenBoundTimeAndUuid() throws SQLException {
        var f = new Fixture(1);
        var after = new Key(FROM, id(9));
        assertEquals(1, repository.read(f.connection, TARGET, after, 2).size());
        assertEquals(FROM.atOffset(ZoneOffset.UTC), f.bindings.get(5));
        assertEquals(id(9), f.bindings.get(6));
        assertEquals(2, f.bindings.get(7));
        assertTrue(f.sql.contains("from ops.read_grant_audit_page("));
        assertTrue(f.nullBindings.isEmpty());
        assertThrows(SQLException.class, () -> repository.read(new Fixture(1).connection, TARGET, new Key(FROM, id(10)), 2));
    }

    @Test void rejectsCrossCompanyWrongResultOrLimitOverflowWithoutReturningPartialRows() {
        var cross = new Fixture(1); cross.company = id(77);
        assertThrows(SQLException.class, () -> repository.read(cross.connection, TARGET, null, 2));
        var bad = new Fixture(1); bad.action = "context.switch";
        assertThrows(SQLException.class, () -> repository.read(bad.connection, TARGET, null, 2));
        assertThrows(SQLException.class, () -> repository.read(new Fixture(3).connection, TARGET, null, 2));
    }

    @Test void equalTimeOrderingUsesPostgresUnsignedUuidBytesAndRejectsDuplicates() throws SQLException {
        var a = UUID.fromString("7fffffff-ffff-ffff-ffff-ffffffffffff");
        var b = UUID.fromString("80000000-0000-0000-0000-000000000000");
        var valid = new Fixture(a, b);
        assertEquals(List.of(a, b), repository.read(valid.connection, TARGET, null, 2).stream().map(ScopedRow::id).toList());
        assertThrows(SQLException.class, () -> repository.read(new Fixture(b, a).connection, TARGET, null, 2));
        assertThrows(SQLException.class, () -> repository.read(new Fixture(a, a).connection, TARGET, null, 2));
        assertThrows(SQLException.class, () -> repository.read(new Fixture(a, b).connection, TARGET, new Key(FROM, b), 2));
    }

    @Test void projectionPermissionFailureNeverFallsBackToTableRead() {
        var f = new Fixture(1);
        f.failure = new SQLException("permission denied for function", "42501");
        assertSame(f.failure, assertThrows(SQLException.class, () -> repository.read(f.connection, TARGET, null, 2)));
        assertEquals(1, f.prepares);
        assertTrue(f.sql.contains("from ops.read_grant_audit_page("));
    }

    @Test void refusesWrongActionOrUnboundedQueryWithoutPreparingSql() {
        var f = new Fixture(0);
        var export = new Target(CURRENT, Action.EXPORT, TARGET.criteria(), TARGET.fields());
        assertThrows(SQLException.class, () -> repository.read(f.connection, export, null, 2));
        assertThrows(SQLException.class, () -> repository.read(f.connection, TARGET, null, 102));
        assertThrows(SQLException.class, () -> repository.read(f.connection, TARGET, new Key(TO, id(9)), 2));
        f.auto = true;
        assertThrows(SQLException.class, () -> repository.read(f.connection, TARGET, null, 2));
        assertNull(f.sql);
    }

    private static UUID id(long n) { return new UUID(0, n); }
    private static final class Fixture {
        final Map<Integer, Object> bindings = new HashMap<>();
        final Map<Integer, Object> nullBindings = new HashMap<>();
        final Connection connection = proxy(Connection.class, this::connection);
        final List<UUID> ids;
        int index;
        int prepares;
        UUID company = COMPANY;
        String action = "grant.activate";
        String sql;
        boolean auto;
        SQLException failure;
        Fixture(int rows) { ids = java.util.stream.LongStream.range(10, 10L + rows).mapToObj(JdbcAuditGrantRowsTest::id).toList(); }
        Fixture(UUID... rows) { ids = List.of(rows); }
        Object connection(Object p, java.lang.reflect.Method m, Object[] args) {
            return switch (m.getName()) {
                case "getAutoCommit" -> auto;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> { prepares++; sql = (String) args[0]; yield proxy(PreparedStatement.class, this::query); }
                default -> throw new AssertionError(m.getName());
            };
        }
        Object query(Object p, java.lang.reflect.Method m, Object[] args) throws SQLException {
            return switch (m.getName()) {
                case "setObject", "setInt" -> { bindings.put((Integer) args[0], args[1]); yield null; }
                case "setNull" -> { nullBindings.put((Integer) args[0], (Integer) args[1]); yield null; }
                case "executeQuery" -> {
                    if (failure != null) throw failure;
                    yield proxy(ResultSet.class, this::rows);
                }
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            };
        }
        Object rows(Object p, java.lang.reflect.Method m, Object[] args) {
            return switch (m.getName()) {
                case "next" -> ++index <= ids.size();
                case "getObject", "getString" -> switch ((String) args[0]) {
                    case "tenant_id" -> TENANT;
                    case "scoped_company" -> company.toString();
                    case "id" -> ids.get(index - 1);
                    case "action_code" -> action;
                    case "outcome" -> "ALLOW";
                    case "occurred_at" -> FROM.atOffset(ZoneOffset.UTC);
                    default -> throw new AssertionError(args[0]);
                };
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            };
        }
    }
    private static <T> T proxy(Class<T> t, InvocationHandler h) { return t.cast(Proxy.newProxyInstance(t.getClassLoader(), new Class<?>[]{t}, h)); }
}
