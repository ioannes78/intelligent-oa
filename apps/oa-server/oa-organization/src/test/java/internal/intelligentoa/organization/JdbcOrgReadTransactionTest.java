package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.CONTEXT_INVALID;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

/** Offline composition of the existing JDBC components; no authority or database role is simulated as approved. */
class JdbcOrgReadTransactionTest {
    private static final UUID SESSION = id(1), ACCOUNT = id(2), PERSON = id(3), APPOINTMENT = id(4),
            DEPARTMENT = id(5), POSITION = id(6);
    private static final Scope A = new Scope("https://issuer-a.invalid", id(10), id(11), 19L);
    private static final Scope B = new Scope("https://issuer-b.invalid", id(20), id(21), 29L);
    private static final String SUBJECT = "synthetic-human";
    private static final OffsetDateTime CHECKED_AT = OffsetDateTime.parse("2026-01-01T00:00:00.123456Z");
    private static final String CURSOR = "a".repeat(32);

    @Test void orgReadUsesTheLockedCurrentCompanyAndDeniesBeforeProjectionOnEachBorrow() {
        var db = new JdbcFixture();
        var directory = directory(db, (connection, target) -> {
            db.authorityCall(connection);
            var scope = db.scope();
            assertEquals(new JdbcCurrentHumanSession.Context(scope.tenant(), SESSION, ACCOUNT, PERSON, APPOINTMENT,
                    scope.company(), DEPARTMENT, POSITION, 7L, scope.epoch(), 2L), target.actor());
            assertEquals(new OrganizationDirectory.Slice(scope.tenant(), scope.company(),
                    OrganizationDirectory.Action.ORGS, CHECKED_AT.toInstant()), target.slice());
            assertEquals(Set.of(OrganizationDirectory.Kind.COMPANY, OrganizationDirectory.Kind.DEPARTMENT), target.kinds());
            assertEquals(Set.of("kind", "id", "name"), target.fields());
            return null; // No governed evidence, not a replacement authority.
        });

        // Identical session/account/appointment IDs in distinct tenants, on the same simulated pooled connection.
        for (var scope : List.of(A, B)) {
            db.events.clear();
            assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                    () -> directory.readOrganizations(scope.human(), 1, CURSOR)).code());
            assertEquals(List.of("borrow", "check identity", "check residual tenant", "bind tenant", "fence", "tenant row",
                    "selection lock", "current selection", "decision time", "authority", "rollback", "close"), db.events);
        }
    }

    @Test void contentionOrAnExpiredSelectionCannotReachAuthorityOrProjection() {
        var db = new JdbcFixture();
        var directory = directory(db, (connection, target) -> fail("Authority ran without a valid locked frame"));

        db.fenceBusy = true;
        assertEquals("55P03", assertThrows(SQLException.class,
                () -> directory.readOrganizations(A.human(), 1, null)).getSQLState());
        assertEquals(List.of("borrow", "check identity", "check residual tenant", "bind tenant", "fence", "rollback", "close"), db.events);

        db.events.clear();
        db.fenceBusy = false;
        db.selectionBusy = true;
        assertEquals("55P03", assertThrows(SQLException.class,
                () -> directory.readOrganizations(A.human(), 1, null)).getSQLState());
        assertEquals(List.of("borrow", "check identity", "check residual tenant", "bind tenant", "fence", "tenant row",
                "selection lock", "rollback", "close"), db.events);

        db.events.clear();
        db.selectionBusy = false;
        db.expired = true;
        assertEquals(CONTEXT_INVALID, assertThrows(Failure.class,
                () -> directory.readOrganizations(A.human(), 1, null)).code());
        assertEquals(List.of("borrow", "check identity", "check residual tenant", "bind tenant", "fence", "tenant row",
                "selection lock", "current selection", "decision time", "rollback", "close"), db.events);
    }

    private static DirectoryReadPort directory(JdbcFixture db, OrganizationDirectory.Authority authority) {
        var identities = new IdentityDirectory(Map.of(A.issuer(), A.tenant(), B.issuer(), B.tenant()));
        var transactions = new TenantTransactions(db.source, c -> {
            assertSame(db.connection, c);
            assertFalse(c.getAutoCommit());
            assertNull(db.bound);
            db.events.add("check identity");
        });
        return new OrganizationDirectory(transactions, new JdbcDirectorySessions(new JdbcCurrentHumanSession(identities)),
                authority, new JdbcOrganizationDirectory(), new DirectoryCursors(2, Duration.ofMinutes(1)));
    }

    private record Scope(String issuer, UUID tenant, UUID company, long epoch) {
        AuthenticatedSession human() { return new AuthenticatedSession(new VerifiedHuman(issuer, SUBJECT), SESSION); }

        Map<String, Object> selectionRow() {
            return Map.ofEntries(Map.entry("tenant_id", tenant), Map.entry("session_id", SESSION), Map.entry("account_id", ACCOUNT),
                    Map.entry("person_id", PERSON), Map.entry("appointment_id", APPOINTMENT), Map.entry("company_id", company),
                    Map.entry("department_id", DEPARTMENT), Map.entry("position_id", POSITION), Map.entry("account_epoch", 7L),
                    Map.entry("tenant_epoch", epoch), Map.entry("row_version", 2L));
        }
    }

    private static final class JdbcFixture {
        final List<String> events = new ArrayList<>();
        UUID bound;
        boolean borrowed, autoCommit = true, fenceBusy, selectionBusy, expired;
        final Connection connection = proxy(Connection.class, (self, method, args) -> switch (method.getName()) {
            case "getAutoCommit" -> autoCommit;
            case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
            case "setAutoCommit" -> { assertEquals(false, args[0]); autoCommit = false; yield null; }
            case "prepareStatement" -> statement((String) args[0]);
            case "rollback" -> { assertTrue(borrowed); assertFalse(autoCommit); events.add("rollback"); bound = null; yield null; }
            case "close" -> { assertTrue(borrowed); assertNull(bound); borrowed = false; autoCommit = true; events.add("close"); yield null; }
            default -> throw new AssertionError("Unexpected connection call: " + method.getName());
        });
        final DataSource source = proxy(DataSource.class, (self, method, args) -> {
            assertEquals("getConnection", method.getName());
            assertFalse(borrowed);
            borrowed = true;
            events.add("borrow");
            return connection;
        });

        void authorityCall(Connection c) throws SQLException {
            assertSame(connection, c);
            assertTrue(borrowed);
            assertFalse(c.getAutoCommit());
            assertEquals("decision time", events.getLast());
            events.add("authority");
        }

        Scope scope() {
            assertNotNull(bound);
            if (A.tenant().equals(bound)) return A;
            assertEquals(B.tenant(), bound);
            return B;
        }

        PreparedStatement statement(String sql) {
            assertTrue(borrowed);
            assertFalse(autoCommit);
            var values = new HashMap<Integer, Object>();
            return proxy(PreparedStatement.class, (self, method, args) -> switch (method.getName()) {
                case "setObject", "setString", "setLong" -> { values.put((Integer) args[0], args[1]); yield null; }
                case "execute" -> {
                    assertEquals("select pg_catalog.set_config('oa.tenant_id', ?, true)", sql);
                    assertEquals(1, values.size());
                    assertNull(bound);
                    bound = UUID.fromString((String) values.get(1));
                    events.add("bind tenant");
                    yield true;
                }
                case "executeQuery" -> query(sql, values);
                case "close" -> null;
                default -> throw new AssertionError("Unexpected SQL operation: " + method.getName() + " on " + sql);
            });
        }

        ResultSet query(String sql, Map<Integer, Object> values) throws SQLException {
            if (sql.contains("current_setting('oa.tenant_id', true)")) {
                events.add("check residual tenant");
                assertTrue(values.isEmpty());
                return rows(Map.of(1, bound == null));
            }
            var scope = scope();
            if (sql.contains("from iam.org_write_guard")) {
                events.add("fence");
                assertTrue(sql.contains("for share nowait"));
                assertEquals(Map.of(1, scope.tenant()), values);
                if (fenceBusy) throw new SQLException("Synthetic fence contention", "55P03");
                return rows(Map.of("tenant_id", scope.tenant()));
            }
            if (sql.contains("authz_epoch from iam.tenant")) {
                events.add("tenant row");
                assertTrue(sql.contains("for share nowait"));
                assertEquals(Map.of(1, scope.tenant()), values);
                return rows(Map.of(1, scope.epoch()));
            }
            if (sql.contains("pg_try_advisory_xact_lock")) {
                events.add("selection lock");
                assertEquals(Map.of(1, "oa:context:" + bound + ":" + SESSION), values);
                return rows(Map.of(1, !selectionBusy));
            }
            if (sql.contains("from iam.context_session")) {
                events.add("current selection");
                assertEquals(Map.of(1, bound, 2, SESSION, 3, scope.issuer(), 4, SUBJECT, 5, scope.epoch()), values);
                return rows(scope.selectionRow());
            }
            if (sql.contains("decision_clock")) {
                events.add("decision time");
                assertEquals(Map.of(1, bound, 2, APPOINTMENT), values);
                return rows(expired ? null : Map.of(1, CHECKED_AT));
            }
            throw new AssertionError("Projection or unexpected SQL reached without governed authority: " + sql);
        }
    }

    private static ResultSet rows(Map<?, ?> row) {
        var first = new boolean[] {true};
        return proxy(ResultSet.class, (self, method, args) -> switch (method.getName()) {
            case "next" -> { var exists = first[0] && row != null; first[0] = false; yield exists; }
            case "getObject", "getLong", "getBoolean" -> row.get(args[0]);
            case "wasNull" -> false;
            case "close" -> null;
            default -> throw new AssertionError("Unexpected result operation: " + method.getName());
        });
    }

    private static UUID id(long n) { return new UUID(0, n); }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler));
    }
}
