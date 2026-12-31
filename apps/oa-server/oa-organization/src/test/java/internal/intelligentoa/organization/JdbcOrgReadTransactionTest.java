package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.CONTEXT_INVALID;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import internal.intelligentoa.organization.DirectoryReadPort.Entry;
import internal.intelligentoa.organization.DirectoryReadPort.Kind;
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
    private static final List<String> AUTHORITY_CHECK = List.of("borrow", "check identity", "check residual tenant",
            "bind tenant", "fence", "tenant row", "selection lock", "current selection", "decision time", "authority");
    private static final List<String> PROJECTED_AND_COMMITTED = withEvents("prepare projection", "read projection", "commit", "close");
    private static final List<String> NO_READ = withEvents("rollback", "close");

    @Test void orgReadUsesTheLockedCurrentCompanyAndDeniesBeforeProjectionOnEachBorrow() {
        var db = new JdbcFixture();
        var directory = directory(db, (connection, target) -> {
            db.authorityCall(connection, target);
            return null; // No governed evidence, not a replacement authority.
        });

        // Identical session/account/appointment IDs in distinct tenants, on the same simulated pooled connection.
        for (var scope : List.of(A, B)) {
            db.events.clear();
            assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                    () -> directory.readOrganizations(scope.human(), 1, CURSOR)).code());
            assertEquals(NO_READ, db.events);
        }
    }

    @Test void currentCompanyReadUsesFixedProjectionAndRechecksAuthorityOnContinuation() throws SQLException {
        var db = new JdbcFixture();
        var directory = directory(db, db::syntheticEvidence);
        var cursor = firstPage(db, directory, A);

        db.events.clear();
        var next = directory.readOrganizations(A.human(), 1, cursor);
        assertEquals(List.of(new Entry(Kind.DEPARTMENT, DEPARTMENT, "Synthetic department A")), next.items());
        assertNull(next.nextCursor());
        assertEquals(PROJECTED_AND_COMMITTED, db.events);
    }

    @Test void cursorCannotCrossTenantsEvenWhenTheOtherTenantCanReadItsOwnCompany() throws SQLException {
        // Reuse every selected-context value except tenant to isolate the cursor's tenant binding.
        var other = new Scope(B.issuer(), B.tenant(), A.company(), A.epoch());
        var db = new JdbcFixture(other);
        var directory = directory(db, db::syntheticEvidence);
        var cursor = firstPage(db, directory, A);

        db.events.clear();
        assertEquals(INVALID_REQUEST, assertThrows(Failure.class,
                () -> directory.readOrganizations(other.human(), 1, cursor)).code());
        assertEquals(NO_READ, db.events);

        db.events.clear();
        assertNotEquals(cursor, firstPage(db, directory, other));
    }

    @Test void revokingOrgReadOnAnActiveSelectionStopsAnIssuedCursorBeforeProjection() throws SQLException {
        var db = new JdbcFixture();
        var directory = directory(db, db::syntheticEvidence);
        var cursor = firstPage(db, directory, A);

        db.events.clear();
        db.coverage = OrganizationDirectory.Coverage.EXPLICIT_DENY;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                () -> directory.readOrganizations(A.human(), 1, cursor)).code());
        assertEquals(NO_READ, db.events);
    }

    private static String firstPage(JdbcFixture db, DirectoryReadPort directory, Scope scope) throws SQLException {
        var first = directory.readOrganizations(scope.human(), 1, null);
        assertEquals(List.of(new Entry(Kind.COMPANY, scope.company(), "Synthetic company " + scope.label())), first.items());
        assertNotNull(first.nextCursor());
        assertTrue(first.nextCursor().matches("[0-9a-f]{32}"));
        assertEquals(PROJECTED_AND_COMMITTED, db.events);
        return first.nextCursor();
    }

    private static List<String> withEvents(String... suffix) {
        var events = new ArrayList<>(AUTHORITY_CHECK);
        events.addAll(List.of(suffix));
        return List.copyOf(events);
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
        var identities = new IdentityDirectory(Map.of(A.issuer(), A.tenant(), db.other.issuer(), db.other.tenant()));
        var transactions = new TenantTransactions(db.source, c -> {
            assertSame(db.connection, c);
            assertFalse(c.getAutoCommit());
            assertNull(db.bound);
            db.events.add("check identity");
        });
        return new OrganizationDirectory(transactions, new JdbcDirectorySessions(new JdbcCurrentHumanSession(identities)),
                authority, new JdbcOrganizationDirectory(), new DirectoryCursors(2, Duration.ofMinutes(1), () -> 0L));
    }

    private record Scope(String issuer, UUID tenant, UUID company, long epoch) {
        AuthenticatedSession human() { return new AuthenticatedSession(new VerifiedHuman(issuer, SUBJECT), SESSION); }
        String label() { return tenant.equals(A.tenant()) ? "A" : "B"; }

        Map<String, Object> selectionRow() {
            return Map.ofEntries(Map.entry("tenant_id", tenant), Map.entry("session_id", SESSION), Map.entry("account_id", ACCOUNT),
                    Map.entry("person_id", PERSON), Map.entry("appointment_id", APPOINTMENT), Map.entry("company_id", company),
                    Map.entry("department_id", DEPARTMENT), Map.entry("position_id", POSITION), Map.entry("account_epoch", 7L),
                    Map.entry("tenant_epoch", epoch), Map.entry("row_version", 2L));
        }
    }

    private static final class JdbcFixture {
        final List<String> events = new ArrayList<>();
        final Scope other;
        UUID bound;
        OrganizationDirectory.Coverage coverage = OrganizationDirectory.Coverage.VERIFIED_WHOLE_SLICE;
        boolean borrowed, autoCommit = true, fenceBusy, selectionBusy, expired;
        final Connection connection = proxy(Connection.class, (self, method, args) -> switch (method.getName()) {
            case "getAutoCommit" -> autoCommit;
            case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
            case "setAutoCommit" -> { assertEquals(false, args[0]); autoCommit = false; yield null; }
            case "prepareStatement" -> statement((String) args[0]);
            case "commit", "rollback" -> {
                assertTrue(borrowed);
                assertFalse(autoCommit);
                events.add(method.getName());
                bound = null;
                yield null;
            }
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

        JdbcFixture() { this(B); }

        JdbcFixture(Scope other) { this.other = other; }

        void authorityCall(Connection c, OrganizationDirectory.Target target) throws SQLException {
            assertSame(connection, c);
            assertTrue(borrowed);
            assertFalse(c.getAutoCommit());
            assertEquals("decision time", events.getLast());
            var scope = scope();
            assertEquals(new JdbcCurrentHumanSession.Context(scope.tenant(), SESSION, ACCOUNT, PERSON, APPOINTMENT,
                    scope.company(), DEPARTMENT, POSITION, 7L, scope.epoch(), 2L), target.actor());
            assertEquals(new OrganizationDirectory.Slice(scope.tenant(), scope.company(),
                    OrganizationDirectory.Action.ORGS, CHECKED_AT.toInstant()), target.slice());
            assertEquals(Set.of(OrganizationDirectory.Kind.COMPANY, OrganizationDirectory.Kind.DEPARTMENT), target.kinds());
            assertEquals(Set.of("kind", "id", "name"), target.fields());
            events.add("authority");
        }

        OrganizationDirectory.Evidence syntheticEvidence(Connection c, OrganizationDirectory.Target target) throws SQLException {
            authorityCall(c, target);
            var at = CHECKED_AT.toInstant();
            return new OrganizationDirectory.Evidence(target, OrganizationDirectory.Scope.SAME_COMPANY_S2, coverage,
                    "R04", new OrganizationDirectory.Version(id(30), 1), new OrganizationDirectory.Version(id(31), 2),
                    3L, at.minusSeconds(1), at.plusSeconds(1));
        }

        Scope scope() {
            assertNotNull(bound);
            if (A.tenant().equals(bound)) return A;
            assertEquals(other.tenant(), bound);
            return other;
        }

        PreparedStatement statement(String sql) {
            assertTrue(borrowed);
            assertFalse(autoCommit);
            if (sql.startsWith("with current_company as (")) {
                assertEquals("authority", events.getLast());
                events.add("prepare projection");
            }
            var values = new HashMap<Integer, Object>();
            return proxy(PreparedStatement.class, (self, method, args) -> switch (method.getName()) {
                case "setObject", "setString", "setLong", "setInt" -> { values.put((Integer) args[0], args[1]); yield null; }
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
            if (sql.startsWith("with current_company as (")) {
                assertEquals("prepare projection", events.getLast());
                events.add("read projection");
                assertTrue(sql.contains("co.tenant_id = ?::uuid and co.tenant_id = iam.current_tenant()"));
                assertTrue(sql.contains("co.id = ?::uuid and co.state = 'ACTIVE'"));
                assertTrue(sql.contains("(d.tenant_id, d.company_id) = (co.tenant_id, co.id)"));
                var department = Map.of("kind", (short) 1, "id", DEPARTMENT,
                        "name", "Synthetic department " + scope.label());
                if (sql.contains("union all")) {
                    assertEquals(Map.of(1, scope.tenant(), 2, scope.company(), 3, 2, 4, 2), values);
                    var company = Map.of("kind", (short) 0, "id", scope.company(),
                            "name", "Synthetic company " + scope.label());
                    return resultSet(List.of(company, department));
                }
                assertEquals(Map.of(1, scope.tenant(), 2, scope.company(), 3, 2), values);
                return rows(department);
            }
            throw new AssertionError("Unexpected SQL: " + sql);
        }
    }

    private static ResultSet rows(Map<?, ?> row) {
        return resultSet(row == null ? List.of() : List.of(row));
    }

    private static ResultSet resultSet(List<? extends Map<?, ?>> rows) {
        var index = new int[] {-1};
        return proxy(ResultSet.class, (self, method, args) -> switch (method.getName()) {
            case "next" -> ++index[0] < rows.size();
            case "getObject", "getLong", "getBoolean", "getShort", "getString" -> rows.get(index[0]).get(args[0]);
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
