package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.organization.JdbcOrganizationPolicyTargets.ResourceClassification;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

class JdbcAccountImpactTest {
    private static final UUID TENANT = id(1), ACCOUNT = id(10), PERSON = id(11), COMPANY = id(12), DEPT = id(13),
            OTHER_COMPANY = id(14), OTHER_DEPT = id(15), SAME_COMPANY_OTHER_DEPT = id(16);
    private static final Actor ACTOR = new Actor(TENANT, id(2), id(3), id(4), 5, 6, id(7));
    private static final ResourceClassification MUST_NOT_CLASSIFY = (c, actor, kind, id) -> {
        throw new AssertionError("No account classification without a complete nonempty footprint");
    };
    // Select only the projected IDs/state; pin the predicates and raw-row bounds to prevent extra
    // tenant, company, department or temporal filtering from silently hiding affected scopes.
    private static final String ACCOUNT_SQL = "select a.tenant_id, a.id, a.person_id, a.state from iam.account a "
            + "where a.tenant_id = ? and a.tenant_id = iam.current_tenant() and a.id = ? limit 2 for share of a nowait";
    private static final String APPOINTMENTS_SQL = "select ap.tenant_id, ap.id, ap.person_id, ap.company_id, "
            + "ap.department_id, ap.state from iam.appointment ap where ap.tenant_id = ? "
            + "and ap.tenant_id = iam.current_tenant() and ap.person_id = ? and ap.state = 'ACTIVE' limit 257";

    @Test void bothAccountStatesUseTheLockedOwnerAndIncludeEveryActiveDateWindow() throws SQLException {
        Instant past = Instant.parse("2000-01-01T00:00:00Z");
        Instant expired = Instant.parse("2001-01-01T00:00:00Z");
        Instant future = Instant.parse("2100-01-01T00:00:00Z");
        for (String state : List.of("ACTIVE", "DISABLED")) {
            var jdbc = new Jdbc().account(account(state)).appointmentTable(
                    new Dated(assignment(20, COMPANY, DEPT), past, null),
                    new Dated(assignment(21, COMPANY, DEPT), past, expired),
                    new Dated(assignment(22, OTHER_COMPANY, OTHER_DEPT), future, null),
                    new Dated(assignment(23, COMPANY, SAME_COMPANY_OTHER_DEPT), past, expired),
                    new Dated(new Row(TENANT, id(24), PERSON, id(25), id(26), "ENDED"), past, expired));
            var classifier = new Classifier(jdbc, Level.L2);
            assertEquals(List.of(target(COMPANY, DEPT), target(OTHER_COMPANY, OTHER_DEPT),
                    target(COMPANY, SAME_COMPANY_OTHER_DEPT)), jdbc.read(classifier));
            assertEquals(1, classifier.calls);
            jdbc.done();
        }
    }

    @Test void absentAccountOrNoActiveAppointmentsHasNoTargets() throws SQLException {
        var absent = new Jdbc().account();
        assertTrue(absent.read(MUST_NOT_CLASSIFY).isEmpty());
        absent.done();
        var unassigned = new Jdbc().account(account("ACTIVE")).appointments(List.of());
        assertTrue(unassigned.read(MUST_NOT_CLASSIFY).isEmpty());
        unassigned.done();
    }

    @Test void missingLevelReturnsNoTargetsEvenForMultipleScopes() throws SQLException {
        var jdbc = new Jdbc().account(account("ACTIVE")).appointments(List.of(
                assignment(20, COMPANY, DEPT), assignment(21, OTHER_COMPANY, OTHER_DEPT)));
        var classifier = new Classifier(jdbc, null);
        assertTrue(jdbc.read(classifier).isEmpty());
        assertEquals(1, classifier.calls);
        jdbc.done();
    }

    @Test void transactionAndAccountLockFailuresStopBeforeAnyScopeRead() {
        var auto = new Jdbc();
        auto.autoCommit = true;
        assertThrows(SQLException.class, () -> auto.read(MUST_NOT_CLASSIFY));
        auto.done();
        var repeatable = new Jdbc();
        repeatable.isolation = Connection.TRANSACTION_REPEATABLE_READ;
        assertThrows(SQLException.class, () -> repeatable.read(MUST_NOT_CLASSIFY));
        repeatable.done();
        var lockFailure = new SQLException("lock unavailable", "55P03");
        var locked = new Jdbc().accountFailure(lockFailure);
        assertSame(lockFailure, assertThrows(SQLException.class, () -> locked.read(MUST_NOT_CLASSIFY)));
        locked.done();
    }

    @Test void exactAccountMismatchDuplicateZeroOwnerAndUnexpectedStateAreErrors() {
        for (Row row : List.of(new Row(id(90), ACCOUNT, PERSON, null, null, "ACTIVE"),
                new Row(TENANT, id(90), PERSON, null, null, "ACTIVE"),
                new Row(TENANT, ACCOUNT, id(0), null, null, "ACTIVE"),
                new Row(TENANT, ACCOUNT, null, null, null, "ACTIVE"), account("DELETED"), account(null))) {
            var jdbc = new Jdbc().account(row);
            assertThrows(SQLException.class, () -> jdbc.read(MUST_NOT_CLASSIFY));
            jdbc.done();
        }
        var duplicate = new Jdbc().account(account("ACTIVE"), account("DISABLED"));
        assertThrows(SQLException.class, () -> duplicate.read(MUST_NOT_CLASSIFY));
        duplicate.done();
    }

    @Test void corruptAppointmentAfterAValidRowCannotYieldPartialTargets() {
        Row first = assignment(20, COMPANY, DEPT);
        for (Row row : List.of(first, assignment(20, OTHER_COMPANY, OTHER_DEPT), assignment(0, COMPANY, DEPT),
                assignment(21, id(0), DEPT), assignment(21, COMPANY, id(0)), assignment(21, COMPANY, null),
                new Row(id(90), id(21), PERSON, COMPANY, DEPT, "ACTIVE"),
                new Row(TENANT, id(21), ACTOR.person(), COMPANY, DEPT, "ACTIVE"),
                new Row(TENANT, id(21), PERSON, COMPANY, DEPT, "ENDED"))) {
            var jdbc = new Jdbc().account(account("ACTIVE")).appointments(List.of(first, row));
            assertThrows(SQLException.class, () -> jdbc.read(MUST_NOT_CLASSIFY));
            jdbc.done();
        }
    }

    @Test void rowLimitIsAppliedBeforeScopeDeduplication() throws SQLException {
        var atLimit = new Jdbc().account(account("ACTIVE")).appointments(assignments(256));
        var classifier = new Classifier(atLimit, Level.L2);
        assertEquals(List.of(target(COMPANY, DEPT)), atLimit.read(classifier));
        assertEquals(1, classifier.calls);
        atLimit.done();
        var overflow = new Jdbc().account(account("ACTIVE")).appointments(assignments(257));
        assertThrows(SQLException.class, () -> overflow.read(MUST_NOT_CLASSIFY));
        overflow.done();
    }

    @Test void resolverExposesAllAccountImpactScopesWithExactPrimaryActionAndPurpose() throws SQLException {
        var jdbc = new Jdbc().account(account("DISABLED")).appointments(List.of(
                assignment(20, COMPANY, DEPT), assignment(21, OTHER_COMPANY, OTHER_DEPT),
                assignment(22, COMPANY, DEPT)));
        var classifier = new Classifier(jdbc, Level.L2);
        var resolver = new JdbcOrganizationPolicyTargets(classifier);
        var request = new OrganizationCommands.UpdateAccount(ACCOUNT, 0L, AccountLifecycle.State.ACTIVE);
        var resolved = resolver.resolve(jdbc.connection, ACTOR, request);
        assertNotNull(resolved);
        assertEquals(OrganizationCommandAuthority.Action.ACCOUNT_UPDATE, resolved.action());
        assertEquals("PM-05", resolved.purpose());
        assertEquals(target(COMPANY, DEPT), resolved.primary());
        var impact = assertInstanceOf(OrganizationCommandAuthority.AccountImpact.class, resolved.destination());
        assertEquals(List.of(target(COMPANY, DEPT), target(OTHER_COMPANY, OTHER_DEPT)), impact.scopes());
        assertEquals(1, classifier.calls);
        jdbc.done();
    }

    private static Target target(UUID company, UUID dept) {
        return new Target(TENANT, ACCOUNT, "account", company, dept, PERSON, Level.L2, true, true, Set.of("state"));
    }

    private static UUID id(long n) { return new UUID(0, n); }
    private static Row account(String state) { return new Row(TENANT, ACCOUNT, PERSON, null, null, state); }
    private static Row assignment(long n, UUID company, UUID dept) {
        return new Row(TENANT, id(n), PERSON, company, dept, "ACTIVE");
    }
    private static List<Row> assignments(int count) {
        return IntStream.range(100, 100 + count).mapToObj(n -> assignment(n, COMPANY, DEPT)).toList();
    }

    private record Dated(Row row, Instant validFrom, Instant validTo) {}
    private record Row(UUID tenant, UUID id, UUID person, UUID company, UUID department, String state) {
        UUID uuid(String column) {
            return switch (column) {
                case "tenant_id" -> tenant;
                case "id" -> id;
                case "person_id" -> person;
                case "company_id" -> company;
                case "department_id" -> department;
                default -> throw new AssertionError("Unexpected UUID column " + column);
            };
        }
    }

    private static final class Classifier implements ResourceClassification {
        private final Jdbc jdbc;
        private final Level level;
        private int calls;

        private Classifier(Jdbc jdbc, Level level) { this.jdbc = jdbc; this.level = level; }

        @Override public Level level(Connection c, Actor actor, String kind, UUID exactId) {
            assertSame(jdbc.connection, c);
            assertSame(ACTOR, actor);
            assertEquals("account", kind);
            assertEquals(ACCOUNT, exactId);
            jdbc.done();
            assertEquals(1, ++calls);
            return level;
        }
    }

    private record Query(String sql, UUID exactId, List<Row> rows, SQLException error) {}

    private static final class Jdbc {
        private final ArrayDeque<Query> queries = new ArrayDeque<>();
        private boolean autoCommit;
        private int isolation = Connection.TRANSACTION_READ_COMMITTED;
        private int statements, cursors;
        private final Connection connection = proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
            case "getAutoCommit" -> autoCommit;
            case "getTransactionIsolation" -> isolation;
            case "prepareStatement" -> prepare((String) a[0]);
            default -> throw new AssertionError("Unexpected JDBC connection method " + m.getName());
        });

        Jdbc account(Row... rows) {
            queries.add(new Query(ACCOUNT_SQL, ACCOUNT, List.of(rows), null));
            return this;
        }

        Jdbc accountFailure(SQLException failure) {
            queries.add(new Query(ACCOUNT_SQL, ACCOUNT, List.of(), failure));
            return this;
        }

        Jdbc appointments(List<Row> rows) {
            queries.add(new Query(APPOINTMENTS_SQL, PERSON, rows, null));
            return this;
        }

        Jdbc appointmentTable(Dated... rows) {
            // Model the pinned SQL's state predicate; validity timestamps never participate.
            return appointments(List.of(rows).stream().map(Dated::row).filter(row -> "ACTIVE".equals(row.state())).toList());
        }

        List<Target> read(ResourceClassification classifier) throws SQLException {
            return JdbcAccountImpact.read(connection, ACTOR, ACCOUNT, classifier);
        }

        void done() {
            assertTrue(queries.isEmpty(), "All expected SQL has executed");
            assertEquals(0, statements, "All statements closed");
            assertEquals(0, cursors, "All cursors closed");
        }

        private PreparedStatement prepare(String sql) {
            var query = queries.poll();
            assertNotNull(query, () -> "Unexpected SQL: " + sql);
            assertEquals(0, statements, "Previous statement must close before the next read");
            assertEquals(query.sql(), sql.strip().replaceAll("\\s+", " "));
            statements++;
            Map<Integer, Object> bindings = new HashMap<>();
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "setObject" -> { bindings.put((Integer) a[0], a[1]); yield null; }
                case "executeQuery" -> {
                    assertNull(a, "Execute only the prepared query");
                    assertEquals(Map.of(1, TENANT, 2, query.exactId()), bindings);
                    if (query.error() != null) throw query.error();
                    yield results(query.rows());
                }
                case "close" -> { statements--; yield null; }
                default -> throw new AssertionError("Unexpected JDBC statement method " + m.getName());
            });
        }

        private ResultSet results(List<Row> rows) {
            int[] index = {-1};
            cursors++;
            return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
                case "next" -> ++index[0] < rows.size();
                case "getObject" -> {
                    assertEquals(2, a.length);
                    assertSame(UUID.class, a[1]);
                    yield rows.get(index[0]).uuid((String) a[0]);
                }
                case "getString" -> {
                    assertEquals("state", a[0]);
                    yield rows.get(index[0]).state();
                }
                case "close" -> { cursors--; yield null; }
                default -> throw new AssertionError("Unexpected JDBC result method " + m.getName());
            });
        }
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
