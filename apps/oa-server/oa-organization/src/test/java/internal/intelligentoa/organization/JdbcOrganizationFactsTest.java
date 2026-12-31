package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.CreatePerson;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcOrganizationFactsTest {
    private static final Actor ACTOR = new Actor(id(1), id(2), id(3), id(4), 7, 13, id(99));
    private static final UUID TENANT = ACTOR.tenant(), COMPANY = id(10), DEPARTMENT = id(11), POSITION = id(12);
    private static final UUID PERSON = id(20), APPOINTMENT = id(30), ACCOUNT = id(40);
    private static final OffsetDateTime FROM = OffsetDateTime.parse("2026-01-01T00:00:00.000001Z");
    private static final OffsetDateTime NOW = FROM.plusNanos(1_000);
    private final JdbcOrganizationFacts facts = new JdbcOrganizationFacts();

    @Test void bindingMustMatchAndCannotTurnRlsFailureIntoAnEmptySnapshot() throws Exception {
        var wrong = new Jdbc().rows("iam.current_tenant() as tenant_id", List.of(TENANT), row("tenant_id", id(2)));
        assertThrows(SQLException.class, () -> facts.tree(wrong.connection, ACTOR));
        wrong.done();
        var missing = new Jdbc().rows("iam.current_tenant() as tenant_id", List.of(TENANT));
        assertThrows(SQLException.class, () -> facts.account(missing.connection, ACTOR, ACCOUNT));
        missing.done();
        var autoCommit = new Jdbc(); autoCommit.autoCommit = true;
        assertThrows(SQLException.class, () -> facts.appointments(autoCommit.connection, ACTOR, PERSON));
        autoCommit.done();
        var absent = new Jdbc().bound().rows("from iam.account", List.of(TENANT, ACCOUNT));
        assertNull(facts.account(absent.connection, ACTOR, ACCOUNT));
        absent.done();
    }

    @Test void treeUsesCombinedSentinelAndIncludesDisabledNodes() throws Exception {
        var sql = new Jdbc().bound().tree(node(COMPANY, null), row("tenant_id", TENANT, "id", DEPARTMENT,
                "kind", "DEPARTMENT", "company_id", COMPANY, "parent_id", null, "code", "retired", "name", "Retired",
                "state", "DISABLED", "row_version", 5L));
        var tree = facts.tree(sql.connection, ACTOR);
        assertEquals(COMPANY, tree.create(OrganizationTree.Kind.DEPARTMENT, id(100), COMPANY, null, "new", "New").company());
        assertThrows(Failure.class, () -> tree.create(OrganizationTree.Kind.DEPARTMENT, id(100), COMPANY, null, "retired", "New"));
        assertTrue(sql.lastSql.contains("union all"));
        assertTrue(sql.lastSql.contains("from iam.department"));
        sql.done();

        var broken = new Jdbc().bound().tree(node(COMPANY, DEPARTMENT), node(DEPARTMENT, COMPANY));
        assertThrows(SQLException.class, () -> facts.tree(broken.connection, ACTOR));
        broken.done();
        var limit = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < JdbcOrganizationFacts.TREE_CAP; i++) limit.add(node(id(1_000L + i), null));
        var exactly = new Jdbc().bound().tree(limit);
        assertEquals(id(1_000), facts.tree(exactly.connection, ACTOR)
                .update(OrganizationTree.Kind.COMPANY, id(1_000), 0, null, "still-unique", "Company").id());
        exactly.done();
        limit.add(node(id(10_000), null));
        var overflow = new Jdbc().bound().tree(limit);
        assertThrows(SQLException.class, () -> facts.tree(overflow.connection, ACTOR));
        overflow.done();
    }

    @Test void personDirectoryReadsAvailabilityAndExactEffectiveEndWithoutCopyingFlags() throws Exception {
        var sql = new Jdbc().bound().rows("from iam.tenant", List.of(TENANT), tenantRow(NOW)).clock(NOW)
                .rows("as key_exists", List.of(TENANT, PERSON, TENANT, "literal '?"),
                        row("key_exists", true, "number_exists", false));
        assertEquals(new PersonRegistration.Availability(TENANT, false, true, false),
                facts.directory(sql.connection, ACTOR).observe(TENANT, PERSON, "literal '?"));
        assertFalse(sql.lastSql.contains("literal"));
        sql.done();
    }

    @Test void closureJdbcFailureReachesPlansAsOriginalSQLExceptionNotDomainPrecondition() throws Exception {
        var original = new SQLException("fixture database failure", "08006");
        var sql = new Jdbc().failure("iam.current_tenant() as tenant_id", List.of(TENANT), original);
        var plans = new OrganizationMutationPlans(facts, new JdbcOrganizationWrites(), () -> PERSON);
        assertSame(original, assertThrows(SQLException.class, () ->
                plans.prepare(sql.connection, ACTOR, new CreatePerson("P001", "Synthetic"))));
        sql.done();
    }

    @Test void clockRequiresBoundTenantAndRejectsNotExactOrInfiniteTimestamps() throws Exception {
        var good = new Jdbc().clock(NOW);
        assertEquals(NOW.toInstant(), facts.asOf(good.connection));
        good.done();
        for (var bad : List.of(NOW.plusNanos(1), OffsetDateTime.MAX, OffsetDateTime.MIN)) {
            var sql = new Jdbc().clock(bad);
            assertThrows(SQLException.class, () -> facts.asOf(sql.connection));
            sql.done();
        }
        var unbound = new Jdbc().rows("pg_catalog.clock_timestamp()", List.of(), row("tenant_id", null, "as_of", NOW));
        assertThrows(SQLException.class, () -> facts.asOf(unbound.connection));
        unbound.done();
    }

    @Test void appointmentHistoryIsAcrossCompaniesAndStatesAndRejectsTruncation() throws Exception {
        var ended = appointment(APPOINTMENT, PERSON, COMPANY, "ENDED", NOW);
        var active = appointment(id(31), PERSON, id(101), "ACTIVE", null);
        var sql = new Jdbc().bound().appointments(List.of(ended, active));
        var result = facts.appointments(sql.connection, ACTOR, PERSON);
        assertEquals(2, result.rows().size());
        assertEquals(AppointmentLifecycle.AppointmentState.ENDED, result.rows().getFirst().state());
        assertEquals(id(101), result.rows().getLast().companyId());
        assertFalse(sql.lastSql.contains("and company_id"));
        assertFalse(sql.lastSql.contains("and state"));
        sql.done();

        var exactRows = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < JdbcOrganizationFacts.APPOINTMENT_CAP; i++) {
            exactRows.add(appointment(id(100L + i), PERSON, COMPANY, "ACTIVE", null));
        }
        var exactly = new Jdbc().bound().appointments(exactRows);
        assertEquals(JdbcOrganizationFacts.APPOINTMENT_CAP, facts.appointments(exactly.connection, ACTOR, PERSON).rows().size());
        exactly.done();
        exactRows.add(active);
        var overflow = new Jdbc().bound().appointments(exactRows);
        assertThrows(SQLException.class, () -> facts.appointments(overflow.connection, ACTOR, PERSON));
        overflow.done();
        var empty = new Jdbc().bound().appointments(List.of());
        assertTrue(facts.appointments(empty.connection, ACTOR, PERSON).rows().isEmpty());
        empty.done();
    }

    @Test void distinguishesCorruptRowsFromCleanAbsence() throws Exception {
        var wrongPerson = new Jdbc().bound().appointments(List.of(appointment(APPOINTMENT, id(500), COMPANY, "ACTIVE", null)));
        assertThrows(SQLException.class, () -> facts.appointments(wrongPerson.connection, ACTOR, PERSON));
        wrongPerson.done();
        var endedWithoutEnd = new Jdbc().bound().appointments(List.of(appointment(APPOINTMENT, PERSON, COMPANY, "ENDED", null)));
        assertThrows(SQLException.class, () -> facts.appointments(endedWithoutEnd.connection, ACTOR, PERSON));
        endedWithoutEnd.done();
        var nullFlag = appointment(APPOINTMENT, PERSON, COMPANY, "ACTIVE", null); nullFlag.put("primary_flag", null);
        var malformed = new Jdbc().bound().appointments(List.of(nullFlag));
        assertThrows(SQLException.class, () -> facts.appointments(malformed.connection, ACTOR, PERSON));
        malformed.done();
        var duplicate = new Jdbc().bound().rows("from iam.appointment", List.of(TENANT, APPOINTMENT),
                appointment(APPOINTMENT, PERSON, COMPANY, "ACTIVE", null), appointment(APPOINTMENT, PERSON, COMPANY, "ACTIVE", null));
        assertThrows(SQLException.class, () -> facts.appointment(duplicate.connection, ACTOR, APPOINTMENT));
        duplicate.done();
        var absent = new Jdbc().bound().rows("from iam.appointment", List.of(TENANT, APPOINTMENT));
        assertNull(facts.appointment(absent.connection, ACTOR, APPOINTMENT));
        absent.done();
    }

    @Test void ownershipUsesStoredCompanyAndStateRatherThanRequestImpliedRelationships() throws Exception {
        var sql = new Jdbc().bound().rows("from iam.tenant", List.of(TENANT), tenantRow(null))
                .rows("from iam.person", List.of(TENANT, PERSON), directory(PERSON, null, "ACTIVE"))
                .rows("from iam.company", List.of(TENANT, COMPANY), directory(COMPANY, null, "ACTIVE"))
                .rows("from iam.department", List.of(TENANT, DEPARTMENT), directory(DEPARTMENT, id(99), "ACTIVE"))
                .rows("from iam.position", List.of(TENANT, POSITION), directory(POSITION, COMPANY, "DISABLED"));
        var request = new AppointmentLifecycle.CreateRequest(PERSON, COMPANY, DEPARTMENT, POSITION, false, NOW.toInstant(), null);
        var ownership = facts.ownership(sql.connection, ACTOR, request);
        assertEquals(id(99), ownership.department().companyId());
        assertEquals(AppointmentLifecycle.DirectoryState.DISABLED, ownership.position().state());
        assertThrows(Failure.class, () -> AppointmentLifecycle.create(new AppointmentLifecycle.Context(TENANT, NOW.toInstant()),
                APPOINTMENT, request, ownership, new AppointmentLifecycle.PersonAppointments(TENANT, PERSON, List.of())));
        sql.done();
    }

    @Test void v001GuardsAndUnknownEvidenceBlockAndTrustedPortUsesSameConnection() throws Exception {
        var row = new AccountLifecycle.Account(TENANT, ACCOUNT, PERSON, "synthetic", "fixture", AccountLifecycle.State.DISABLED, 2, 9);
        var sql = new Jdbc().bound().rows("from iam.person", List.of(TENANT, PERSON), directory(PERSON, null, "ACTIVE"))
                .rows("from iam.account", List.of(TENANT, PERSON, ACCOUNT), row("present", true));
        assertThrows(Failure.class, () -> facts.accountPreconditions(sql.connection, ACTOR).requireEligibleReactivation(row));
        sql.done();
        var defaultBlocked = new Jdbc().bound();
        assertThrows(Failure.class, () -> facts.accountPreconditions(defaultBlocked.connection, ACTOR).requireHandoverTracking(row));
        defaultBlocked.done();
        var company = new OrganizationTree.Node(TENANT, OrganizationTree.Kind.COMPANY, COMPANY, null, null,
                "c", "Company", OrganizationTree.State.ACTIVE, 5);
        var noPosition = new Jdbc().bound().rows("from iam.appointment", List.of(TENANT, COMPANY), row("present", false))
                .rows("from iam.position", List.of(TENANT, COMPANY), row("present", false));
        assertThrows(Failure.class, () -> facts.deactivation(noPosition.connection, ACTOR).assertCanDeactivate(company));
        noPosition.done();
        var handoffSql = new Jdbc().bound().bound();
        var appointment = new AppointmentLifecycle.Appointment(TENANT, APPOINTMENT, PERSON, COMPANY, DEPARTMENT,
                POSITION, true, FROM.toInstant(), null, AppointmentLifecycle.AppointmentState.ACTIVE, 2);
        var handoff = new AppointmentLifecycle.VerifiedHandoff(id(100), TENANT, APPOINTMENT, 2, NOW.toInstant());
        assertNull(facts.handoff(handoffSql.connection, ACTOR).verify(appointment, NOW.toInstant()));
        var trusted = new JdbcOrganizationFacts(new JdbcOrganizationFacts.ExternalEvidence() {
            @Override public AppointmentLifecycle.VerifiedHandoff verifiedAppointmentHandoff(Connection c, Actor actor,
                    AppointmentLifecycle.Appointment current, Instant endAt) {
                assertSame(handoffSql.connection, c);
                assertSame(ACTOR, actor);
                assertSame(appointment, current);
                assertEquals(handoff.effectiveEnd(), endAt);
                return handoff;
            }
        });
        assertSame(handoff, trusted.handoff(handoffSql.connection, ACTOR).verify(appointment, NOW.toInstant()));
        handoffSql.done();
    }

    private static Map<String, Object> tenantRow(OffsetDateTime end) {
        return row("id", TENANT, "state", "ACTIVE", "effective_from", FROM, "effective_to", end);
    }

    private static Map<String, Object> node(UUID id, UUID parent) {
        return row("tenant_id", TENANT, "id", id, "kind", "COMPANY", "company_id", null, "parent_id", parent,
                "code", "company-" + id, "name", "Company", "state", "ACTIVE", "row_version", 0L);
    }

    private static Map<String, Object> directory(UUID id, UUID company, String state) {
        return row("tenant_id", TENANT, "id", id, "company_id", company, "state", state);
    }

    private static Map<String, Object> appointment(UUID id, UUID person, UUID company, String state, OffsetDateTime to) {
        return row("tenant_id", TENANT, "id", id, "person_id", person, "company_id", company, "department_id", DEPARTMENT,
                "position_id", POSITION, "primary_flag", true, "state", state, "valid_from", FROM, "valid_to", to, "row_version", 2L);
    }

    private static UUID id(long n) { return new UUID(0, n); }
    private static Map<String, Object> row(Object... pairs) {
        var result = new HashMap<String, Object>();
        for (int i = 0; i < pairs.length; i += 2) result.put((String) pairs[i], pairs[i + 1]);
        return result;
    }

    private record Query(String fragment, List<?> args, List<Map<String, Object>> rows, SQLException failure) {}
    private static final class Jdbc {
        private final ArrayDeque<Query> queue = new ArrayDeque<>();
        private int openStatements, openResults;
        private boolean autoCommit;
        private String lastSql;
        private final Connection connection = proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
            case "getAutoCommit" -> autoCommit;
            case "prepareStatement" -> prepared((String) a[0]);
            default -> throw new AssertionError(m.getName());
        });

        Jdbc bound() { return rows("iam.current_tenant() as tenant_id", List.of(TENANT), row("tenant_id", TENANT)); }
        Jdbc clock(OffsetDateTime time) { return rows("pg_catalog.clock_timestamp()", List.of(), row("tenant_id", TENANT, "as_of", time)); }
        @SafeVarargs final Jdbc tree(Map<String, Object>... rows) { return tree(List.of(rows)); }
        Jdbc tree(List<Map<String, Object>> rows) {
            queue.add(new Query("from iam.company", List.of(TENANT, TENANT, JdbcOrganizationFacts.TREE_CAP + 1), rows, null)); return this;
        }
        Jdbc appointments(List<Map<String, Object>> rows) {
            queue.add(new Query("from iam.appointment", List.of(TENANT, PERSON, JdbcOrganizationFacts.APPOINTMENT_CAP + 1), rows, null)); return this;
        }
        @SafeVarargs final Jdbc rows(String fragment, List<?> args, Map<String, Object>... rows) {
            queue.add(new Query(fragment, args, List.of(rows), null)); return this;
        }
        Jdbc failure(String fragment, List<?> args, SQLException failure) {
            queue.add(new Query(fragment, args, List.of(), failure)); return this;
        }
        void done() {
            assertTrue(queue.isEmpty(), "expected all JDBC queries");
            assertEquals(0, openStatements, "all statements must close");
            assertEquals(0, openResults, "all result sets must close");
        }

        private PreparedStatement prepared(String sql) {
            lastSql = sql;
            assertFalse(sql.toLowerCase().contains("select *"), sql);
            assertTrue(sql.contains("iam.current_tenant()"), sql);
            var query = queue.remove();
            assertTrue(sql.contains(query.fragment), sql);
            if (sql.contains("from iam.")) assertTrue(sql.contains(" = ?"), sql);
            openStatements++;
            var actual = new HashMap<Integer, Object>();
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "setObject" -> { actual.put((Integer) a[0], a[1]); yield null; }
                case "executeQuery" -> {
                    assertEquals(query.args.size(), actual.size());
                    assertEquals(query.args.size(), sql.chars().filter(c -> c == '?').count());
                    for (int i = 0; i < query.args.size(); i++) assertEquals(query.args.get(i), actual.get(i + 1));
                    if (query.failure != null) throw query.failure;
                    yield results(query.rows);
                }
                case "close" -> { openStatements--; yield null; }
                default -> throw new AssertionError(m.getName());
            });
        }

        private ResultSet results(List<Map<String, Object>> rows) {
            openResults++;
            return proxy(ResultSet.class, new InvocationHandler() {
                int index = -1;
                boolean wasNull;
                @Override public Object invoke(Object p, java.lang.reflect.Method m, Object[] a) {
                    return switch (m.getName()) {
                        case "next" -> ++index < rows.size();
                        case "close" -> { openResults--; yield null; }
                        case "wasNull" -> wasNull;
                        case "getObject" -> ((Class<?>) a[1]).cast(column(a));
                        case "getString" -> (String) column(a);
                        case "getBoolean" -> { var value = (Boolean) column(a); yield value != null && value; }
                        case "getLong" -> { var value = column(a); yield value == null ? 0L : (Long) value; }
                        default -> throw new AssertionError(m.getName());
                    };
                }
                private Object column(Object[] a) {
                    var row = rows.get(index);
                    assertTrue(row.containsKey(a[0]), () -> "missing fixture column " + a[0]);
                    var value = row.get(a[0]);
                    wasNull = value == null;
                    return value;
                }
            });
        }
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
