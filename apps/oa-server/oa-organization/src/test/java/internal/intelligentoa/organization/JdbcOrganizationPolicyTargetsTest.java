package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationCommandAuthority.Action.APPOINTMENT_END;
import static internal.intelligentoa.organization.OrganizationCommandAuthority.Action.ORG_DEACTIVATE;
import static internal.intelligentoa.organization.OrganizationCommandAuthority.Action.ORG_UPDATE;
import static internal.intelligentoa.organization.OrganizationTree.Kind.COMPANY;
import static internal.intelligentoa.organization.OrganizationTree.Kind.DEPARTMENT;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.organization.OrganizationCommandAuthority.NoDestination;
import internal.intelligentoa.organization.OrganizationCommandAuthority.RequiredDestination;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.CreateAppointment;
import internal.intelligentoa.organization.OrganizationCommands.CreateOrg;
import internal.intelligentoa.organization.OrganizationCommands.CreatePerson;
import internal.intelligentoa.organization.OrganizationCommands.DeactivateOrg;
import internal.intelligentoa.organization.OrganizationCommands.EndAppointment;
import internal.intelligentoa.organization.OrganizationCommands.UpdateOrg;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcOrganizationPolicyTargetsTest {
    private static final Actor ACTOR = new Actor(id(1), id(2), id(3), id(4), 5, 6, id(7));
    private static final UUID TENANT = ACTOR.tenant(), COMPANY_ID = id(10), DEPARTMENT_ID = id(11),
            STORED_PARENT = id(12), REQUESTED_PARENT = id(13), OTHER_COMPANY = id(14),
            PERSON = id(20), APPOINTMENT = id(21), OTHER_TENANT = id(30);
    private static final Instant END_AT = Instant.parse("2026-01-02T00:00:00Z");

    @Test void unsupportedCreatesDoNotQueryOrClassify() throws SQLException {
        var sql = new Jdbc();
        var resolver = new JdbcOrganizationPolicyTargets((c, actor, kind, id) -> {
            throw new AssertionError("Unsupported commands must not classify a resource");
        });
        for (var request : List.<OrganizationCommands.Command>of(
                new CreateOrg(COMPANY, null, REQUESTED_PARENT, "code", "Company"),
                new CreateOrg(DEPARTMENT, COMPANY_ID, REQUESTED_PARENT, "code", "Department"),
                new CreatePerson("p1", "Synthetic Person"),
                new CreateAppointment(new AppointmentLifecycle.CreateRequest(PERSON, COMPANY_ID, DEPARTMENT_ID,
                        id(22), false, END_AT, null)))) {
            assertNull(resolver.resolve(sql.connection, ACTOR, request), request.action().code());
        }
        sql.done();
    }

    @Test void nonRootCreationUsesIndependentScopeAndExactStoredParent() throws SQLException {
        var sql = new Jdbc().rows("department", REQUESTED_PARENT, department(REQUESTED_PARENT, COMPANY_ID, null));
        var resolver = new JdbcOrganizationPolicyTargets((c,a,kind,id) -> {
            assertSame(sql.connection, c); assertEquals("department", kind); assertEquals(REQUESTED_PARENT, id);
            return Level.L2;
        }, (c,a,company,parent,revision,time) -> {
            assertSame(sql.connection, c); assertEquals(ACTOR, a); assertEquals(COMPANY_ID, company);
            assertEquals(REQUESTED_PARENT, parent); assertEquals(77, revision); assertEquals(END_AT, time);
            return scope(a, id(51), company, parent, revision, true, END_AT, END_AT.plusSeconds(1));
        });
        var result = resolver.resolve(sql.connection, ACTOR, createDepartment(), 77L, END_AT);
        assertNotNull(result);
        assertEquals(OrganizationCommandAuthority.Action.ORG_CREATE, result.action()); assertEquals("PM-04", result.purpose());
        assertTarget(result.primary(), id(51), "org", COMPANY_ID, REQUESTED_PARENT, null, Level.L3);
        assertEquals(Set.of("kind", "company", "parent", "code", "name"), result.primary().fields());
        var dest = assertInstanceOf(RequiredDestination.class, result.destination()).target();
        assertTarget(dest, REQUESTED_PARENT, "org", COMPANY_ID, REQUESTED_PARENT, null, Level.L2);
        assertEquals(Set.of("parent"), dest.fields());
        sql.done();
    }

    @Test void wrongOrUnavailableParentDoesNotQueryCreationAuthority() throws SQLException {
        for (var rows : List.of(new Row[0], new Row[]{department(REQUESTED_PARENT, OTHER_COMPANY, null)},
                new Row[]{new Row(TENANT, REQUESTED_PARENT, COMPANY_ID, REQUESTED_PARENT, null, null, "DISABLED")})) {
            var sql = new Jdbc().rows("department", REQUESTED_PARENT, rows);
            var resolver = new JdbcOrganizationPolicyTargets((c,a,k,i) -> { throw new AssertionError("classification"); },
                    (c,a,co,p,r,t) -> { throw new AssertionError("scope lookup"); });
            assertNull(resolver.resolve(sql.connection, ACTOR, createDepartment(), 77L, END_AT));
            assertNull(resolver.resolve(sql.connection, ACTOR, new CreateOrg(DEPARTMENT, COMPANY_ID, null, "code", "Department"), 77L, END_AT));
            sql.done();
        }
    }

    @Test void missingExpiredOrMismatchedScopeDoesNotClassifyParentOrAllow() throws SQLException {
        var from = END_AT.minusSeconds(1); var until = END_AT.plusSeconds(1);
        var otherActor = new Actor(TENANT, ACTOR.account(), ACTOR.person(), ACTOR.appointment(), 0, 0, ACTOR.sessionId());
        var invalid = new JdbcOrganizationPolicyTargets.CreationScope[]{null,
                scope(otherActor, id(51), COMPANY_ID, REQUESTED_PARENT, 77L, true, from, until),
                scope(ACTOR, id(51), OTHER_COMPANY, REQUESTED_PARENT, 77L, true, from, until),
                scope(ACTOR, id(51), COMPANY_ID, STORED_PARENT, 77L, true, from, until),
                scope(ACTOR, REQUESTED_PARENT, COMPANY_ID, REQUESTED_PARENT, 77L, true, from, until),
                scope(ACTOR, id(51), COMPANY_ID, REQUESTED_PARENT, 76L, true, from, until),
                scope(ACTOR, id(51), COMPANY_ID, REQUESTED_PARENT, 77L, false, from, until),
                scope(ACTOR, id(51), COMPANY_ID, REQUESTED_PARENT, 77L, true, from, END_AT),
                scope(ACTOR, id(51), COMPANY_ID, REQUESTED_PARENT, 77L, true, until, until.plusSeconds(1))};
        for (var scope : invalid) {
            var sql = new Jdbc().rows("department", REQUESTED_PARENT, department(REQUESTED_PARENT, COMPANY_ID, null));
            var resolver = new JdbcOrganizationPolicyTargets((c,a,k,i) -> { throw new AssertionError("classification"); },
                    (c,a,co,p,r,t) -> scope);
            assertNull(resolver.resolve(sql.connection, ACTOR, createDepartment(), 77L, END_AT));
            sql.done();
        }
    }

    @Test void generatedReplayIdentityIsDistinctAndStillHasExactCurrentPlacement() throws SQLException {
        var sql = new Jdbc().rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, COMPANY_ID, REQUESTED_PARENT))
                .rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, COMPANY_ID, STORED_PARENT))
                .rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, OTHER_COMPANY, REQUESTED_PARENT));
        var resolver = new Classified(sql).resolver;
        var source = new LockedOrganizationAuthoritySource(resolver, (c,a) -> null, (c,a,x) -> null,
                (c,a,cmd,resource,eval) -> { assertEquals(DEPARTMENT_ID, resource); return true; });
        var primary = new Target(TENANT, id(51), "org", COMPANY_ID, REQUESTED_PARENT, null, Level.L3, true, false, Set.of("name"));
        var verified = new OrganizationCommandAuthority.VerifiedActor(TENANT, ACTOR.account(), ACTOR.person(), ACTOR.appointment(),
                COMPANY_ID, REQUESTED_PARENT, new OrganizationCommandAuthority.Epochs(6, 5, 0, 0, 0));
        var command = new OrganizationCommandAuthority.Command(OrganizationCommandAuthority.Action.ORG_CREATE,
                "PM-04", primary, NoDestination.INSTANCE);
        var ev = new OrganizationAuthorityAdapter.Evaluation(verified, command, null, END_AT, 77L);
        assertFalse(source.canSeeEffect(sql.connection, ACTOR, createDepartment(), id(51), ev));
        assertFalse(source.canSeeEffect(sql.connection, ACTOR, createDepartment(), REQUESTED_PARENT, ev));
        assertTrue(source.canSeeEffect(sql.connection, ACTOR, createDepartment(), DEPARTMENT_ID, ev));
        assertFalse(source.canSeeEffect(sql.connection, ACTOR, createDepartment(), DEPARTMENT_ID, ev));
        assertFalse(source.canSeeEffect(sql.connection, ACTOR, createDepartment(), DEPARTMENT_ID, ev));
        sql.done();
    }

    private static CreateOrg createDepartment() { return new CreateOrg(DEPARTMENT, COMPANY_ID, REQUESTED_PARENT, "code", "Department"); }

    private static JdbcOrganizationPolicyTargets.CreationScope scope(Actor actor, UUID id, UUID company, UUID parent,
                                                                     long revision, boolean approved, Instant from, Instant until) {
        return new JdbcOrganizationPolicyTargets.CreationScope(actor, id, company, parent, revision, Level.L3, approved, from, until);
    }

    @Test void sameRootCompanyRenameUsesExactCurrentCompanyAndNoDestination() throws SQLException {
        var sql = new Jdbc().rows("company", COMPANY_ID, company(null));
        var resolver = new Classified(sql);
        var result = resolver.resolve(new UpdateOrg(COMPANY_ID, 0L, COMPANY, null, "new", "Renamed"));
        assertNotNull(result);
        assertEquals(ORG_UPDATE, result.action());
        assertSame(NoDestination.INSTANCE, result.destination());
        assertTarget(result.primary(), COMPANY_ID, "org", COMPANY_ID, null, null, Level.L1);
        assertEquals(Set.of("name", "code", "parent"), result.primary().fields());
        assertEquals(List.of(new Classification("company", COMPANY_ID)), resolver.calls);
        sql.done();
    }

    @Test void departmentDeactivateUsesStoredCompanyWithoutResolvingItsParent() throws SQLException {
        var sql = new Jdbc().rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, OTHER_COMPANY, STORED_PARENT));
        var resolver = new Classified(sql);
        var result = resolver.resolve(new DeactivateOrg(DEPARTMENT_ID, 0L, DEPARTMENT));
        assertNotNull(result);
        assertEquals(ORG_DEACTIVATE, result.action());
        assertSame(NoDestination.INSTANCE, result.destination());
        assertTarget(result.primary(), DEPARTMENT_ID, "org", OTHER_COMPANY, DEPARTMENT_ID, null, Level.L1);
        assertEquals(Set.of("state"), result.primary().fields());
        assertEquals(List.of(new Classification("department", DEPARTMENT_ID)), resolver.calls);
        sql.done();
    }

    @Test void missingOrDisabledOrganizationCannotSupplyAPrimaryTarget() throws SQLException {
        var sql = new Jdbc().rows("department", DEPARTMENT_ID)
                .rows("department", DEPARTMENT_ID,
                        new Row(TENANT, DEPARTMENT_ID, COMPANY_ID, DEPARTMENT_ID, null, null, "DISABLED"));
        var resolver = new Classified(sql);
        assertUnresolvedPrimary(resolver.resolve(moveDepartment(null)));
        assertUnresolvedPrimary(resolver.resolve(new DeactivateOrg(DEPARTMENT_ID, 0L, DEPARTMENT)));
        assertTrue(resolver.calls.isEmpty(), "Missing or disabled targets must not be classified");
        sql.done();
    }

    @Test void suppliedDepartmentParentIsAnIndependentlyClassifiedExactDestinationEvenWhenUnchanged() throws SQLException {
        for (UUID storedParent : List.of(STORED_PARENT, REQUESTED_PARENT)) {
            var sql = new Jdbc().rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, OTHER_COMPANY, storedParent))
                    .rows("department", REQUESTED_PARENT, department(REQUESTED_PARENT, OTHER_COMPANY, null));
            var resolver = new Classified(sql);
            var result = resolver.resolve(moveDepartment(REQUESTED_PARENT));
            assertNotNull(result);
            assertEquals(ORG_UPDATE, result.action());
            assertTarget(result.primary(), DEPARTMENT_ID, "org", OTHER_COMPANY, DEPARTMENT_ID, null, Level.L1);
            var destination = assertInstanceOf(RequiredDestination.class, result.destination());
            assertTarget(destination.target(), REQUESTED_PARENT, "org", OTHER_COMPANY, REQUESTED_PARENT, null, Level.L2);
            assertEquals(2, resolver.calls.size());
            assertTrue(resolver.calls.contains(new Classification("department", DEPARTMENT_ID)));
            assertTrue(resolver.calls.contains(new Classification("department", REQUESTED_PARENT)));
            sql.done();
        }
    }

    @Test void missingOrWrongCompanyDestinationNeverBecomesNoDestination() throws SQLException {
        var missing = new Jdbc().rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, COMPANY_ID, STORED_PARENT))
                .rows("department", REQUESTED_PARENT);
        assertUnresolvedDestination(new Classified(missing).resolve(moveDepartment(REQUESTED_PARENT)));
        missing.done();

        var wrongCompany = new Jdbc().rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, COMPANY_ID, STORED_PARENT))
                .rows("department", REQUESTED_PARENT, department(REQUESTED_PARENT, OTHER_COMPANY, null));
        assertUnresolvedDestination(new Classified(wrongCompany).resolve(moveDepartment(REQUESTED_PARENT)));
        wrongCompany.done();
    }

    @Test void unclassifiedDestinationRemainsRequiredAndUnresolved() throws SQLException {
        var sql = new Jdbc().rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, COMPANY_ID, STORED_PARENT))
                .rows("department", REQUESTED_PARENT, department(REQUESTED_PARENT, COMPANY_ID, null));
        var resolver = new JdbcOrganizationPolicyTargets((c, actor, kind, id) -> DEPARTMENT_ID.equals(id) ? Level.L1 : null);
        assertUnresolvedDestination(resolver.resolve(sql.connection, ACTOR, moveDepartment(REQUESTED_PARENT)));
        sql.done();
    }

    @Test void unresolvedRootPlacementCannotAuthorizeCompanyAttachOrDetachToRoot() throws SQLException {
        var root = new Jdbc().rows("company", COMPANY_ID, company(null));
        assertNull(new Classified(root).resolve(new UpdateOrg(COMPANY_ID, 0L, COMPANY, REQUESTED_PARENT, "co", "Company")));
        root.done();

        var child = new Jdbc().rows("department", DEPARTMENT_ID, department(DEPARTMENT_ID, COMPANY_ID, STORED_PARENT));
        assertNull(new Classified(child).resolve(moveDepartment(null)));
        child.done();
    }

    @Test void endAppointmentUsesStoredPersonAndScopeAndRequiresAnActiveRow() throws SQLException {
        var sql = new Jdbc().rows("appointment", APPOINTMENT, appointment("ACTIVE"))
                .rows("appointment", APPOINTMENT, appointment("ENDED"));
        var resolver = new Classified(sql);
        var request = new EndAppointment(APPOINTMENT, 0L, END_AT);
        var active = resolver.resolve(request);
        assertNotNull(active);
        assertEquals(APPOINTMENT_END, active.action());
        assertSame(NoDestination.INSTANCE, active.destination());
        assertTarget(active.primary(), APPOINTMENT, "appointment", OTHER_COMPANY, DEPARTMENT_ID, PERSON, Level.L1);
        assertEquals(Set.of("state", "validTo"), active.primary().fields());
        assertUnresolvedPrimary(resolver.resolve(request));
        assertEquals(List.of(new Classification("appointment", APPOINTMENT)), resolver.calls);
        sql.done();
    }

    @Test void corruptTenantIdentityOrDuplicateRowsAreSqlErrorsNotCleanAbsence() {
        var crossTenant = new Jdbc().rows("company", COMPANY_ID,
                new Row(OTHER_TENANT, COMPANY_ID, COMPANY_ID, null, null, null, "ACTIVE"));
        assertThrows(SQLException.class,
                () -> new Classified(crossTenant).resolve(new DeactivateOrg(COMPANY_ID, 0L, COMPANY)));
        crossTenant.done();

        var wrongId = new Jdbc().rows("department", DEPARTMENT_ID, department(STORED_PARENT, COMPANY_ID, null));
        assertThrows(SQLException.class,
                () -> new Classified(wrongId).resolve(new DeactivateOrg(DEPARTMENT_ID, 0L, DEPARTMENT)));
        wrongId.done();

        var duplicate = new Jdbc().rows("appointment", APPOINTMENT, appointment("ACTIVE"), appointment("ACTIVE"));
        assertThrows(SQLException.class, () -> new Classified(duplicate).resolve(new EndAppointment(APPOINTMENT, 0L, END_AT)));
        duplicate.done();
    }

    private static void assertUnresolvedDestination(OrganizationCommandAuthority.Command result) {
        if (result != null) assertNull(assertInstanceOf(RequiredDestination.class, result.destination()).target());
    }

    private static void assertUnresolvedPrimary(OrganizationCommandAuthority.Command result) {
        if (result != null) assertNull(result.primary());
    }

    private static void assertTarget(Target target, UUID id, String kind, UUID company, UUID department, UUID person,
                                     Level level) {
        assertNotNull(target);
        assertEquals(TENANT, target.tenantId());
        assertEquals(id, target.id());
        assertEquals(kind, target.kind());
        assertEquals(company, target.companyId());
        assertEquals(department, target.departmentId());
        assertEquals(person, target.ownerPersonId());
        assertEquals(level, target.level());
        assertTrue(target.current());
        assertFalse(target.selfEligible());
    }

    private static UpdateOrg moveDepartment(UUID parent) {
        return new UpdateOrg(DEPARTMENT_ID, 0L, DEPARTMENT, parent, "dept", "Department");
    }

    private static UUID id(long n) { return new UUID(0, n); }

    private static Row company(UUID parent) { return new Row(TENANT, COMPANY_ID, COMPANY_ID, null, null, parent, "ACTIVE"); }

    private static Row department(UUID id, UUID company, UUID parent) {
        return new Row(TENANT, id, company, id, null, parent, "ACTIVE");
    }

    private static Row appointment(String state) {
        return new Row(TENANT, APPOINTMENT, OTHER_COMPANY, DEPARTMENT_ID, PERSON, null, state);
    }

    private record Classification(String kind, UUID id) {}

    private static final class Classified {
        private final Jdbc sql;
        private final List<Classification> calls = new ArrayList<>();
        private final JdbcOrganizationPolicyTargets resolver;

        private Classified(Jdbc sql) {
            this.sql = sql;
            resolver = new JdbcOrganizationPolicyTargets((c, actor, kind, id) -> {
                assertSame(sql.connection, c);
                assertSame(ACTOR, actor);
                calls.add(new Classification(kind, id));
                return REQUESTED_PARENT.equals(id) ? Level.L2 : Level.L1;
            });
        }

        OrganizationCommandAuthority.Command resolve(OrganizationCommands.Command request) throws SQLException {
            return resolver.resolve(sql.connection, ACTOR, request);
        }
    }

    private record Row(UUID tenant, UUID id, UUID company, UUID department, UUID person, UUID parent, String state) {
        UUID uuid(String label) {
            return switch (label) {
                case "tenant_id" -> tenant;
                case "id" -> id;
                case "company_id" -> company;
                case "department_id" -> department;
                case "person_id" -> person;
                case "parent_id" -> parent;
                default -> throw new AssertionError("Unexpected UUID column " + label);
            };
        }
    }

    private record Query(String table, UUID id, List<Row> rows) {}

    /** Every execution consumes a scripted read; each statement, binding map and cursor is fresh. */
    private static final class Jdbc {
        private final ArrayDeque<Query> queries = new ArrayDeque<>();
        private int openStatements, openResults;
        private final Connection connection = proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
            case "getAutoCommit" -> false;
            case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
            case "prepareStatement" -> prepare((String) a[0]);
            default -> throw new AssertionError("Unexpected JDBC connection method " + m.getName());
        });

        Jdbc rows(String table, UUID id, Row... rows) {
            queries.add(new Query(table, id, List.of(rows)));
            return this;
        }

        void done() {
            assertTrue(queries.isEmpty(), () -> "Unexecuted reads: " + queries);
            assertEquals(0, openStatements, "Prepared statements must close");
            assertEquals(0, openResults, "Result sets must close");
        }

        private PreparedStatement prepare(String text) {
            var sql = text.strip().toLowerCase(Locale.ROOT).replaceAll("\\s+", " ");
            assertFalse(queries.isEmpty(), () -> "Unexpected SQL: " + sql);
            assertTrue(sql.startsWith("select "), sql);
            assertTrue(sql.chars().filter(c -> c == '?').count() >= 2, sql);
            openStatements++;
            var bindings = new HashMap<Integer, Object>();
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "setObject" -> { bindings.put((Integer) a[0], a[1]); yield null; }
                case "executeQuery" -> {
                    assertNull(a, "Query must execute the prepared SQL without a SQL argument");
                    var query = queries.poll();
                    assertNotNull(query, () -> "Unexpected query execution: " + sql);
                    assertTrue(sql.contains(" from iam." + query.table() + " "), sql);
                    assertEquals(TENANT, bindings.get(1), "Actor tenant binding");
                    assertEquals(query.id(), bindings.get(2), "Exact lookup ID binding");
                    yield resultSet(query.rows());
                }
                case "close" -> { openStatements--; yield null; }
                default -> throw new AssertionError("Unexpected JDBC statement method " + m.getName());
            });
        }

        private ResultSet resultSet(List<Row> rows) {
            openResults++;
            int[] index = {-1};
            return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
                case "next" -> ++index[0] < rows.size();
                case "getObject" -> {
                    assertEquals(2, a.length, "Read UUIDs by label and explicit type");
                    assertSame(UUID.class, a[1]);
                    yield rows.get(index[0]).uuid((String) a[0]);
                }
                case "getString" -> {
                    assertEquals("state", a[0]);
                    yield rows.get(index[0]).state();
                }
                case "getLong" -> { assertEquals("row_version", a[0]); yield 0L; }
                case "wasNull" -> false;
                case "close" -> { openResults--; yield null; }
                default -> throw new AssertionError("Unexpected JDBC result method " + m.getName());
            });
        }
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
