package internal.intelligentoa.organization;

import static internal.intelligentoa.authorization.AuthorizationPolicy.*;
import static internal.intelligentoa.organization.OrganizationCommandAuthority.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.organization.JdbcOrganizationPolicyTargets.PersonCreationScope;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.CreatePerson;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcPersonCreationTargetsTest {
    private static final UUID TENANT = id(1), COMPANY = id(7), ACTOR_DEPARTMENT = id(8), INTAKE = id(9), SCOPE = id(10), CREATED = id(11);
    private static final Actor ACTOR = new Actor(TENANT, id(2), id(3), id(4), 5, 6, id(12));
    private static final VerifiedActor VERIFIED = new VerifiedActor(TENANT, ACTOR.account(), ACTOR.person(), ACTOR.appointment(),
            COMPANY, ACTOR_DEPARTMENT, new Epochs(6, 5, 0, 0, 0));
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    private static final long REV = 42;
    private static final CreatePerson REQUEST = new CreatePerson("SYN-1", "Synthetic Person");
    private static final Map<String, Object> JOIN = Map.of("tenant_id", TENANT, "company_id", COMPANY, "department_id", INTAKE);

    @Test void sameCompanyIntakeMustComeFromIndependentEvidenceNotActorDepartment() throws SQLException {
        var db = new Jdbc(); db.rows = List.of(JOIN);
        var targets = targets((c,a,r,v,t) -> {
            assertSame(db.connection, c); assertEquals(ACTOR, a); assertEquals(REQUEST, r); assertEquals(REV, v); assertEquals(NOW, t);
            return scope(a, r, COMPANY, REV, true, NOW.plusSeconds(1));
        });
        assertNull(targets.resolve(db.connection, ACTOR, REQUEST, REV, NOW));
        var found = targets.resolve(db.connection, ACTOR, REQUEST, REV, NOW, COMPANY);
        assertNotNull(found); assertEquals(Action.PERSON_CREATE, found.action()); assertEquals("PM-05", found.purpose());
        assertEquals(new Target(TENANT, SCOPE, "person", COMPANY, INTAKE, null, Level.L3, true, false,
                Set.of("personNo", "name")), found.primary());
        assertEquals(REQUEST, assertInstanceOf(PersonIntake.class, found.destination()).approved());
        assertEquals(Map.of(1, COMPANY, 2, INTAKE, 3, TENANT, 4, NOW.atOffset(ZoneOffset.UTC), 5, NOW.atOffset(ZoneOffset.UTC)), db.binds.getFirst());
        for (String part : List.of("d.company_id = c.id", "t.id = iam.current_tenant()", "d.state = 'ACTIVE'", "for share of t nowait"))
            assertTrue(db.sql.getFirst().contains(part));
        assertFalse(db.sql.getFirst().contains("iam.person"));
    }

    @Test void missingWrongOrExpiredEvidenceDoesNotQueryDatabaseOrGuessOwnership() throws SQLException {
        var db = new Jdbc();
        var other = new Actor(TENANT, ACTOR.account(), ACTOR.person(), ACTOR.appointment(), 5, 6, id(99));
        for (var invalid : new PersonCreationScope[]{null, scope(other, REQUEST, COMPANY, REV, true, NOW.plusSeconds(1)),
                scope(ACTOR, REQUEST, id(99), REV, true, NOW.plusSeconds(1)),
                scope(ACTOR, new CreatePerson("SYN-2", "Synthetic Person"), COMPANY, REV, true, NOW.plusSeconds(1)),
                scope(ACTOR, REQUEST, COMPANY, REV - 1, true, NOW.plusSeconds(1)),
                scope(ACTOR, REQUEST, COMPANY, REV, true, NOW), scope(ACTOR, REQUEST, COMPANY, REV, false, NOW.plusSeconds(1))}) {
            assertNull(targets((c,a,r,v,t) -> invalid).resolve(db.connection, ACTOR, REQUEST, REV, NOW, COMPANY));
        }
        assertNull(targets((c,a,r,v,t) -> fail("no lookup for invalid payload")).resolve(db.connection, ACTOR,
                new CreatePerson("SYN-1", "\n"), REV, NOW, COMPANY));
        assertTrue(db.sql.isEmpty());
    }

    @Test void absentOrMismatchedIntakeDepartmentDoesNotProduceAuthority() throws SQLException {
        var targets = targets((c,a,r,v,t) -> scope(a,r,COMPANY,v,true,NOW.plusSeconds(1)));
        var db = new Jdbc(); assertNull(targets.resolve(db.connection, ACTOR, REQUEST, REV, NOW, COMPANY));
        for (var rows : List.of(List.of(JOIN, JOIN), List.of(Map.<String,Object>of("tenant_id", id(99), "company_id", COMPANY, "department_id", INTAKE)),
                List.of(Map.<String,Object>of("tenant_id", TENANT, "company_id", COMPANY, "department_id", ACTOR_DEPARTMENT)))) {
            db.rows = rows;
            assertThrows(SQLException.class, () -> targets.resolve(db.connection, ACTOR, REQUEST, REV, NOW, COMPANY));
        }
    }

    @Test void writeRequiresExactIntakeScopeAndFieldsAndCannotOverrideExplicitDeny() throws SQLException {
        var db = new Jdbc(); db.rows = List.of(JOIN);
        var command = targets((c,a,r,v,t) -> scope(a,r,COMPANY,v,true,NOW.plusSeconds(1)))
                .resolve(db.connection, ACTOR, REQUEST, REV, NOW, COMPANY);
        var rules = new ArrayList<Rule>(); rules.add(rule(false, Scope.DEPARTMENT, INTAKE, Set.of("personNo", "name")));
        var adapter = new OrganizationAuthorityAdapter(new OrganizationAuthorityAdapter.Source() {
            @Override public OrganizationAuthorityAdapter.Evaluation load(Connection c, Actor a, OrganizationCommands.Command r, UUID replay) {
                return new OrganizationAuthorityAdapter.Evaluation(VERIFIED, command, new Assignment(VERIFIED, true, true, rules), NOW, REV);
            }
            @Override public boolean canSeeEffect(Connection c, Actor a, OrganizationCommands.Command r, UUID replay,
                                                  OrganizationAuthorityAdapter.Evaluation e) { return fail("not a replay"); }
        });
        assertTrue(adapter.decide(db.connection, ACTOR, REQUEST, null).allowed());
        assertFalse(adapter.decide(db.connection, ACTOR, new CreatePerson(REQUEST.number(), "Unapproved value"), null).allowed());
        rules.add(rule(true, Scope.EXACT_RESOURCE, SCOPE, Set.of("name")));
        assertFalse(adapter.decide(db.connection, ACTOR, REQUEST, null).allowed());
        rules.clear(); rules.add(rule(false, Scope.DEPARTMENT, ACTOR_DEPARTMENT, Set.of("personNo", "name")));
        assertFalse(adapter.decide(db.connection, ACTOR, REQUEST, null).allowed());
        rules.clear(); rules.add(rule(false, Scope.DEPARTMENT, INTAKE, Set.of("personNo")));
        assertFalse(adapter.decide(db.connection, ACTOR, REQUEST, null).allowed());
    }

    @Test void replayChecksExactPersonWithoutReturningItsFieldsThenRequiresIndependentRead() throws SQLException {
        var db = new Jdbc(); db.rows = List.of(JOIN);
        var targets = targets((c,a,r,v,t) -> scope(a,r,COMPANY,v,true,NOW.plusSeconds(1)));
        var command = targets.resolve(db.connection, ACTOR, REQUEST, REV, NOW, COMPANY);
        var ev = new OrganizationAuthorityAdapter.Evaluation(VERIFIED, command, null, NOW, REV);
        var checks = new ArrayList<UUID>();
        var store = new LockedOrganizationAuthoritySource(targets, (c,a) -> null, (c,a,x) -> null,
                (c,a,r,result,e) -> { assertSame(db.connection, c); checks.add(result); return checks.size() == 1; });
        for (var nonEffect : List.of(SCOPE, COMPANY, INTAKE, ACTOR.person()))
            assertFalse(store.canSeeEffect(db.connection, ACTOR, REQUEST, nonEffect, ev));
        assertEquals(1, db.sql.size());
        db.rows = List.of(); assertFalse(store.canSeeEffect(db.connection, ACTOR, REQUEST, CREATED, ev));
        db.rows = List.of(Map.of("tenant_id", TENANT, "id", CREATED));
        assertTrue(store.canSeeEffect(db.connection, ACTOR, REQUEST, CREATED, ev));
        assertFalse(store.canSeeEffect(db.connection, ACTOR, REQUEST, CREATED, ev));
        assertEquals(List.of(CREATED, CREATED), checks);
        assertEquals(Map.of(1, TENANT, 2, CREATED, 3, REQUEST.number(), 4, REQUEST.name()), db.binds.getLast());
        for (String part : List.of("select p.tenant_id, p.id", "p.state = 'ACTIVE'", "p.row_version = 0", "p.person_no collate", "for share of p nowait"))
            assertTrue(db.sql.getLast().contains(part));
        db.rows = List.of(Map.of("tenant_id", id(99), "id", CREATED));
        assertThrows(SQLException.class, () -> store.canSeeEffect(db.connection, ACTOR, REQUEST, CREATED, ev));
        assertEquals(List.of(CREATED, CREATED), checks);
    }

    private static JdbcOrganizationPolicyTargets targets(JdbcOrganizationPolicyTargets.PersonCreationScopes source) {
        return new JdbcOrganizationPolicyTargets((c,a,k,i) -> fail("unexpected classification lookup"), (c,a,co,p,v,t) -> null,
                (c,a,r,v,t) -> null, source);
    }
    private static PersonCreationScope scope(Actor a, CreatePerson r, UUID company, long revision, boolean allow, Instant until) {
        return new PersonCreationScope(a, SCOPE, company, INTAKE, r, revision, Level.L3, allow, NOW, until);
    }
    private static Rule rule(boolean deny, Scope scope, UUID scopeId, Set<String> fields) {
        return new Rule(TENANT, SubjectKind.HUMAN, ACTOR.appointment(), deny, "person.create", Operation.WRITE, "person",
                scope, scopeId, COMPANY, Level.L3, "PM-05", fields, new Window(NOW, null), true);
    }
    private static UUID id(long n) { return new UUID(0, n); }
    private static <T> T proxy(Class<T> type, InvocationHandler call) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, call));
    }
    private static final class Jdbc {
        final List<String> sql = new ArrayList<>();
        final List<Map<Integer, Object>> binds = new ArrayList<>();
        List<Map<String, Object>> rows = List.of();
        final Connection connection = proxy(Connection.class, (p,m,a) -> switch (m.getName()) {
            case "getAutoCommit" -> false;
            case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
            case "prepareStatement" -> {
                sql.add((String)a[0]); var bind = new HashMap<Integer, Object>(); binds.add(bind);
                yield proxy(PreparedStatement.class, (s,sm,sa) -> switch (sm.getName()) {
                    case "setObject", "setString" -> { bind.put((int)sa[0], sa[1]); yield null; }
                    case "executeQuery" -> result(rows);
                    case "close" -> null;
                    default -> fail(sm.getName());
                });
            }
            default -> fail(m.getName());
        });
        private static ResultSet result(List<Map<String, Object>> rows) {
            var i = new int[]{-1};
            return proxy(ResultSet.class, (p,m,a) -> switch (m.getName()) {
                case "next" -> ++i[0] < rows.size();
                case "getObject" -> rows.get(i[0]).get(a[0]);
                case "close" -> null;
                default -> fail(m.getName());
            });
        }
    }
}
