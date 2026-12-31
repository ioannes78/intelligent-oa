package internal.intelligentoa.organization;

import static internal.intelligentoa.authorization.AuthorizationPolicy.*;
import static internal.intelligentoa.organization.OrganizationCommandAuthority.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.organization.AppointmentLifecycle.CreateRequest;
import internal.intelligentoa.organization.JdbcOrganizationPolicyTargets.AppointmentCreationScope;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.CreateAppointment;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcAppointmentCreationTargetsTest {
    private static final UUID TENANT = id(1), COMPANY = id(7), DEPT = id(8), POSITION = id(9), PERSON = id(10), SCOPE = id(11), RESULT = id(12);
    private static final Actor ACTOR = new Actor(TENANT, id(2), id(3), id(4), 5, 6, id(13));
    private static final VerifiedActor VERIFIED = new VerifiedActor(TENANT, ACTOR.account(), ACTOR.person(), ACTOR.appointment(), COMPANY, DEPT,
            new Epochs(6, 5, 0, 0, 0));
    private static final Instant NOW = Instant.parse("2026-12-30T21:00:00Z");
    private static final CreateRequest REQUEST = new CreateRequest(PERSON, COMPANY, DEPT, POSITION, true, NOW, NOW.plusSeconds(60));
    private static final long REVISION = 42;
    private static final Map<String, Object> JOINED = Map.of("tenant_id", TENANT, "person_id", PERSON, "company_id", COMPANY,
            "department_id", DEPT, "position_id", POSITION);

    @Test void verifiedReferencesAndIndependentApprovalPrecedeExactClassifications() throws SQLException {
        var db = new Jdbc(); db.rows(List.of(JOINED));
        var calls = new ArrayList<String>();
        var targets = new JdbcOrganizationPolicyTargets((c,a,k,i) -> {
            assertSame(db.connection, c); assertEquals(ACTOR, a); calls.add(k + ":" + i); return Level.L2;
        }, (c,a,co,p,r,t) -> fail("must not use department creation authority"), (c,a,proposed,r,t) -> {
            assertSame(db.connection, c); assertEquals(ACTOR, a); assertEquals(REQUEST, proposed);
            assertEquals(REVISION, r); assertEquals(NOW, t); assertEquals(1, db.sql.size()); calls.add("scope"); return scope(proposed, REVISION, true, NOW.plusSeconds(1));
        });
        var found = targets.resolve(db.connection, ACTOR, new CreateAppointment(REQUEST), REVISION, NOW);
        assertNotNull(found); assertEquals(Action.APPOINTMENT_CREATE, found.action());
        assertEquals(SCOPE, found.primary().id()); assertEquals(PERSON, found.primary().ownerPersonId());
        assertEquals(JdbcAppointmentCreationTargets.FIELDS, found.primary().fields());
        var placement = assertInstanceOf(AppointmentPlacement.class, found.destination());
        assertEquals(List.of(PERSON, COMPANY, DEPT, POSITION), List.of(placement.person().id(), placement.company().id(), placement.department().id(), placement.position().id()));
        assertEquals(List.of("scope", "person:" + PERSON, "company:" + COMPANY, "department:" + DEPT, "position:" + POSITION), calls);
        assertEquals(Map.of(1, PERSON, 2, COMPANY, 3, DEPT, 4, POSITION, 5, TENANT, 6, NOW.atOffset(ZoneOffset.UTC), 7, NOW.atOffset(ZoneOffset.UTC)), db.binds.getFirst());
        var sql = db.sql.getFirst();
        for (String expected : List.of("d.company_id = c.id", "pos.company_id = c.id", "t.id = iam.current_tenant()",
                "p.state = 'ACTIVE'", "pos.state = 'ACTIVE'", "for share of t, p, pos nowait")) assertTrue(sql.contains(expected), sql);
    }

    @Test void absentJoinOrCorruptTupleNeverReachesApprovalAndInvalidWindowNeverQueries() throws SQLException {
        var db = new Jdbc();
        var targets = new JdbcAppointmentCreationTargets((c,a,k,i) -> fail("must not classify"), (c,a,p,r,t) -> fail("must not load approval"));
        var nonsense = new CreateRequest(PERSON, COMPANY, DEPT, POSITION, true, NOW.plusNanos(1), NOW);
        assertNull(targets.resolve(db.connection, ACTOR, nonsense, REVISION, NOW)); assertTrue(db.sql.isEmpty());
        db.rows(List.of()); assertNull(targets.resolve(db.connection, ACTOR, REQUEST, REVISION, NOW));
        for (String bad : JOINED.keySet()) {
            var row = new HashMap<>(JOINED); row.put(bad, id(99)); db.rows(List.of(row));
            assertThrows(SQLException.class, () -> targets.resolve(db.connection, ACTOR, REQUEST, REVISION, NOW));
        }
        db.rows(List.of(JOINED, JOINED));
        assertThrows(SQLException.class, () -> targets.resolve(db.connection, ACTOR, REQUEST, REVISION, NOW));
    }

    @Test void deniedOrWrongApprovalRevisionWindowOrPrimaryCannotClassify() throws SQLException {
        var different = new CreateRequest(PERSON, COMPANY, DEPT, POSITION, false, NOW, NOW.plusSeconds(60));
        var otherWindow = new CreateRequest(PERSON, COMPANY, DEPT, POSITION, true, NOW, null);
        for (var approval : new AppointmentCreationScope[]{null, scope(different, REVISION, true, NOW.plusSeconds(1)),
                scope(otherWindow, REVISION, true, NOW.plusSeconds(1)), scope(REQUEST, REVISION - 1, true, NOW.plusSeconds(1)),
                scope(REQUEST, REVISION, true, NOW), scope(REQUEST, REVISION, false, NOW.plusSeconds(1))}) {
            var db = new Jdbc(); db.rows(List.of(JOINED));
            var targets = new JdbcAppointmentCreationTargets((c,a,k,i) -> fail("unapproved classification"), (c,a,p,r,t) -> approval);
            assertNull(targets.resolve(db.connection, ACTOR, REQUEST, REVISION, NOW));
        }
    }

    @Test void exactScopeAndAllAnchorsMustAuthorizeAndExplicitPositionDenyWins() throws SQLException {
        var db = new Jdbc(); db.rows(List.of(JOINED));
        var command = new JdbcAppointmentCreationTargets((c,a,k,i) -> Level.L2, (c,a,p,r,t) -> scope(p, r, true, NOW.plusSeconds(1)))
                .resolve(db.connection, ACTOR, REQUEST, REVISION, NOW);
        var rules = new ArrayList<>(List.of(rule("appointment", false, JdbcAppointmentCreationTargets.FIELDS), rule("person", false, Set.of("person")),
                rule("company", false, Set.of("company")), rule("department", false, Set.of("department")), rule("position", false, Set.of("position"))));
        var adapter = new OrganizationAuthorityAdapter(new OrganizationAuthorityAdapter.Source() {
            @Override public OrganizationAuthorityAdapter.Evaluation load(Connection c, Actor actor, OrganizationCommands.Command request, UUID replay) {
                return new OrganizationAuthorityAdapter.Evaluation(VERIFIED, command, new Assignment(VERIFIED, true, true, rules), NOW, REVISION);
            }
            @Override public boolean canSeeEffect(Connection c, Actor actor, OrganizationCommands.Command request, UUID replay, OrganizationAuthorityAdapter.Evaluation eval) {
                return fail("not a replay");
            }
        });
        assertTrue(adapter.decide(db.connection, ACTOR, new CreateAppointment(REQUEST), null).allowed());
        var wrongPosition = new CreateRequest(PERSON, COMPANY, DEPT, id(98), true, NOW, null);
        assertFalse(adapter.decide(db.connection, ACTOR, new CreateAppointment(wrongPosition), null).allowed());
        var wrongTerm = new CreateRequest(PERSON, COMPANY, DEPT, POSITION, false, NOW, null);
        assertFalse(adapter.decide(db.connection, ACTOR, new CreateAppointment(wrongTerm), null).allowed());
        rules.add(rule("position", true, Set.of("position")));
        assertFalse(adapter.decide(db.connection, ACTOR, new CreateAppointment(REQUEST), null).allowed());
        rules.removeLast(); rules.removeLast();
        assertFalse(adapter.decide(db.connection, ACTOR, new CreateAppointment(REQUEST), null).allowed());
    }

    @Test void replayRequiresExactVersionZeroEffectBeforeIndependentVisibility() throws SQLException {
        var db = new Jdbc(); db.rows(List.of(JOINED));
        var resolver = new JdbcOrganizationPolicyTargets((c,a,k,i) -> Level.L2, (c,a,co,p,r,t) -> null,
                (c,a,p,r,t) -> scope(p, r, true, NOW.plusSeconds(1)));
        var request = new CreateAppointment(REQUEST);
        var evaluation = new OrganizationAuthorityAdapter.Evaluation(VERIFIED,
                resolver.resolve(db.connection, ACTOR, request, REVISION, NOW), null, NOW, REVISION);
        var gets = new ArrayList<UUID>();
        var source = new LockedOrganizationAuthoritySource(resolver, (c,a) -> null, (c,a,x) -> null,
                (c,a,r,id,e) -> { gets.add(id); return gets.size() == 1; });
        assertFalse(source.canSeeEffect(db.connection, ACTOR, request, SCOPE, evaluation));
        assertFalse(source.canSeeEffect(db.connection, ACTOR, request, POSITION, evaluation));
        db.rows(List.of(Map.of("tenant_id", TENANT))); db.rows(List.of(effect()));
        assertTrue(source.canSeeEffect(db.connection, ACTOR, request, RESULT, evaluation));
        db.rows(List.of(Map.of("tenant_id", TENANT))); db.rows(List.of(effect()));
        assertFalse(source.canSeeEffect(db.connection, ACTOR, request, RESULT, evaluation));
        for (var changed : List.<Map<String, Object>>of(Map.of("row_version", 1L), Map.of("position_id", id(22)),
                Map.of("primary_flag", false), Map.of("valid_to", NOW.plusSeconds(45).atOffset(ZoneOffset.UTC)), Map.of("state", "ENDED"))) {
            var row = effect(); row.putAll(changed);
            db.rows(List.of(Map.of("tenant_id", TENANT))); db.rows(List.of(row));
            assertFalse(source.canSeeEffect(db.connection, ACTOR, request, RESULT, evaluation));
        }
        assertEquals(List.of(RESULT, RESULT), gets);
    }

    private static Map<String, Object> effect() {
        var row = new HashMap<>(JOINED);
        row.putAll(Map.of("id", RESULT, "primary_flag", true, "valid_from", NOW.atOffset(ZoneOffset.UTC),
                "valid_to", REQUEST.validTo().atOffset(ZoneOffset.UTC), "state", "ACTIVE", "row_version", 0L));
        return row;
    }
    private static Rule rule(String kind, boolean deny, Set<String> fields) {
        return new Rule(TENANT, SubjectKind.HUMAN, ACTOR.appointment(), deny, "appointment.create", Operation.WRITE, kind,
                Scope.DEPARTMENT, DEPT, COMPANY, Level.L2, "PM-05", fields, new Window(NOW, null), true);
    }
    private static AppointmentCreationScope scope(CreateRequest request, long revision, boolean approved, Instant expiry) {
        return new AppointmentCreationScope(ACTOR, SCOPE, request, revision, Level.L2, approved, NOW, expiry);
    }
    private static UUID id(long n) { return new UUID(0, n); }
    private static <T> T proxy(Class<T> type, InvocationHandler call) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, call));
    }
    private static final class Jdbc {
        final ArrayDeque<List<Map<String, Object>>> results = new ArrayDeque<>();
        final List<String> sql = new ArrayList<>();
        final List<Map<Integer, Object>> binds = new ArrayList<>();
        final Connection connection = proxy(Connection.class, (p,m,a) -> switch (m.getName()) {
            case "getAutoCommit" -> false;
            case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
            case "prepareStatement" -> {
                sql.add((String)a[0]); var bind = new HashMap<Integer, Object>(); binds.add(bind);
                yield proxy(PreparedStatement.class, (s,sm,sa) -> switch (sm.getName()) {
                    case "setObject", "setInt", "setLong" -> { bind.put((int)sa[0], sa[1]); yield null; }
                    case "executeQuery" -> result(results.removeFirst());
                    case "close" -> null;
                    default -> fail(sm.getName());
                });
            }
            default -> fail(m.getName());
        });
        void rows(List<Map<String, Object>> result) { results.add(result); }
        private static ResultSet result(List<Map<String, Object>> rows) {
            var i = new int[]{-1};
            return proxy(ResultSet.class, (p,m,a) -> switch (m.getName()) {
                case "next" -> ++i[0] < rows.size();
                case "getObject", "getString", "getLong", "getBoolean" -> rows.get(i[0]).get(a[0]);
                case "wasNull" -> false;
                case "close" -> null;
                default -> fail(m.getName());
            });
        }
    }
}
