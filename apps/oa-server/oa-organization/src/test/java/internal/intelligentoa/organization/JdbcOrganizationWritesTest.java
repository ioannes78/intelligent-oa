package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcOrganizationWritesTest {
    private static final Actor ACTOR = new Actor(id(1), id(2), id(3), id(4), 7, 13, id(99));
    private final JdbcOrganizationWrites writes = new JdbcOrganizationWrites();

    @Test
    void updatesOrganizationByTrustedTenantAndExactVersionThenAdvancesEpoch() throws Exception {
        var sql = new Statements();
        var row = new OrganizationTree.Node(ACTOR.tenant(), OrganizationTree.Kind.DEPARTMENT, id(20), id(10), null,
                "SYN", "Synthetic", OrganizationTree.State.DISABLED, 9);
        writes.updateOrg(sql.connection(), ACTOR, row, 8);
        assertEquals(2, sql.calls.size());
        var first = sql.calls.getFirst();
        assertTrue(first.sql.contains("where tenant_id=? and company_id=? and id=? and row_version=? and state='ACTIVE'"));
        assertEquals(ACTOR.account(), first.values.get(6));
        assertEquals(ACTOR.tenant(), first.values.get(7));
        assertEquals(id(10), first.values.get(8));
        assertEquals(id(20), first.values.get(9));
        assertEquals(8L, first.values.get(10));
        assertEquals(Map.of(1, ACTOR.tenant(), 2, ACTOR.tenantEpoch()), sql.calls.getLast().values);
    }

    @Test
    void zeroEffectsOrUnexpectedTenantCannotProceed() {
        var sql = new Statements(); sql.affected = 0;
        var row = new OrganizationTree.Node(ACTOR.tenant(), OrganizationTree.Kind.COMPANY, id(20), null, null,
                "SYN", "Synthetic", OrganizationTree.State.ACTIVE, 1);
        assertThrows(SQLException.class, () -> writes.updateOrg(sql.connection(), ACTOR, row, 0));
        assertEquals(1, sql.calls.size());
        assertThrows(SQLException.class, () -> writes.insertPerson(sql.connection(), ACTOR,
                new PersonRegistration.Person(id(40), id(41), "SYN", "Synthetic", 0)));
        assertEquals(1, sql.calls.size());
    }

    @Test
    void accountUpdateDoesNotRewriteIdentityAndComparesStateAndEpoch() throws Exception {
        var sql = new Statements(); var target = id(30); var person = id(31);
        var before = new AccountLifecycle.Account(ACTOR.tenant(), target, person, "https://fixture.invalid", "Synthetic",
                AccountLifecycle.State.ACTIVE, 4, 6);
        var after = new AccountLifecycle.Account(ACTOR.tenant(), target, person, before.issuer(), before.subject(),
                AccountLifecycle.State.DISABLED, 5, 7);
        writes.updateAccount(sql.connection(), ACTOR, new AccountLifecycle.Transition(before, after));
        var call = sql.calls.getFirst();
        assertFalse(call.sql.contains("issuer"));
        assertFalse(call.sql.contains("subject"));
        assertTrue(call.sql.contains("and person_id=? and state=? and authz_epoch=? and row_version=?"));
        assertEquals(Map.of(1,"DISABLED",2,7L,3,5L,4,ACTOR.account(),5,ACTOR.tenant(),6,target,7,person,8,"ACTIVE",9,6L,10,4L), call.values);
    }

    private static final class Statements {
        int affected = 1;
        final List<Query> calls = new ArrayList<>();
        Connection connection() {
            return fake(Connection.class, (p, m, a) -> {
                if (!m.getName().equals("prepareStatement")) throw new AssertionError(m.getName());
                var q = new Query((String)a[0], new HashMap<>()); calls.add(q);
                return fake(PreparedStatement.class, (s, sm, sa) -> switch (sm.getName()) {
                    case "setObject" -> { q.values.put((Integer)sa[0], sa[1]); yield null; }
                    case "executeUpdate" -> { assertEquals(q.sql.chars().filter(ch -> ch == '?').count(), q.values.size()); yield affected; }
                    case "close" -> null;
                    default -> throw new AssertionError(sm.getName());
                });
            });
        }
    }
    private record Query(String sql, Map<Integer,Object> values) {}
    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
