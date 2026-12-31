package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantExecution.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcVersionedGrantStoreTest {
    private static final UUID T = id(1), R = id(2), G = id(3), P = id(4), A = id(5), X = id(6);
    private static final OffsetDateTime AT = OffsetDateTime.parse("2026-01-01T00:00:00Z");
    private static final Performer ACTOR = new Performer(T, id(7), id(8), id(9));
    private static final Terms TERMS = new Terms(T, id(10), id(11), id(12), id(13), "ops", AT.toInstant(), AT.plusDays(1).toInstant());
    private final JdbcVersionedGrantStore store = new JdbcVersionedGrantStore();

    @Test void tenantFencePrecedesActiveTenantLockWithServerTimeAndEpoch() throws SQLException {
        var db = new Db(List.of(Map.of("tenant_id", T)), List.of(Map.of("id", T, "authz_epoch", 7L, "checked_at", AT)));
        assertEquals(new Boundary(T, AT.toInstant(), 7), store.lock(db.c, T));
        assertTrue(db.sql.getFirst().contains("iam.org_write_guard"));
        assertTrue(db.sql.getLast().contains("for no key update nowait"));
        assertTrue(db.sql.getLast().contains("pg_catalog.clock_timestamp()"));
        assertEquals(List.of(Map.of(1, T), Map.of(1, T)), db.binds);
    }

    @Test void proposalAndGrantUseExactImmutableIssueTermsOrFailClosed() throws SQLException {
        var q = request(Operation.ISSUE);
        var proposal = terms(); proposal.putAll(Map.of("request_id", R, "proposal_ref", P, "proposal_version", 2L));
        var grant = terms(); grant.putAll(Map.of("id", G, "row_version", 0L, "state", "ACTIVE", "issue_request_id", R, "issue_transition_id", X));
        var db = new Db(List.of(proposal), List.of(grant));
        assertEquals(new Proposal(q, TERMS), store.proposal(db.c, q));
        assertEquals(new Head(G, 0, State.ACTIVE, R, X, TERMS), store.grant(db.c, T, G));
        assertEquals(List.of(Map.of(1, T, 2, R, 3, P, 4, 2L), Map.of(1, T, 2, G)), db.binds);
        proposal.put("proposal_version", 3L);
        assertThrows(SQLException.class, () -> store.proposal(new Db(List.of(proposal)).c, q));
        grant.remove("published_role_release_id"); // LEFT JOIN must not turn orphaned grants into absence.
        assertThrows(SQLException.class, () -> store.grant(new Db(List.of(grant)).c, T, G));
        assertNull(store.grant(new Db(List.of()).c, T, G));
    }

    @Test void issueAndRevokeCasBindExactJournalAndPriorGrantVersion() throws SQLException {
        for (var op : Operation.values()) {
            var q = request(op);
            var a = new Transition(T, R, P, 2, A, 1, Action.APPROVE, id(14), 7, null, AT.toInstant());
            boolean issue = op == Operation.ISSUE;
            var action = issue ? Action.ACTIVATE : Action.REVOKE;
            var observed = new GrantObservation(T, G, q.expectedGrantVersion(), issue ? GrantState.ABSENT : GrantState.ACTIVE);
            var plan = plan(q, List.of(a), ACTOR, new Intent(R, action, 1, A), new Capability(q, ACTOR, action, "R04", 8, true, true, true, false),
                    new ExecutionEvidence(q, a, true, true, issue, true, observed), X, AT.toInstant());
            var head = issue ? null : new Head(G, 0, State.ACTIVE, id(20), id(21), TERMS);
            var change = new Change(ACTOR, new Proposal(q, TERMS), a, plan.entry(), head,
                    new Effect(G, issue ? 0 : 1, issue ? State.ACTIVE : State.REVOKED, X), 7, 8);
            var db = new Db();
            assertEquals(1, store.appendExecution(db.c, plan));
            assertEquals(1, store.compareAndSet(db.c, change));
            assertEquals(1, store.advanceEpoch(db.c, change));
            assertEquals(Map.ofEntries(Map.entry(1,T), Map.entry(2,R), Map.entry(3,X), Map.entry(4,A), Map.entry(5,P),
                    Map.entry(6,2L), Map.entry(7,action.code()), Map.entry(8,ACTOR.person()), Map.entry(9,8L), Map.entry(10,AT), Map.entry(11,T)), db.binds.getFirst());
            assertEquals(issue ? Map.of(1,T,2,G,3,R,4,X,5,T) : Map.of(1,R,2,X,3,T,4,G,5,0L,6,id(20),7,id(21)), db.binds.get(1));
            assertTrue(db.sql.get(1).contains(issue ? "on conflict (tenant_id, id) do nothing" : "row_version = ? and state = 'ACTIVE'"));
            assertEquals(Map.of(1,8L,2,T,3,7L), db.binds.getLast());
        }
    }

    @Test void readAndLockRejectWithoutBoundTransactionMode() {
        var db = new Db(); db.autoCommit = true;
        assertThrows(SQLException.class, () -> store.lock(db.c, T));
        assertThrows(SQLException.class, () -> store.proposal(db.c, request(Operation.ISSUE)));
        assertThrows(SQLException.class, () -> store.grant(db.c, T, G));
        assertTrue(db.sql.isEmpty());
    }

    private static Request request(Operation op) {
        return new Request(T, R, id(15), TERMS.appointment(), TERMS.person(), op, G, op == Operation.ISSUE ? null : 0L, P, 2, AT.toInstant());
    }
    private static Map<String, Object> terms() {
        return new HashMap<>(Map.of("tenant_id", T, "company_id", TERMS.company(), "beneficiary_appointment_id", TERMS.appointment(),
                "beneficiary_person_id", TERMS.person(), "published_role_release_id", TERMS.publishedRoleRelease(),
                "purpose", TERMS.purpose(), "valid_from", AT, "valid_to", AT.plusDays(1)));
    }
    private static final class Db {
        final List<String> sql = new ArrayList<>();
        final List<Map<Integer, Object>> binds = new ArrayList<>();
        final Connection c;
        boolean autoCommit;

        @SafeVarargs Db(List<Map<String, Object>>... rows) {
            c = proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> {
                    int index = sql.size(); sql.add((String) a[0]); var bound = new HashMap<Integer, Object>(); binds.add(bound);
                    yield proxy(PreparedStatement.class, (s, sm, sa) -> switch (sm.getName()) {
                        case "setObject", "setLong", "setString" -> { bound.put((Integer) sa[0], sa[1]); yield null; }
                        case "executeUpdate" -> 1;
                        case "executeQuery" -> result(rows[index]);
                        case "close" -> null;
                        default -> throw new AssertionError(sm.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }
    }
    private static ResultSet result(List<Map<String, Object>> rows) {
        int[] i = {-1}; boolean[] wasNull = {false};
        return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
            case "next" -> ++i[0] < rows.size();
            case "close" -> null;
            case "wasNull" -> wasNull[0];
            case "getObject", "getString", "getLong" -> {
                var v = rows.get(i[0]).get(a[0]); wasNull[0] = v == null;
                yield m.getName().equals("getLong") ? (v == null ? 0L : ((Number) v).longValue()) : v;
            }
            default -> throw new AssertionError(m.getName());
        });
    }
    private static <T> T proxy(Class<T> type, InvocationHandler h) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, h));
    }
    private static UUID id(long value) { return new UUID(0, value); }
}
