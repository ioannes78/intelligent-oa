package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcGrantReviewJournalTest {
    private static final UUID T = id(1), R = id(2), P = id(3), BENEFICIARY = id(4), GRANT = id(5), APPROVAL = id(6);
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final OffsetDateTime AT = NOW.atOffset(ZoneOffset.UTC);
    private static final Request REQ = new Request(T, R, id(7), id(8), BENEFICIARY, Operation.ISSUE, GRANT, null, P, 17, NOW);
    private static final Performer WHO = new Performer(T, id(9), id(10), id(11));
    private final JdbcGrantReviewJournal store = new JdbcGrantReviewJournal();

    @Test void lockAndLoadUseBoundTenantExactRequestAndChronologicalHistory() throws SQLException {
        var db = new Db(List.of(Map.of("tenant_id", T)), List.of(requestRow()), List.of(approvalRow()));
        store.lock(db.c, T);
        assertEquals(REQ, store.request(db.c, T, R));
        assertEquals(List.of(approved().entry()), store.history(db.c, REQ));
        assertTrue(db.sql.get(0).contains("for no key update nowait"));
        assertTrue(db.sql.get(1).contains("iam.grant_review_request"));
        assertTrue(db.sql.get(2).contains("order by transition_seq"));
        assertEquals(List.of(Map.of(1, T), Map.of(1, T, 2, R), Map.of(1, T, 2, R)), db.binds);
    }

    @Test void malformedOrForeignRowsCannotLoadAsCurrent() throws SQLException {
        assertNull(store.request(new Db(List.of()).c, T, R));
        var wrong = requestRow(); wrong.put("tenant_id", id(99));
        assertThrows(SQLException.class, () -> store.request(new Db(List.of(wrong)).c, T, R));
        assertThrows(SQLException.class, () -> store.request(new Db(List.of(requestRow(), requestRow())).c, T, R));
        var future = approvalRow(); future.put("transition_seq", 2);
        assertThrows(SQLException.class, () -> store.history(new Db(List.of(future)).c, REQ));
        var wrongRevision = approvalRow(); wrongRevision.put("proposal_version", 18L);
        assertThrows(SQLException.class, () -> store.history(new Db(List.of(wrongRevision)).c, REQ));
    }

    @Test void appendsOnlyExactDecisionMetadataAndRejectsUnconfirmedInsertCount() throws SQLException {
        var db = new Db();
        store.appendDecision(db.c, approved());
        assertTrue(db.sql.getFirst().contains("insert into iam.grant_review_transition"));
        assertEquals(Map.ofEntries(Map.entry(1, T), Map.entry(2, R), Map.entry(3, 1), Map.entry(4, APPROVAL),
                Map.entry(5, P), Map.entry(6, 17L), Map.entry(7, "grant.approve"), Map.entry(8, WHO.person()),
                Map.entry(9, 42L), Map.entry(10, AT), Map.entry(11, T)), db.binds.getFirst());
        var zero = new Db(); zero.updateCount = 0;
        assertThrows(SQLException.class, () -> store.appendDecision(zero.c, approved()));
    }

    @Test void executionCannotBePersistedByJournalOnlyAndNontransactionalCallsReject() {
        var approval = approved().entry();
        var performer = new Performer(T, id(12), id(13), id(14));
        var exec = plan(REQ, List.of(approval), performer, new Intent(R, Action.ACTIVATE, 1, APPROVAL),
                new Capability(REQ, performer, Action.ACTIVATE, "R04", 50, true, true, true, false),
                new ExecutionEvidence(REQ, approval, true, true, true, true, new GrantObservation(T, GRANT, null, GrantState.ABSENT)), id(15), NOW);
        var db = new Db();
        assertThrows(SQLException.class, () -> store.appendDecision(db.c, exec));
        db.autoCommit = true;
        assertThrows(SQLException.class, () -> store.lock(db.c, T));
        assertTrue(db.sql.isEmpty());
    }

    private static Plan approved() {
        return plan(REQ, List.of(), WHO, new Intent(R, Action.APPROVE, 0, null),
                new Capability(REQ, WHO, Action.APPROVE, "R11", 42, true, true, true, false), null, APPROVAL, NOW);
    }
    private static Map<String, Object> requestRow() {
        return new HashMap<>(Map.of("tenant_id", T, "id", R, "requester_person_id", REQ.requesterPerson(),
                "beneficiary_appointment_id", REQ.beneficiaryAppointment(), "beneficiary_person_id", BENEFICIARY,
                "proposal_type", "ISSUE", "proposed_grant_id", GRANT, "proposal_ref", P, "proposal_version", 17L, "requested_at", AT));
    }
    private static Map<String, Object> approvalRow() {
        return new HashMap<>(Map.of("tenant_id", T, "request_id", R, "transition_seq", 1, "transition_id", APPROVAL,
                "proposal_ref", P, "proposal_version", 17L, "actor_person_id", WHO.person(), "action_code", "grant.approve",
                "policy_revision", 42L, "occurred_at", AT));
    }
    private static final class Db {
        final List<String> sql = new ArrayList<>();
        final List<Map<Integer,Object>> binds = new ArrayList<>();
        final Connection c;
        boolean autoCommit;
        int updateCount = 1;

        @SafeVarargs Db(List<Map<String, Object>>... batches) {
            c = fake(Connection.class, (p, m, a) -> switch (m.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> {
                    int index = sql.size(); sql.add((String) a[0]);
                    var values = new HashMap<Integer, Object>(); binds.add(values);
                    yield fake(PreparedStatement.class, (s, sm, sa) -> switch (sm.getName()) {
                        case "setObject", "setString", "setInt", "setLong" -> { values.put((Integer)sa[0], sa[1]); yield null; }
                        case "close" -> null;
                        case "executeQuery" -> result(batches[index]);
                        case "executeUpdate" -> updateCount;
                        default -> throw new AssertionError(sm.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }
    }
    private static ResultSet result(List<Map<String, Object>> rows) {
        int[] row = {-1}; boolean[] wasNull = {false};
        return fake(ResultSet.class, (p, m, a) -> switch (m.getName()) {
            case "next" -> ++row[0] < rows.size();
            case "close" -> null;
            case "wasNull" -> wasNull[0];
            case "getObject", "getString", "getInt", "getLong" -> {
                var v = rows.get(row[0]).get(a[0]); wasNull[0] = v == null;
                yield switch (m.getName()) {
                    case "getInt" -> v == null ? 0 : ((Number)v).intValue();
                    case "getLong" -> v == null ? 0L : ((Number)v).longValue();
                    default -> v;
                };
            }
            default -> throw new AssertionError(m.getName());
        });
    }
    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
