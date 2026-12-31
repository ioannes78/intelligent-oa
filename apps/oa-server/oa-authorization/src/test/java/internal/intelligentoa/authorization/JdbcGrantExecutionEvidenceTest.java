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
import java.sql.Types;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcGrantExecutionEvidenceTest {
    private static final UUID T = id(1), ACCOUNT = id(2), APPOINTMENT = id(3), REQUEST = id(4), GRANT = id(5);
    private static final UUID APPROVAL = id(6), REASON = id(7), EXECUTION = id(8), TRACE = id(9);
    private static final ReceiptKey KEY = new ReceiptKey(T, ACCOUNT, APPOINTMENT, "pm08-01");
    private static final JdbcGrantExecutionReceipts RECEIPTS = new JdbcGrantExecutionReceipts();
    private static final JdbcGrantExecutionAudit AUDIT = new JdbcGrantExecutionAudit();

    @Test void receiptReadsOnlyTheFullyBoundHistoricalRowWithoutLiveGrantJoin() throws SQLException {
        for (boolean issue : List.of(false, true)) {
            var db = new Db(List.of(row(issue)));
            assertEquals(receipt(issue), RECEIPTS.read(db.c, KEY));
            assertTrue(db.sql.contains("where tenant_id = iam.current_tenant()"));
            assertFalse(db.sql.contains("iam.versioned_grant"));
            assertEquals(Map.of(1, T, 2, ACCOUNT, 3, APPOINTMENT, 4, KEY.key()), db.binds);
        }
        assertNull(RECEIPTS.read(new Db(List.of()).c, KEY));
    }

    @Test void malformedAmbiguousOrReboundReceiptFailsClosed() {
        for (var wrong : List.of(Map.entry("tenant_id", id(20)), Map.entry("account_id", id(21)), Map.entry("appointment_id", id(22)),
                Map.entry("command_key", "other"), Map.entry("approval_id", EXECUTION), Map.entry("reason_ref", id(0)),
                Map.entry("action_code", "grant.approve"), Map.entry("result_state", "REVOKED"), Map.entry("result_version", 1L))) {
            var row = row(true); row.put(wrong.getKey(), wrong.getValue());
            assertThrows(SQLException.class, () -> RECEIPTS.read(new Db(List.of(row)).c, KEY), wrong.getKey());
        }
        var noVersion = row(true); noVersion.remove("result_version");
        assertThrows(SQLException.class, () -> RECEIPTS.read(new Db(List.of(noVersion)).c, KEY));
        assertThrows(SQLException.class, () -> RECEIPTS.read(new Db(List.of(row(true), row(true))).c, KEY));
    }

    @Test void preciseReceiptWritesHaveNoUpsertOrReasonBody() throws SQLException {
        for (boolean issue : List.of(false, true)) {
            var db = new Db(List.of());
            assertEquals(1, RECEIPTS.save(db.c, KEY, receipt(issue)));
            var c = receipt(issue).command(); var e = receipt(issue).effect();
            assertEquals(Map.ofEntries(Map.entry(1,T), Map.entry(2,ACCOUNT), Map.entry(3,APPOINTMENT), Map.entry(4,KEY.key()),
                    Map.entry(5,REQUEST), Map.entry(6,GRANT), Map.entry(7,c.action().code()), Map.entry(8,APPROVAL),
                    Map.entry(9,issue ? (Object) Types.BIGINT : 0L), Map.entry(10,REASON), Map.entry(11,EXECUTION),
                    Map.entry(12,e.version()), Map.entry(13,e.state().name()), Map.entry(14,T)), db.binds);
            assertFalse(db.sql.contains("on conflict"));
            assertFalse(db.sql.contains("reason_text"));
        }
    }

    @Test void rejectsInvalidReceiptInputsAndNontransactionalCallsBeforeSql() {
        var db = new Db(List.of());
        assertThrows(SQLException.class, () -> RECEIPTS.read(db.c, new ReceiptKey(T, ACCOUNT, APPOINTMENT, "bad key")));
        var r = receipt(true);
        assertThrows(SQLException.class, () -> RECEIPTS.save(db.c, KEY, new Receipt(r.command(), new Effect(id(20), 0, State.ACTIVE, EXECUTION))));
        db.autoCommit = true;
        assertThrows(SQLException.class, () -> RECEIPTS.save(db.c, KEY, r));
        assertNull(db.sql);
    }

    @Test void auditBindsOnlyJournalActorEpochAndCanonicalTrace() throws SQLException {
        var db = new Db(List.of(Map.of(1, 1)));
        assertEquals(1, AUDIT.append(db.c, change(T, 8, 9), TRACE));
        assertEquals("select ops.append_grant_execution_audit(?, ?, ?, ?, ?, ?)", db.sql);
        assertEquals(Map.of(1, T, 2, EXECUTION, 3, ACCOUNT, 4, APPOINTMENT, 5, 9L, 6, TRACE.toString()), db.binds);
        assertFalse(db.binds.containsValue(REASON));
    }

    @Test void auditRejectsMissingZeroNullOrDuplicateConfirmation() {
        for (var rows : List.<List<Map<?, ?>>>of(List.of(), List.of(Map.of(1, 0)), List.of(Map.of()), List.of(Map.of(1, 1), Map.of(1, 1)))) {
            assertThrows(SQLException.class, () -> AUDIT.append(new Db(rows).c, change(T, 8, 9), TRACE));
        }
    }

    @Test void auditRejectsCrossTenantEpochAndTraceErrorsBeforeSql() {
        var db = new Db(List.of());
        assertThrows(SQLException.class, () -> AUDIT.append(db.c, change(id(20), 8, 9), TRACE));
        assertThrows(SQLException.class, () -> AUDIT.append(db.c, change(T, 8, 10), TRACE));
        assertThrows(SQLException.class, () -> AUDIT.append(db.c, change(T, 8, 9), id(0)));
        db.autoCommit = true;
        assertThrows(SQLException.class, () -> AUDIT.append(db.c, change(T, 8, 9), TRACE));
        assertNull(db.sql);
    }

    private static Change change(UUID executionTenant, long oldEpoch, long nextEpoch) {
        var who = new Performer(T, ACCOUNT, id(15), APPOINTMENT);
        var t = new Transition(executionTenant, REQUEST, id(16), 4, EXECUTION, 2, Action.ACTIVATE, who.person(),
                7, APPROVAL, Instant.EPOCH);
        return new Change(who, null, null, t, null, receipt(true).effect(), oldEpoch, nextEpoch);
    }
    private static Receipt receipt(boolean issue) {
        return new Receipt(new Command(REQUEST, GRANT, issue ? Action.ACTIVATE : Action.REVOKE, APPROVAL, issue ? null : 0L, REASON),
                new Effect(GRANT, issue ? 0 : 1, issue ? State.ACTIVE : State.REVOKED, EXECUTION));
    }
    private static Map<String, Object> row(boolean issue) {
        var c = receipt(issue).command(); var e = receipt(issue).effect();
        var row = new HashMap<String, Object>(Map.ofEntries(Map.entry("tenant_id", T), Map.entry("account_id", ACCOUNT),
                Map.entry("appointment_id", APPOINTMENT), Map.entry("command_key", KEY.key()), Map.entry("request_id", REQUEST),
                Map.entry("grant_id", GRANT), Map.entry("action_code", c.action().code()), Map.entry("approval_id", APPROVAL),
                Map.entry("reason_ref", REASON), Map.entry("execution_id", EXECUTION), Map.entry("result_version", e.version()),
                Map.entry("result_state", e.state().name())));
        if (!issue) row.put("expected_grant_version", 0L);
        return row;
    }
    private static final class Db {
        final Connection c;
        final Map<Integer, Object> binds = new HashMap<>();
        String sql;
        boolean autoCommit;

        Db(List<? extends Map<?, ?>> rows) {
            c = proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> {
                    sql = (String) a[0];
                    yield proxy(PreparedStatement.class, (s, sm, sa) -> switch (sm.getName()) {
                        case "setObject", "setLong", "setString", "setNull" -> { binds.put((Integer) sa[0], sa[1]); yield null; }
                        case "executeUpdate" -> 1;
                        case "executeQuery" -> rows(rows);
                        case "close" -> null;
                        default -> throw new AssertionError(sm.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }
    }
    private static ResultSet rows(List<? extends Map<?, ?>> rows) {
        int[] i = {-1}; boolean[] wasNull = {false};
        return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
            case "next" -> ++i[0] < rows.size();
            case "close" -> null;
            case "wasNull" -> wasNull[0];
            case "getObject", "getString", "getInt" -> {
                var value = rows.get(i[0]).get(a[0]); wasNull[0] = value == null;
                yield m.getName().equals("getInt") ? (value == null ? 0 : ((Number) value).intValue()) : value;
            }
            default -> throw new AssertionError(m.getName());
        });
    }
    private static <T> T proxy(Class<T> t, InvocationHandler h) {
        return t.cast(Proxy.newProxyInstance(t.getClassLoader(), new Class<?>[]{t}, h));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
