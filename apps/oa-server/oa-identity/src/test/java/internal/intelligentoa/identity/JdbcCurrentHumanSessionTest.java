package internal.intelligentoa.identity;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcCurrentHumanSessionTest {
    private static final UUID T = id(1), SESSION = id(2), ACCOUNT = id(3), PERSON = id(4), APPT = id(5),
            COMPANY = id(6), DEPT = id(7), POSITION = id(8);
    private static final String ISSUER = "https://id.invalid/realms/acme", SUBJECT = "synthetic-human";
    private static final AuthenticatedSession AUTH = new AuthenticatedSession(new VerifiedHuman(ISSUER, SUBJECT), SESSION);
    private final JdbcCurrentHumanSession store = new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(ISSUER, T)));

    @Test void locksSamePm01SessionKeyBeforeReadingExactHumanAndEpoch() throws SQLException {
        var db = new Db(List.of(true), List.of(row()));
        assertEquals(new JdbcCurrentHumanSession.Context(T, SESSION, ACCOUNT, PERSON, APPT, COMPANY, DEPT, POSITION,
                3, 7, 1), store.read(db.c, AUTH, T, 7));
        assertEquals(List.of(Map.of(1, "oa:context:" + T + ":" + SESSION), Map.of(1, T, 2, SESSION, 3, ISSUER, 4, SUBJECT, 5, 7L)), db.binds);
        assertTrue(db.sql.getFirst().contains("pg_try_advisory_xact_lock"));
        var sql = db.sql.getLast();
        assertTrue(sql.contains("s.tenant_id = iam.current_tenant()"));
        assertTrue(sql.contains("a.issuer collate pg_catalog.\"C\" = ? and a.subject collate pg_catalog.\"C\" = ?"));
        assertTrue(sql.contains("t.authz_epoch = s.tenant_epoch and a.authz_epoch = s.account_epoch"));
        assertTrue(sql.contains("for share of a, p, pos nowait"));
        assertTrue(sql.contains("statement_timestamp() < ap.valid_to"));
    }

    @Test void refusesTenantMismatchAndUnmappedIssuerWithoutAnySql() throws SQLException {
        var db = new Db(List.of(true), List.of());
        assertNull(store.read(db.c, AUTH, id(99), 7));
        assertNull(store.read(db.c, AUTH, T, -1));
        var other = new AuthenticatedSession(new VerifiedHuman(ISSUER + "/foreign", SUBJECT), SESSION);
        assertThrows(Failure.class, () -> store.read(db.c, other, T, 7));
        assertTrue(db.sql.isEmpty());
    }

    @Test void contentionAndUnconfirmedLockNeverProceedToIdentityRead() {
        for (var lock : List.of(List.of(), List.of(false), List.of(true, true))) {
            var db = new Db(lock, List.of());
            var error = assertThrows(SQLException.class, () -> store.read(db.c, AUTH, T, 7));
            if (lock.equals(List.of(false))) assertEquals("55P03", error.getSQLState());
            assertEquals(1, db.sql.size());
        }
    }

    @Test void missingSelectionReturnsNoPerformerAndMalformedRowsFailClosed() throws SQLException {
        assertNull(store.read(new Db(List.of(true), List.of()).c, AUTH, T, 7));
        for (var different : List.of(Map.entry("tenant_id", id(99)), Map.entry("session_id", id(99)),
                Map.entry("tenant_epoch", 8L), Map.entry("row_version", 0L), Map.entry("person_id", id(0)),
                Map.entry("account_epoch", -1L), Map.entry("row_version", Long.MAX_VALUE))) {
            var r = row(); r.put(different.getKey(), different.getValue());
            assertThrows(SQLException.class, () -> store.read(new Db(List.of(true), List.of(r)).c, AUTH, T, 7));
        }
        var missing = row(); missing.remove("account_epoch");
        assertThrows(SQLException.class, () -> store.read(new Db(List.of(true), List.of(missing)).c, AUTH, T, 7));
        assertThrows(SQLException.class, () -> store.read(new Db(List.of(true), List.of(row(), row())).c, AUTH, T, 7));
    }

    @Test void doesNotAcquireSessionLockOnAutocommitOrDifferentIsolation() {
        var db = new Db(List.of(true), List.of(row()));
        db.autoCommit = true;
        assertThrows(SQLException.class, () -> store.read(db.c, AUTH, T, 7));
        db.autoCommit = false; db.isolation = Connection.TRANSACTION_REPEATABLE_READ;
        assertThrows(SQLException.class, () -> store.read(db.c, AUTH, T, 7));
        assertTrue(db.sql.isEmpty());
    }

    private static Map<String, Object> row() {
        return new HashMap<>(Map.ofEntries(Map.entry("tenant_id", T), Map.entry("session_id", SESSION), Map.entry("account_id", ACCOUNT),
                Map.entry("person_id", PERSON), Map.entry("appointment_id", APPT), Map.entry("company_id", COMPANY),
                Map.entry("department_id", DEPT), Map.entry("position_id", POSITION), Map.entry("account_epoch", 3L),
                Map.entry("tenant_epoch", 7L), Map.entry("row_version", 1L)));
    }
    private static final class Db {
        final List<String> sql = new ArrayList<>();
        final List<Map<Integer,Object>> binds = new ArrayList<>();
        final Connection c;
        boolean autoCommit;
        int isolation = Connection.TRANSACTION_READ_COMMITTED;
        Db(List<?> lock, List<? extends Map<String,Object>> facts) {
            c = fake(Connection.class, (p, m, a) -> switch (m.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> isolation;
                case "prepareStatement" -> {
                    var query = (String) a[0]; sql.add(query);
                    var values = new HashMap<Integer, Object>(); binds.add(values);
                    yield fake(PreparedStatement.class, (s, sm, sa) -> switch (sm.getName()) {
                        case "setObject", "setString", "setLong" -> { values.put((Integer) sa[0], sa[1]); yield null; }
                        case "executeQuery" -> rs(query.contains("pg_try_advisory_xact_lock") ? lock : facts);
                        case "close" -> null;
                        default -> throw new AssertionError(sm.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }
    }
    private static ResultSet rs(List<?> rows) {
        int[] i = {-1}; boolean[] nil = {false};
        return fake(ResultSet.class, (p, m, a) -> switch (m.getName()) {
            case "next" -> ++i[0] < rows.size();
            case "close" -> null;
            case "wasNull" -> nil[0];
            case "getBoolean", "getObject", "getLong" -> {
                var row = rows.get(i[0]); var value = row instanceof Map<?, ?> fields ? fields.get(a[0]) : row;
                nil[0] = value == null;
                yield switch (m.getName()) {
                    case "getBoolean" -> Boolean.TRUE.equals(value);
                    case "getLong" -> value == null ? 0L : ((Number) value).longValue();
                    default -> value;
                };
            }
            default -> throw new AssertionError(m.getName());
        });
    }
    private static <T> T fake(Class<T> t, InvocationHandler h) {
        return t.cast(Proxy.newProxyInstance(t.getClassLoader(), new Class<?>[]{t}, h));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
