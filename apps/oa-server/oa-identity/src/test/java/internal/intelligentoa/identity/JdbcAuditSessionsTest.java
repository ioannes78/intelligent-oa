package internal.intelligentoa.identity;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.audit.AuditHumanSessions.Selected;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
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

class JdbcAuditSessionsTest {
    private static final UUID TENANT = id(1), SESSION = id(2), ACCOUNT = id(3), PERSON = id(4), APPT = id(5), COMPANY = id(6);
    private static final String ISSUER = "https://audit.example.invalid", SUBJECT = "Synthetic-Subject";
    private static final OffsetDateTime AT = OffsetDateTime.parse("2026-03-01T00:00:00.123456Z");
    private static final AuthenticatedSession AUTH = new AuthenticatedSession(new VerifiedHuman(ISSUER, SUBJECT), SESSION);
    private final JdbcAuditSessions sessions = new JdbcAuditSessions(new JdbcFencedHumanSession(
            new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(ISSUER, TENANT)))));

    @Test void matchesExactIdentityAndMapsSelectedScopeWithEpochsAfterLocks() throws SQLException {
        var db = new Db(List.of(TENANT), List.of(9L), List.of(true), List.of(facts()), List.of(AT));
        assertEquals(TENANT, sessions.tenantFor(AUTH));
        assertEquals(SESSION, sessions.key(AUTH));
        assertEquals(new Selected(TENANT, SESSION, ACCOUNT, PERSON, APPT, COMPANY, 2, 8, 9, AT.toInstant()),
                sessions.readLocked(db.c, AUTH, TENANT));
        assertEquals(5, db.sql.size());
        assertTrue(db.sql.get(0).contains("iam.org_write_guard") && db.sql.get(0).contains("for share nowait"));
        assertTrue(db.sql.get(1).contains("authz_epoch from iam.tenant") && db.sql.get(1).contains("for share nowait"));
        assertTrue(db.sql.get(2).contains("pg_try_advisory_xact_lock"));
        assertTrue(db.sql.get(3).contains("a.issuer collate pg_catalog.\"C\" = ? and a.subject collate pg_catalog.\"C\" = ?"));
        assertEquals(Map.of(1, TENANT, 2, SESSION, 3, ISSUER, 4, SUBJECT, 5, 9L), db.binds.get(3));
        assertTrue(db.sql.get(4).contains("statement_timestamp()") && db.sql.get(4).contains("dc.checked_at < a.valid_to"));
    }

    @Test void tenantMismatchAndContendedSessionDoNotReadIdentityRows() throws SQLException {
        var empty = new Db();
        assertNull(sessions.readLocked(empty.c, AUTH, id(99)));
        assertTrue(empty.sql.isEmpty());
        var busy = new Db(List.of(TENANT), List.of(9L), List.of(false));
        assertEquals("55P03", assertThrows(SQLException.class, () -> sessions.readLocked(busy.c, AUTH, TENANT)).getSQLState());
        assertEquals(3, busy.sql.size());
    }

    @Test void missingIdentityAndExpiredOrMalformedDecisionFrameNeverQualify() throws SQLException {
        var missing = new Db(List.of(TENANT), List.of(9L), List.of(true), List.of());
        assertNull(sessions.readLocked(missing.c, AUTH, TENANT));
        assertEquals(4, missing.sql.size());
        var expired = new Db(List.of(TENANT), List.of(9L), List.of(true), List.of(facts()), List.of());
        assertNull(sessions.readLocked(expired.c, AUTH, TENANT));
        for (var invalid : List.of(List.of(AT, AT), List.of(OffsetDateTime.MAX), List.of(AT.plusNanos(1)))) {
            var db = new Db(List.of(TENANT), List.of(9L), List.of(true), List.of(facts()), invalid);
            assertThrows(SQLException.class, () -> sessions.readLocked(db.c, AUTH, TENANT));
        }
    }

    private static Map<String,Object> facts() {
        return Map.ofEntries(Map.entry("tenant_id", TENANT), Map.entry("session_id", SESSION), Map.entry("account_id", ACCOUNT),
                Map.entry("person_id", PERSON), Map.entry("appointment_id", APPT), Map.entry("company_id", COMPANY),
                Map.entry("department_id", id(7)), Map.entry("position_id", id(8)), Map.entry("account_epoch", 8L),
                Map.entry("tenant_epoch", 9L), Map.entry("row_version", 2L));
    }

    private static final class Db {
        final List<String> sql = new ArrayList<>();
        final List<Map<Integer,Object>> binds = new ArrayList<>();
        final Connection c;

        Db(List<?>... results) {
            c = proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
                case "getAutoCommit" -> false;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> {
                    var result = results[sql.size()]; sql.add((String) a[0]);
                    var params = new HashMap<Integer,Object>(); binds.add(params);
                    yield proxy(PreparedStatement.class, (q, n, b) -> switch (n.getName()) {
                        case "setObject", "setString", "setLong" -> { params.put((Integer) b[0], b[1]); yield null; }
                        case "executeQuery" -> rows(result);
                        case "close" -> null;
                        default -> throw new AssertionError(n.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }

        private static ResultSet rows(List<?> result) {
            int[] i = {-1};
            return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
                case "next" -> ++i[0] < result.size();
                case "getObject", "getLong", "getBoolean" -> {
                    var value = result.get(i[0]);
                    yield value instanceof Map<?,?> map ? map.get(a[0]) : value;
                }
                case "wasNull" -> false;
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
    }

    private static UUID id(long n) { return new UUID(0, n); }
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
