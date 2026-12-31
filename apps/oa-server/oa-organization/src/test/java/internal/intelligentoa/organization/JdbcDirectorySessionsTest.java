package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcDirectorySessionsTest {
    private static final UUID TENANT = id(1), SESSION = id(2), ACCOUNT = id(3), PERSON = id(4), APPT = id(5),
            COMPANY = id(6), DEPT = id(7), POSITION = id(8);
    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-01-01T00:00:00.123456Z");
    private static final String ISSUER = "https://issuer.invalid";
    private static final AuthenticatedSession AUTH = new AuthenticatedSession(new VerifiedHuman(ISSUER, "synthetic"), SESSION);
    private final JdbcDirectorySessions sessions = new JdbcDirectorySessions(new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(ISSUER, TENANT))));

    @Test void borrowsAllLocksInOrderAndUsesFreshDatabaseDecisionTime() throws SQLException {
        var db = new Db(List.of(TENANT), List.of(9L), List.of(true), List.of(facts()), List.of(NOW));
        var frame = sessions.read(db.connection, AUTH, TENANT);
        assertEquals(NOW.toInstant(), frame.at());
        assertEquals(new JdbcCurrentHumanSession.Context(TENANT, SESSION, ACCOUNT, PERSON, APPT, COMPANY, DEPT, POSITION, 1, 9, 2), frame.context());
        assertEquals(5, db.sql.size());
        assertTrue(db.sql.get(0).contains("iam.org_write_guard"));
        assertTrue(db.sql.get(0).contains("for share nowait"));
        assertTrue(db.sql.get(1).contains("authz_epoch from iam.tenant"));
        assertTrue(db.sql.get(1).contains("for share nowait"));
        assertTrue(db.sql.get(2).contains("pg_try_advisory_xact_lock"));
        assertTrue(db.sql.get(3).contains("a.issuer collate"));
        assertTrue(db.sql.get(4).contains("dc.checked_at < a.valid_to"));
        assertEquals(List.of(Map.of(1, TENANT), Map.of(1, TENANT), Map.of(1, "oa:context:" + TENANT + ":" + SESSION),
                Map.of(1, TENANT, 2, SESSION, 3, ISSUER, 4, "synthetic", 5, 9L), Map.of(1, TENANT, 2, APPT)), db.binds);
    }

    @Test void missingWrongOrContendedFenceStopsBeforeAnySessionRead() {
        for (var guard : List.of(List.of(), List.of(id(99)), List.of(TENANT, TENANT))) {
            var db = new Db(guard);
            assertThrows(SQLException.class, () -> sessions.read(db.connection, AUTH, TENANT));
            assertEquals(1, db.sql.size());
        }
        var db = new Db(new SQLException("synthetic contention", "55P03"));
        assertEquals("55P03", assertThrows(SQLException.class, () -> sessions.read(db.connection, AUTH, TENANT)).getSQLState());
        assertEquals(1, db.sql.size());
    }

    @Test void vanishedOrExpiredSelectionYieldsNoDecisionFrame() throws SQLException {
        var missing = new Db(List.of(TENANT), List.of(9L), List.of(true), List.of());
        assertNull(sessions.read(missing.connection, AUTH, TENANT));
        assertEquals(4, missing.sql.size());
        var expired = new Db(List.of(TENANT), List.of(9L), List.of(true), List.of(facts()), List.of());
        assertNull(sessions.read(expired.connection, AUTH, TENANT));
        assertEquals(5, expired.sql.size());
    }

    @Test void writeActorResolvesExactHumanAfterTenantWriteLockAndRejectsUnknownIssuer() throws SQLException {
        var adapter = new JdbcOrganizationWriteActors(new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(ISSUER, TENANT))));
        var db = new Db(List.of(Map.of(1, TENANT, 2, 9L)), List.of(true), List.of(facts()));
        var unknown = new AuthenticatedSession(new VerifiedHuman("https://other.invalid", "synthetic"), SESSION);
        assertEquals(internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED,
                assertThrows(internal.intelligentoa.common.ApiProtocol.Failure.class, () -> adapter.tenantFor(unknown)).code());
        assertThrows(internal.intelligentoa.common.ApiProtocol.Failure.class, () -> adapter.current(db.connection, TENANT, unknown));
        assertTrue(db.sql.isEmpty());
        assertEquals(new OrganizationCommands.Actor(TENANT, ACCOUNT, PERSON, APPT, 1, 9, SESSION),
                adapter.current(db.connection, TENANT, AUTH));
        assertEquals(3, db.sql.size());
        assertTrue(db.sql.get(0).contains("for no key update nowait"));
        assertTrue(db.sql.get(1).contains("pg_try_advisory_xact_lock"));
        assertTrue(db.sql.get(2).contains("a.issuer collate"));
        assertEquals(List.of(Map.of(1, TENANT), Map.of(1, "oa:context:" + TENANT + ":" + SESSION),
                Map.of(1, TENANT, 2, SESSION, 3, ISSUER, 4, "synthetic", 5, 9L)), db.binds);
    }

    @Test void writeActorRejectsUnmatchedTenantAndDoesNotProceedOnTenantRowContention() {
        var adapter = new JdbcOrganizationWriteActors(new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(ISSUER, TENANT))));
        var wrong = new Db(List.of(Map.of(1, id(99), 2, 7L)));
        assertThrows(SQLException.class, () -> adapter.current(wrong.connection, TENANT, AUTH));
        assertEquals(1, wrong.sql.size());
        var busy = new Db(new SQLException("synthetic tenant lock", "55P03"));
        assertEquals("55P03", assertThrows(SQLException.class, () -> adapter.current(busy.connection, TENANT, AUTH)).getSQLState());
        assertEquals(1, busy.sql.size());
    }

    private static Map<String,Object> facts() {
        return Map.ofEntries(Map.entry("tenant_id", TENANT), Map.entry("session_id", SESSION), Map.entry("account_id", ACCOUNT),
                Map.entry("person_id", PERSON), Map.entry("appointment_id", APPT), Map.entry("company_id", COMPANY),
                Map.entry("department_id", DEPT), Map.entry("position_id", POSITION), Map.entry("account_epoch", 1L),
                Map.entry("tenant_epoch", 9L), Map.entry("row_version", 2L));
    }
    private static final class Db {
        final List<String> sql = new ArrayList<>();
        final List<Map<Integer,Object>> binds = new ArrayList<>();
        final Connection connection;
        Db(Object... data) {
            connection = proxy(Connection.class, (p,m,a) -> switch (m.getName()) {
                case "getAutoCommit" -> false;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> {
                    Object input = data[sql.size()];
                    sql.add((String) a[0]);
                    var values = new java.util.HashMap<Integer,Object>();
                    binds.add(values);
                    yield proxy(PreparedStatement.class, (q,n,b) -> switch (n.getName()) {
                        case "setObject", "setString", "setLong" -> { values.put((Integer) b[0], b[1]); yield null; }
                        case "executeQuery" -> {
                            if (input instanceof SQLException ex) throw ex;
                            yield rows((List<?>) input);
                        }
                        case "close" -> null;
                        default -> throw new AssertionError(n.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }
    }
    private static ResultSet rows(List<?> values) {
        int[] index = {-1};
        return proxy(ResultSet.class, (p,m,a) -> switch (m.getName()) {
            case "next" -> ++index[0] < values.size();
            case "wasNull" -> false;
            case "getBoolean", "getLong", "getObject" -> {
                var row = values.get(index[0]);
                yield row instanceof Map<?,?> map ? map.get(a[0]) : row;
            }
            case "close" -> null;
            default -> throw new AssertionError(m.getName());
        });
    }
    private static UUID id(long n) { return new UUID(0, n); }
    private static <T> T proxy(Class<T> type, InvocationHandler h) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, h));
    }
}
