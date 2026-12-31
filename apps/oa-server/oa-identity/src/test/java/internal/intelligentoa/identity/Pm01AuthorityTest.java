package internal.intelligentoa.identity;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUDIT_UNAVAILABLE;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.audit.IdentityAudit;
import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

/** Exercised transactions and prepared JDBC arguments against a synthetic database double, not PostgreSQL. */
class Pm01AuthorityTest {
    private static final String ISSUER = "https://id.invalid/realms/syn";
    private static final UUID TENANT = id(1), ACCOUNT = id(2), PERSON = id(3), SESSION = id(4), A = id(5), B = id(6);
    private final JdbcDouble db = new JdbcDouble();
    private final IdentityContextService service = new IdentityContextService(new TenantTransactions(db.source()),
            new IdentityDirectory(Map.of(ISSUER, TENANT)), new IdentityAudit(), new JdbcPm01Authority());
    private final AuthenticatedSession session = new AuthenticatedSession(new VerifiedHuman(ISSUER, "synthetic"), SESSION);

    @Test
    void filtersOutUnapprovedOwnAppointmentsAndSelectedContext() {
        db.context = B;
        var view = service.profile(session, ApiProtocol.requestIds("profile-request"));
        assertEquals(List.of(A), view.appointments().stream().map(IdentityDirectory.Appointment::appointmentId).toList());
        assertNull(view.context());
        assertEquals(1, view.rowVersion());
        assertEquals(List.of(TENANT, ACCOUNT, PERSON, 2L, 3L, "profile.read"), db.authorityArguments);
        assertTrue(db.events.contains("audit:ALLOW"));
        assertTrue(db.events.contains("commit"));
    }

    @Test
    void deniesProfileWithoutACompleteReadGrant() {
        db.read = List.of();
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> service.profile(session, ids())).code());
        assertEquals(List.of("authority:profile.read", "audit:DENY", "commit"), db.events);
    }

    @Test
    void readGrantDoesNotAllowContextSwitchOrLookUpAReceipt() {
        db.change = List.of();
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> select(A)).code());
        assertEquals(List.of("authority:context.switch", "audit:DENY", "commit"), db.events);
    }

    @Test
    void independentSwitchGrantMustMatchTheExactTarget() {
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> select(A)).code());
        assertEquals(List.of("authority:context.switch", "audit:DENY", "commit"), db.events);
    }

    @Test
    void writesAuthorizedSelectionReceiptAndAuditBeforeCommit() {
        db.read = List.of();
        var view = select(B);
        assertEquals(B, view.context().appointmentId());
        assertEquals(1, view.rowVersion());
        assertEquals(List.of("authority:context.switch", "session-read", "receipt-read", "selection-write", "receipt-write",
                "audit:ALLOW", "commit"), db.events);
    }

    @Test
    void replayRechecksAuthorityAndDoesNotRestoreAnOldSelection() {
        db.context = B;
        db.receipt = B;
        assertEquals(1, select(B).rowVersion());
        assertEquals(List.of("authority:context.switch", "session-read", "receipt-read", "commit"), db.events);
        db.events.clear();
        db.change = List.of();
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> select(B)).code());
        assertEquals(List.of("authority:context.switch", "audit:DENY", "commit"), db.events);
        db.events.clear();
        db.change = List.of(B);
        db.context = A;
        assertEquals(ApiProtocol.ErrorCode.VERSION_CONFLICT, assertThrows(Failure.class, () -> select(B)).code());
        assertEquals(List.of("authority:context.switch", "session-read", "receipt-read", "audit:DENY", "commit"), db.events);
    }

    @Test
    void auditFailureRollsBackTheAuthorizedSelection() {
        db.auditDown = true;
        assertEquals(AUDIT_UNAVAILABLE, assertThrows(Failure.class, () -> select(B)).code());
        assertEquals(List.of("authority:context.switch", "session-read", "receipt-read", "selection-write", "receipt-write",
                "audit:ALLOW", "rollback"), db.events);
    }

    @Test
    void unavailableOrInconsistentAuthorityDoesNotPermitMutation() {
        db.change = List.of(B, B);
        assertEquals(DEPENDENCY_UNAVAILABLE, assertThrows(Failure.class, () -> select(B)).code());
        assertEquals(List.of("authority:context.switch", "rollback"), db.events);
        db.events.clear();
        db.authorityDown = true;
        assertEquals(DEPENDENCY_UNAVAILABLE, assertThrows(Failure.class, () -> select(B)).code());
        assertEquals(List.of("authority:context.switch", "rollback"), db.events);
    }

    private IdentityContextService.ContextView select(UUID candidate) { return service.select(session, candidate, 0, "command-1", ids()); }
    private static ApiProtocol.RequestIds ids() { return ApiProtocol.requestIds("synthetic-request"); }
    private static UUID id(long n) { return new UUID(0, n); }

    private static final class JdbcDouble {
        final List<String> events = new ArrayList<>();
        List<UUID> read = List.of(A);
        List<UUID> change = List.of(B);
        List<Object> authorityArguments;
        UUID context;
        UUID receipt;
        boolean auditDown;
        boolean authorityDown;

        DataSource source() {
            return proxy(DataSource.class, (p, m, a) -> switch (m.getName()) {
                case "getConnection" -> {
                    boolean[] autoCommit = {true};
                    yield proxy(Connection.class, (conn, method, args) -> switch (method.getName()) {
                        case "getAutoCommit" -> autoCommit[0];
                        case "setAutoCommit" -> { autoCommit[0] = (boolean) args[0]; yield null; }
                        default -> connection(conn, method, args);
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }

        Object connection(Object p, java.lang.reflect.Method m, Object[] a) {
            return switch (m.getName()) {
                case "getAutoCommit" -> true;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "setAutoCommit", "close" -> null;
                case "commit", "rollback" -> { events.add(m.getName()); yield null; }
                case "prepareStatement" -> statement((String) a[0]);
                default -> throw new AssertionError(m.getName());
            };
        }

        PreparedStatement statement(String sql) {
            Map<Integer, Object> args = new TreeMap<>();
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "setObject", "setLong", "setInt", "setString" -> { args.put((Integer) a[0], a[1]); yield null; }
                case "close" -> null;
                case "executeQuery", "execute", "executeUpdate" -> execute(sql, args);
                default -> throw new AssertionError(m.getName());
            });
        }

        Object execute(String sql, Map<Integer, Object> args) throws SQLException {
            if (sql.contains("current_setting")) return rows(List.of(Map.of(1,true)));
            if (sql.contains("set_config")) { assertEquals(TENANT.toString(),args.get(1)); return true; }
            if (sql.contains("pg_advisory_xact_lock")) return true;
            if (sql.contains("LEFT JOIN LATERAL")) return rows(List.of(fact(A),fact(B)));
            if (sql.contains("iam.pm01_allowed_appointments(")) {
                authorityArguments = List.copyOf(args.values());
                String action = (String) args.get(6);
                events.add("authority:"+action);
                if (authorityDown) throw new SQLException("synthetic dependency failure");
                return rows((action.equals("profile.read") ? read : change).stream().map(id -> Map.of(1,id)).toList());
            }
            if (sql.startsWith("select account_id")) {
                events.add("session-read");
                return context == null ? rows(List.of()) : rows(List.of(Map.of("account_id",ACCOUNT,
                        "appointment_id",context,"account_epoch",2L,"tenant_epoch",3L,"row_version",1L)));
            }
            if (sql.startsWith("select appointment_id, input_version")) {
                events.add("receipt-read");
                return receipt == null ? rows(List.of()) : rows(List.of(Map.of(1,receipt,2,0L,3,1L)));
            }
            if (sql.startsWith("insert into iam.context_session")) { events.add("selection-write"); return 1; }
            if (sql.startsWith("insert into iam.context_switch_command")) { events.add("receipt-write"); return 1; }
            if (sql.contains("ops.append_identity_audit")) {
                events.add("audit:"+args.get(7));
                if (auditDown) throw new SQLException("synthetic audit failure");
                return true;
            }
            throw new AssertionError(sql);
        }

        static Map<String, Object> fact(UUID appointment) {
            return Map.ofEntries(Map.entry("account_id",ACCOUNT),Map.entry("person_id",PERSON),Map.entry("account_epoch",2L),
                    Map.entry("tenant_epoch",3L),Map.entry("appointment_id",appointment),Map.entry("primary_flag",false),
                    Map.entry("company_id",id(81)),Map.entry("company_name","Company"),Map.entry("department_id",id(82)),
                    Map.entry("department_name","Department"),Map.entry("position_id",id(83)),Map.entry("position_name","Position"));
        }

        static ResultSet rows(List<? extends Map<?, ?>> values) {
            var iterator = values.iterator();
            return proxy(ResultSet.class, new InvocationHandler() {
                private Map<?, ?> row;
                @Override public Object invoke(Object p, java.lang.reflect.Method m, Object[] a) {
                    return switch (m.getName()) {
                        case "next" -> { row = iterator.hasNext() ? iterator.next() : null; yield row != null; }
                        case "getBoolean", "getLong", "getObject", "getString" -> row.get(a[0]);
                        case "close" -> null;
                        default -> throw new AssertionError(m.getName());
                    };
                }
            });
        }

        static <T> T proxy(Class<T> type, InvocationHandler handler) {
            return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
        }
    }
}
