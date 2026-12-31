package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.organization.OrganizationCommands.Action;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.Effect;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JdbcOrganizationAuditTest {
    private static final Actor ACTOR = new Actor(id(1), id(2), id(3), id(4), 5, 6, id(99));
    private static final ApiProtocol.RequestIds IDS = new ApiProtocol.RequestIds("synthetic-request", id(8).toString());
    private static final UUID RECORD = id(13);

    @Test
    void successBindsOnlyStableIdsVersionAndServerTraceOnBorrowedConnection() throws SQLException {
        var db = new Call(1);
        var audit = new JdbcOrganizationAudit(() -> RECORD);
        audit.success(db.connection, ACTOR, Action.ORG_UPDATE, new Effect(id(9), 3L), 26L, IDS);
        assertEquals(Map.of(1, RECORD, 2, ACTOR.account(), 3, ACTOR.appointment(), 4, "org.update", 5, id(9), 6, 3L,
                7, 26L, 8, "ALLOW", 9, "AUTHORIZED", 10, id(8).toString()), db.values);
        assertTrue(db.sql.contains("ops.append_org_audit"));
        assertFalse(db.values.containsValue(IDS.requestId()));
    }

    @Test
    void denialNeverIncludesResourceOrVersionAndOnlyUsesClosedReasons() throws SQLException {
        var db = new Call(1);
        var audit = new JdbcOrganizationAudit(() -> RECORD);
        audit.denial(db.connection, ACTOR, Action.ACCOUNT_UPDATE, ErrorCode.ACCESS_DENIED, 26L, IDS);
        assertEquals(Map.of(5, Types.OTHER, 6, Types.BIGINT), db.nulls);
        assertFalse(db.values.containsKey(5));
        assertFalse(db.values.containsKey(6));
        assertEquals("DENY", db.values.get(8));
        assertEquals("ACCESS_DENIED", db.values.get(9));
        var unsupported = new Call(1);
        assertThrows(SQLException.class, () -> audit.denial(unsupported.connection, ACTOR, Action.ACCOUNT_UPDATE,
                ErrorCode.AUDIT_UNAVAILABLE, 26L, IDS));
        assertNull(unsupported.sql);
    }

    @Test
    void missingTrustedVersionAndMalformedTraceNeverReachDatabaseAppend() {
        var db = new Call(1);
        var audit = new JdbcOrganizationAudit(() -> RECORD);
        assertThrows(SQLException.class, () -> audit.success(db.connection, ACTOR, Action.ORG_UPDATE, new Effect(id(9), 3L), -1L, IDS));
        assertNull(db.sql);
        assertThrows(SQLException.class, () -> audit.denial(db.connection, ACTOR, Action.ORG_UPDATE,
                ErrorCode.ACCESS_DENIED, 26L, new ApiProtocol.RequestIds("req", "not-server-uuid")));
        assertNull(db.sql);
    }

    @Test
    void zeroOrMultipleDatabaseResultsFailClosed() {
        for (int count : new int[]{0, 2}) {
            var db = new Call(count);
            var audit = new JdbcOrganizationAudit(() -> RECORD);
            assertThrows(SQLException.class, () -> audit.success(db.connection, ACTOR, Action.ORG_UPDATE, new Effect(id(9), 3L), 26L, IDS));
        }
    }

    private static final class Call {
        final Map<Integer, Object> values = new HashMap<>();
        final Map<Integer, Integer> nulls = new HashMap<>();
        final Connection connection;
        String sql;
        Call(int rows) {
            int[] left = {rows};
            connection = fake(Connection.class, (p, m, a) -> {
                if (!m.getName().equals("prepareStatement")) throw new AssertionError(m.getName());
                sql = (String) a[0];
                return fake(PreparedStatement.class, (s, sm, sa) -> switch (sm.getName()) {
                    case "setObject", "setString", "setLong" -> { values.put((Integer)sa[0], sa[1]); yield null; }
                    case "setNull" -> { nulls.put((Integer)sa[0], (Integer)sa[1]); yield null; }
                    case "close" -> null;
                    case "executeQuery" -> fake(ResultSet.class, (r, rm, ra) -> switch (rm.getName()) {
                        case "next" -> left[0]-- > 0;
                        case "close" -> null;
                        default -> throw new AssertionError(rm.getName());
                    });
                    default -> throw new AssertionError(sm.getName());
                });
            });
        }
    }

    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
