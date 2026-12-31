package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class JdbcSelectedOrganizationSessionTest {
    private static final UUID TENANT = id(1), ACCOUNT = id(2), PERSON = id(3), APPOINTMENT = id(4), SESSION = id(5);
    private static final long ACCOUNT_EPOCH = 4_294_967_301L, TENANT_EPOCH = 8_589_934_605L;
    private static final Actor ACTOR = new Actor(TENANT, ACCOUNT, PERSON, APPOINTMENT, ACCOUNT_EPOCH, TENANT_EPOCH, SESSION);
    private final OrganizationCommands.SessionCheck check = new JdbcSelectedOrganizationSession();

    @Test
    void rejectsInvalidTransactionsBeforePreparingAnySql() {
        var autoCommit = new Jdbc(true, Connection.TRANSACTION_READ_COMMITTED, List.of());
        assertThrows(SQLException.class, () -> check.current(autoCommit.connection, ACTOR));
        assertTrue(autoCommit.events.isEmpty());

        for (int isolation : new int[]{Connection.TRANSACTION_NONE, Connection.TRANSACTION_READ_UNCOMMITTED,
                Connection.TRANSACTION_REPEATABLE_READ, Connection.TRANSACTION_SERIALIZABLE}) {
            var wrongIsolation = new Jdbc(false, isolation, List.of());
            assertThrows(SQLException.class, () -> check.current(wrongIsolation.connection, ACTOR),
                    "isolation level " + isolation);
            assertTrue(wrongIsolation.events.isEmpty());
        }
    }

    @Test
    void acquiresSelectedSessionLockBeforePreparingAndExecutingTheBoundRead() throws SQLException {
        var db = new Jdbc(List.of(1));
        assertTrue(check.current(db.connection, ACTOR));
        assertEquals(List.of("prepare lock", "execute lock", "prepare read", "execute read"), db.events);
        assertMatches(db.lockSql, "^select\\s+pg_catalog\\s*\\.\\s*pg_try_advisory_xact_lock\\s*\\(\\s*"
                + "pg_catalog\\s*\\.\\s*hashtextextended\\s*\\(\\s*\\?\\s*,\\s*0\\s*\\)\\s*\\)\\s*;?$");
        assertEquals(Map.of(1, "oa:context:" + TENANT + ":" + SESSION), db.lockParameters);
        assertEquals(Map.of(1, TENANT, 2, SESSION, 3, ACCOUNT, 4, PERSON, 5, APPOINTMENT,
                6, ACCOUNT_EPOCH, 7, TENANT_EPOCH), db.readParameters);

        assertMatches(db.readSql, "\\bselect\\s+1(?:\\s+as\\s+\\w+)?\\s+from\\s+iam\\s*\\.\\s*context_session\\b");
        for (String table : List.of("tenant", "account", "person", "appointment", "company", "department", "position")) {
            assertMatches(db.readSql, "\\bjoin\\s+iam\\s*\\.\\s*" + table + "\\b");
        }
        assertMatches(db.readSql, "\\bwhere\\b");
        assertEquals(7L, db.readSql.chars().filter(ch -> ch == '?').count());
        assertEquals(7L, Pattern.compile("\\bstate\\s*=\\s*'active'|'active'\\s*=\\s*\\w+\\.state\\b")
                .matcher(db.readSql).results().count());
        for (String start : List.of("effective_from", "valid_from")) {
            assertMatches(db.readSql, "\\b" + start + "\\s*<=|>=\\s*\\w+\\." + start + "\\b");
        }
        for (String end : List.of("effective_to", "valid_to")) {
            assertMatches(db.readSql, "\\b" + end + "\\s+is\\s+null\\b");
            assertMatches(db.readSql, "\\b" + end + "\\s*>(?!=)|(?<![<>=])<\\s*\\w+\\." + end + "\\b");
        }
        for (String epoch : List.of("account_epoch", "tenant_epoch")) {
            assertMatches(db.readSql, "\\b" + epoch + "\\s*=\\s*\\?");
            assertMatches(db.readSql, "\\bauthz_epoch\\s*=\\s*\\w+\\." + epoch + "\\b|\\b" + epoch
                    + "\\s*=\\s*\\w+\\.authz_epoch\\b");
        }
        assertFalse(Pattern.compile("\\blimit\\s+1\\b").matcher(db.readSql).find(),
                "the query must not hide duplicate matches");
    }

    @Test
    void absentOrStaleSelectionReturnsFalseAfterTakingTheLock() throws SQLException {
        // Either case has no matching row when the database applies the selection predicates.
        var db = new Jdbc(List.of());
        assertFalse(check.current(db.connection, ACTOR));
        assertEquals(List.of("prepare lock", "execute lock", "prepare read", "execute read"), db.events);
    }

    @Test
    void duplicateAndMalformedSentinelsRaiseSqlException() {
        for (List<Integer> rows : List.of(List.of(1, 1), List.of(2), java.util.Collections.<Integer>singletonList(null))) {
            var db = new Jdbc(rows);
            assertThrows(SQLException.class, () -> check.current(db.connection, ACTOR), "rows " + rows);
            assertEquals(List.of("prepare lock", "execute lock", "prepare read", "execute read"), db.events);
        }
    }

    @Test
    void lockFailurePreventsAnySelectedSessionRead() {
        var db = new Jdbc(List.of(1));
        db.lockFailure = new SQLException("synthetic lock failure", "08006");
        assertSame(db.lockFailure, assertThrows(SQLException.class, () -> check.current(db.connection, ACTOR)));
        assertEquals(List.of("prepare lock", "execute lock"), db.events);
    }

    @Test
    void busySelectionAbortsBeforeReadRatherThanWaitingUnderTheFence() {
        var db = new Jdbc(List.of(1));
        db.acquired = false;
        assertEquals("55P03", assertThrows(SQLException.class, () -> check.current(db.connection, ACTOR)).getSQLState());
        assertEquals(List.of("prepare lock", "execute lock"), db.events);
    }

    private static final class Jdbc {
        final List<String> events = new ArrayList<>();
        final Map<Integer, Object> lockParameters = new HashMap<>(), readParameters = new HashMap<>();
        final Connection connection;
        private final List<Integer> rows;
        String lockSql, readSql;
        SQLException lockFailure;
        boolean acquired = true;

        Jdbc(List<Integer> rows) {
            this(false, Connection.TRANSACTION_READ_COMMITTED, rows);
        }

        Jdbc(boolean autoCommit, int isolation, List<Integer> rows) {
            this.rows = rows;
            connection = fake(Connection.class, (p, method, args) -> switch (method.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> isolation;
                case "prepareStatement" -> prepare((String) args[0]);
                default -> throw new AssertionError("Unexpected connection call: " + method.getName());
            });
        }

        private PreparedStatement prepare(String sql) {
            String normalized = sql.strip().toLowerCase(Locale.ROOT);
            boolean lock = normalized.contains("pg_try_advisory_xact_lock");
            if (lock) {
                lockSql = normalized;
            } else {
                readSql = normalized;
            }
            events.add(lock ? "prepare lock" : "prepare read");
            var bindings = lock ? lockParameters : readParameters;
            return fake(PreparedStatement.class, (p, method, args) -> switch (method.getName()) {
                case "setObject", "setString", "setLong" -> {
                    bindings.put((Integer) args[0], args[1]);
                    yield null;
                }
                case "executeQuery" -> {
                    events.add(lock ? "execute lock" : "execute read");
                    if (!lock) yield resultSet();
                    if (lockFailure != null) throw lockFailure;
                    var first = new boolean[]{true};
                    yield fake(ResultSet.class, (r, accessor, ignored) -> switch (accessor.getName()) {
                        case "next" -> { boolean next = first[0]; first[0] = false; yield next; }
                        case "getBoolean" -> acquired;
                        case "wasNull" -> false;
                        case "close" -> null;
                        default -> throw new AssertionError(accessor.getName());
                    });
                }
                case "close" -> null;
                default -> throw new AssertionError("Unexpected statement call: " + method.getName());
            });
        }

        private ResultSet resultSet() {
            int[] row = {-1};
            return fake(ResultSet.class, (p, method, args) -> switch (method.getName()) {
                case "next" -> ++row[0] < rows.size();
                case "getInt", "getLong", "getObject" -> {
                    assertEquals(1, args[0], "only the sentinel column may be read");
                    Integer value = rows.get(row[0]);
                    yield switch (method.getName()) {
                        case "getInt" -> value == null ? 0 : value.intValue();
                        case "getLong" -> value == null ? 0L : value.longValue();
                        default -> value;
                    };
                }
                case "wasNull" -> rows.get(row[0]) == null;
                case "close" -> null;
                default -> throw new AssertionError("Unexpected result set call: " + method.getName());
            });
        }
    }

    private static void assertMatches(String sql, String expression) {
        assertTrue(Pattern.compile(expression).matcher(sql).find(), () -> "Expected " + expression + " in: " + sql);
    }

    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }

    private static UUID id(long n) {
        return new UUID(0, n);
    }
}
