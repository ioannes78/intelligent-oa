package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantAppointmentReader.BeneficiaryState.CURRENT;
import static internal.intelligentoa.authorization.GrantAppointmentReader.BeneficiaryState.HISTORICAL;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.GrantAppointmentReader.Membership;
import internal.intelligentoa.authorization.GrantExecution.Boundary;
import internal.intelligentoa.authorization.GrantExecution.Terms;
import internal.intelligentoa.authorization.GrantReviewWorkflow.Performer;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class GrantAppointmentReaderTest {
    private static final UUID TENANT = id(1), COMPANY = id(2), OTHER = id(3);
    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-06-01T12:00:00.123456Z");
    private static final Boundary BOUNDARY = new Boundary(TENANT, NOW.toInstant(), 4);
    private static final Performer ACTOR = new Performer(TENANT, id(4), id(5), id(6));
    private static final Terms TERMS = new Terms(TENANT, COMPANY, id(7), id(8), id(9), "ops",
            NOW.plusDays(1).toInstant(), NOW.plusDays(2).toInstant());
    private final GrantAppointmentReader reader = new GrantAppointmentReader();

    @Test void readsOnlyExactTenantActorAndBeneficiaryWithNowaitOnUnfencedRows() throws SQLException {
        var db = new Db(List.of(current()));
        assertEquals(new Membership(BOUNDARY, ACTOR, COMPANY, TERMS, CURRENT), read(db));
        assertEquals(Map.of(1, TENANT, 2, ACTOR.appointment(), 3, ACTOR.person(),
                4, TERMS.appointment(), 5, TERMS.person(), 6, COMPANY), db.bound);
        String sql = db.sql.toLowerCase(Locale.ROOT).replaceAll("\\s+", " ").strip();
        assertTrue(sql.startsWith("select "));
        assertTrue(sql.contains("aa.tenant_id = ? and aa.tenant_id = iam.current_tenant()"));
        assertTrue(sql.contains("aa.id = ? and aa.person_id = ? and ba.id = ? and ba.person_id = ? and ba.company_id = ?"));
        assertTrue(sql.contains("(ba.tenant_id, ba.company_id) = (aa.tenant_id, aa.company_id)"));
        assertTrue(sql.contains("(bp.tenant_id, bp.id) = (ba.tenant_id, ba.person_id)"));
        assertTrue(sql.contains("(co.tenant_id, co.id) = (ba.tenant_id, ba.company_id)"));
        assertTrue(sql.contains("(d.tenant_id, d.company_id, d.id) = (ba.tenant_id, ba.company_id, ba.department_id)"));
        assertTrue(sql.contains("(pos.tenant_id, pos.company_id, pos.id) = (ba.tenant_id, ba.company_id, ba.position_id)"));
        assertTrue(sql.endsWith("limit 2 for share of bp, pos nowait"));
        assertFalse(sql.contains("skip locked"));
        assertTrue(db.resultClosed && db.statementClosed);
    }

    @Test void appointmentWindowIsHalfOpenAtLockedTimeNotGrantTermsOrJdbcClock() throws SQLException {
        var row = current();
        row.put("valid_from", NOW);
        row.put("valid_to", NOW.plusNanos(1_000));
        assertEquals(CURRENT, read(new Db(List.of(row))).beneficiary());
        row.put("valid_from", NOW.minusDays(1));
        row.put("valid_to", NOW);
        assertEquals(HISTORICAL, read(new Db(List.of(row))).beneficiary());
        row.put("valid_from", NOW.plusNanos(1_000));
        row.remove("valid_to");
        assertEquals(HISTORICAL, read(new Db(List.of(row))).beneficiary());
    }

    @Test void closedAppointmentOrAnyDisabledSubjectStillHasExactHistoricalMembership() throws SQLException {
        var ended = current();
        ended.put("appointment_state", "ENDED");
        ended.put("valid_to", NOW.minusNanos(1_000));
        assertEquals(HISTORICAL, read(new Db(List.of(ended))).beneficiary());
        for (String column : List.of("person_state", "company_state", "department_state", "position_state")) {
            var row = current();
            row.put(column, "DISABLED");
            assertEquals(HISTORICAL, read(new Db(List.of(row))).beneficiary(), column);
        }
    }

    @Test void absenceIsNotHistoryAndDuplicateEvidenceIsRejected() throws SQLException {
        var absent = new Db(List.of());
        assertNull(read(absent));
        assertTrue(absent.resultClosed && absent.statementClosed);
        var duplicate = new Db(List.of(current(), current()));
        assertThrows(SQLException.class, () -> read(duplicate));
        assertTrue(duplicate.resultClosed && duplicate.statementClosed);
    }

    @Test void mismatchedOrMissingProjectionNeverConfirmsMembership() {
        for (String column : List.of("tenant_id", "actor_appointment_id", "actor_person_id", "actor_company_id",
                "beneficiary_appointment_id", "beneficiary_person_id", "beneficiary_company_id")) {
            var row = current();
            row.put(column, OTHER);
            assertThrows(SQLException.class, () -> read(new Db(List.of(row))), column);
            row.remove(column);
            assertThrows(SQLException.class, () -> read(new Db(List.of(row))), column);
        }
    }

    @Test void incompleteOrInvalidStatusesAndWindowsAreNotHistory() {
        for (String column : List.of("appointment_state", "person_state", "company_state", "department_state", "position_state")) {
            var row = current();
            row.put(column, "UNKNOWN");
            assertThrows(SQLException.class, () -> read(new Db(List.of(row))), column);
            row.remove(column);
            assertThrows(SQLException.class, () -> read(new Db(List.of(row))), column);
        }
        var row = current();
        row.remove("valid_from");
        assertThrows(SQLException.class, () -> read(new Db(List.of(row))));
        row.put("valid_from", OffsetDateTime.MIN);
        assertThrows(SQLException.class, () -> read(new Db(List.of(row))));
        row.put("valid_from", NOW);
        row.put("valid_to", OffsetDateTime.MAX);
        assertThrows(SQLException.class, () -> read(new Db(List.of(row))));
        row.put("valid_to", NOW);
        assertThrows(SQLException.class, () -> read(new Db(List.of(row))));
        row.remove("valid_to");
        row.put("appointment_state", "ENDED");
        assertThrows(SQLException.class, () -> read(new Db(List.of(row))));
    }

    @Test void refusesUnboundInputsAndUnsupportedTransactionsBeforeSql() throws SQLException {
        var db = new Db(List.of());
        assertNull(reader.read(db.connection, null, ACTOR, TERMS));
        assertNull(reader.read(db.connection, BOUNDARY, null, TERMS));
        assertNull(reader.read(db.connection, BOUNDARY, ACTOR, null));
        assertNull(reader.read(db.connection, new Boundary(TENANT, null, 4), ACTOR, TERMS));
        assertNull(reader.read(db.connection, new Boundary(TENANT, NOW.toInstant(), -1), ACTOR, TERMS));
        assertNull(reader.read(db.connection, BOUNDARY, new Performer(OTHER, ACTOR.account(), ACTOR.person(), ACTOR.appointment()), TERMS));
        assertNull(reader.read(db.connection, BOUNDARY, new Performer(TENANT, ACTOR.account(), ACTOR.person(), id(0)), TERMS));
        assertNull(reader.read(db.connection, BOUNDARY, ACTOR,
                new Terms(OTHER, COMPANY, TERMS.appointment(), TERMS.person(), TERMS.publishedRoleRelease(), TERMS.purpose(),
                        TERMS.validFrom(), TERMS.validTo())));
        db.autoCommit = true;
        assertThrows(SQLException.class, () -> read(db));
        db.autoCommit = false;
        db.isolation = Connection.TRANSACTION_REPEATABLE_READ;
        assertThrows(SQLException.class, () -> read(db));
        assertNull(db.sql);
    }

    @Test void lockUnavailablePropagatesRatherThanReturningHistoricalOrRetrying() {
        var db = new Db(List.of());
        db.executeFailure = new SQLException("row locked", "55P03");
        assertSame(db.executeFailure, assertThrows(SQLException.class, () -> read(db)));
        assertTrue(db.statementClosed);
    }

    private Membership read(Db db) throws SQLException {
        return reader.read(db.connection, BOUNDARY, ACTOR, TERMS);
    }

    private static Map<String, Object> current() {
        return new HashMap<>(Map.ofEntries(Map.entry("tenant_id", TENANT),
                Map.entry("actor_appointment_id", ACTOR.appointment()), Map.entry("actor_person_id", ACTOR.person()),
                Map.entry("actor_company_id", COMPANY), Map.entry("beneficiary_appointment_id", TERMS.appointment()),
                Map.entry("beneficiary_person_id", TERMS.person()), Map.entry("beneficiary_company_id", COMPANY),
                Map.entry("appointment_state", "ACTIVE"), Map.entry("valid_from", NOW.minusDays(1)),
                Map.entry("person_state", "ACTIVE"), Map.entry("company_state", "ACTIVE"),
                Map.entry("department_state", "ACTIVE"), Map.entry("position_state", "ACTIVE")));
    }

    private static final class Db {
        final Connection connection;
        final Map<Integer, Object> bound = new HashMap<>();
        String sql;
        boolean autoCommit, resultClosed, statementClosed;
        int isolation = Connection.TRANSACTION_READ_COMMITTED;
        SQLException executeFailure;

        Db(List<Map<String, Object>> rows) {
            connection = proxy(Connection.class, (p, method, a) -> switch (method.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> isolation;
                case "prepareStatement" -> {
                    assertNull(sql, "membership must be read in one statement");
                    sql = (String) a[0];
                    yield proxy(PreparedStatement.class, (s, m, args) -> switch (m.getName()) {
                        case "setObject" -> { bound.put((Integer) args[0], args[1]); yield null; }
                        case "executeQuery" -> {
                            if (executeFailure != null) throw executeFailure;
                            int[] index = {-1};
                            yield proxy(ResultSet.class, (r, n, input) -> switch (n.getName()) {
                                case "next" -> ++index[0] < rows.size();
                                case "getObject" -> ((Class<?>) input[1]).cast(rows.get(index[0]).get(input[0]));
                                case "getString" -> (String) rows.get(index[0]).get(input[0]);
                                case "close" -> { resultClosed = true; yield null; }
                                default -> throw new AssertionError(n.getName());
                            });
                        }
                        case "close" -> { statementClosed = true; yield null; }
                        default -> throw new AssertionError(m.getName());
                    });
                }
                default -> throw new AssertionError(method.getName());
            });
        }
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler));
    }

    private static UUID id(long value) { return new UUID(0, value); }
}
