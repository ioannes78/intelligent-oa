package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import internal.intelligentoa.organization.OrganizationDirectory.Action;
import internal.intelligentoa.organization.OrganizationDirectory.Key;
import internal.intelligentoa.organization.OrganizationDirectory.Kind;
import internal.intelligentoa.organization.OrganizationDirectory.Row;
import internal.intelligentoa.organization.OrganizationDirectory.Slice;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** JDBC proxies verify bindings and fixed SQL shape, not PostgreSQL execution or RLS. */
class JdbcOrganizationDirectoryTest {
    private static final UUID TENANT = id(1), COMPANY = id(2);
    private static final Instant AT = Instant.parse("2026-01-02T03:04:05.123456Z");
    private static final Slice ORGS = new Slice(TENANT, COMPANY, Action.ORGS, AT);
    private static final Slice PEOPLE = new Slice(TENANT, COMPANY, Action.PEOPLE, AT);
    private final OrganizationDirectory.Rows repository = new JdbcOrganizationDirectory();

    @Test
    void orgsFirstPageScopesBothBranchesAndPreservesTheSameIdForDistinctKinds() throws SQLException {
        var db = new Jdbc(raw(0, COMPANY, "Company"), raw(1, COMPANY, "Department"));
        var rows = repository.read(db.connection, ORGS, null, 2);
        assertEquals(List.of(row(Kind.COMPANY, COMPANY, "Company"), row(Kind.DEPARTMENT, COMPANY, "Department")), rows);
        assertThrows(UnsupportedOperationException.class, rows::clear);
        assertEquals(Map.of(1, TENANT, 2, COMPANY, 3, 2, 4, 2), db.bindings);
        assertEquals(List.of("prepare", "execute query", "close rows", "close statement"), db.events);
        assertOrgsScope(db.sql);
        assertSql(db.sql, "select 0::smallint as kind, co.id, co.name from current_company co union all (");
        assertSql(db.sql, "order by d.id limit ? ) order by kind, id limit ?");
    }

    @Test
    void orgsAfterCompanyReadsOnlyDepartmentsIncludingAnEqualId() throws SQLException {
        var db = new Jdbc(raw(1, COMPANY, "Department"));
        assertEquals(List.of(row(Kind.DEPARTMENT, COMPANY, "Department")),
                repository.read(db.connection, ORGS, new Key(Kind.COMPANY, COMPANY), 101));
        assertEquals(Map.of(1, TENANT, 2, COMPANY, 3, 101), db.bindings);
        assertOrgsScope(db.sql);
        assertSql(db.sql, "where d.state = 'active' order by d.id limit ?");
        assertFalse(db.sql.contains("union"));
    }

    @Test
    void orgsAfterDepartmentUsesStrictUuidPredicateAndUnsignedPostgresOrdering() throws SQLException {
        var before = new UUID(0, Long.MAX_VALUE);
        var highLowWord = new UUID(0, Long.MIN_VALUE);
        var highHighWord = new UUID(Long.MIN_VALUE, 0);
        var db = new Jdbc(raw(1, highLowWord, "Department A"), raw(1, highHighWord, "Department B"));
        assertEquals(List.of(row(Kind.DEPARTMENT, highLowWord, "Department A"), row(Kind.DEPARTMENT, highHighWord, "Department B")),
                repository.read(db.connection, ORGS, new Key(Kind.DEPARTMENT, before), 2));
        assertEquals(Map.of(1, TENANT, 2, COMPANY, 3, before, 4, 2), db.bindings);
        assertOrgsScope(db.sql);
        assertSql(db.sql, "and d.id > ?::uuid order by d.id limit ?");
        assertFalse(db.sql.contains("union"));
    }

    @Test
    void peopleRequiresTheRestrictedAdapterBeforeAnyStatementIsPrepared() {
        var db = new Jdbc();
        assertThrows(SQLException.class, () -> repository.read(db.connection, PEOPLE, null, 2));
        assertThrows(SQLException.class, () -> repository.read(db.connection, PEOPLE, new Key(Kind.PERSON, id(6)), 101));
        assertTrue(db.events.isEmpty());
    }

    @Test
    void rejectsInvalidInputsScopeAndCursorKindsBeforePreparingAnySql() {
        var db = new Jdbc();
        assertThrows(SQLException.class, () -> repository.read(null, ORGS, null, 2));
        assertThrows(SQLException.class, () -> repository.read(db.connection, null, null, 2));
        for (Slice invalid : List.of(new Slice(null, COMPANY, Action.ORGS, AT), new Slice(id(0), COMPANY, Action.ORGS, AT),
                new Slice(TENANT, null, Action.ORGS, AT), new Slice(TENANT, id(0), Action.ORGS, AT),
                new Slice(TENANT, COMPANY, null, AT), new Slice(TENANT, COMPANY, Action.ORGS, null),
                new Slice(TENANT, COMPANY, Action.PEOPLE, Instant.MAX), new Slice(TENANT, COMPANY, Action.PEOPLE, Instant.MIN),
                new Slice(TENANT, COMPANY, Action.PEOPLE, AT.plusNanos(1)))) {
            assertThrows(SQLException.class, () -> repository.read(db.connection, invalid, null, 2));
        }
        for (Key invalid : List.of(new Key(Kind.PERSON, id(8)), new Key(Kind.COMPANY, id(8)),
                new Key(null, id(8)), new Key(Kind.DEPARTMENT, null), new Key(Kind.DEPARTMENT, id(0)))) {
            assertThrows(SQLException.class, () -> repository.read(db.connection, ORGS, invalid, 2));
        }
        assertThrows(SQLException.class, () -> repository.read(db.connection, PEOPLE, new Key(Kind.COMPANY, COMPANY), 2));
        for (int invalid : new int[]{0, 1, 102, Integer.MAX_VALUE}) {
            assertThrows(SQLException.class, () -> repository.read(db.connection, ORGS, null, invalid));
        }
        assertTrue(db.events.isEmpty());
    }

    @Test
    void rejectsAutoCommitAndAnyNonReadCommittedTransaction() {
        var auto = new Jdbc();
        auto.autoCommit = true;
        assertThrows(SQLException.class, () -> repository.read(auto.connection, ORGS, null, 2));
        assertTrue(auto.events.isEmpty());
        for (int isolation : new int[]{Connection.TRANSACTION_NONE, Connection.TRANSACTION_READ_UNCOMMITTED,
                Connection.TRANSACTION_REPEATABLE_READ, Connection.TRANSACTION_SERIALIZABLE}) {
            var db = new Jdbc();
            db.isolation = isolation;
            assertThrows(SQLException.class, () -> repository.read(db.connection, ORGS, null, 2));
            assertTrue(db.events.isEmpty());
        }
    }

    @Test
    void rejectsInvalidRowsAndClosesResourcesWithoutReturningAPartialPage() {
        for (Raw invalid : List.of(raw(null, id(6), "Department"), raw(9, id(6), "Department"), raw(2, id(6), "Department"),
                raw(1, null, "Department"), raw(1, id(0), "Department"), raw(1, id(6).toString(), "Department"),
                raw(1, id(6), null), raw(1, id(6), " "), raw(1, id(6), "P\u0000"),
                raw(1, id(6), "\uD800"), raw(1, id(6), "a".repeat(201)))) {
            var db = new Jdbc(raw(1, id(5), "Department"), invalid);
            assertThrows(SQLException.class, () -> repository.read(db.connection, ORGS, null, 2));
            assertEquals(List.of("prepare", "execute query", "close rows", "close statement"), db.events);
        }
        var otherCompany = new Jdbc(raw(0, id(3), "Wrong company"));
        assertThrows(SQLException.class, () -> repository.read(otherCompany.connection, ORGS, null, 2));
    }

    @Test
    void rejectsDuplicatesDescendingRowsAndKeysAtOrBeforeTheContinuation() {
        for (Raw invalid : List.of(raw(1, id(5), "Duplicate"), raw(1, id(4), "Descending"))) {
            var db = new Jdbc(raw(1, id(5), "Department"), invalid);
            assertThrows(SQLException.class, () -> repository.read(db.connection, ORGS, null, 2));
        }
        for (UUID invalid : List.of(id(5), id(4))) {
            var db = new Jdbc(raw(1, invalid, "Department"));
            assertThrows(SQLException.class, () -> repository.read(db.connection, ORGS, new Key(Kind.DEPARTMENT, id(5)), 2));
        }
        var db = new Jdbc(raw(0, COMPANY, "Repeated company"));
        assertThrows(SQLException.class, () -> repository.read(db.connection, ORGS, new Key(Kind.COMPANY, COMPANY), 2));
    }

    @Test
    void detectsRowsPastSqlLimitAndDoesNotReadAnyOfTheirColumns() throws SQLException {
        var max = IntStream.rangeClosed(1, 101).mapToObj(n -> raw(1, id(n), "Department")).toArray(Raw[]::new);
        var db = new Jdbc(max);
        assertEquals(101, repository.read(db.connection, ORGS, null, 101).size());
        assertEquals(101 * 3, db.columnReads);
        var tooMany = new Jdbc(raw(1, id(1), "Department"), raw(1, id(2), "Department"), raw(1, id(3), "Not read"));
        assertThrows(SQLException.class, () -> repository.read(tooMany.connection, ORGS, null, 2));
        assertEquals(2 * 3, tooMany.columnReads);
        assertEquals(List.of("prepare", "execute query", "close rows", "close statement"), tooMany.events);
    }

    @Test
    void propagatesResultReadFailureAndClosesBothJdbcResources() {
        var db = new Jdbc(raw(1, id(5), "Department"));
        db.nextFailure = new SQLException("synthetic interrupted query");
        assertSame(db.nextFailure, assertThrows(SQLException.class, () -> repository.read(db.connection, ORGS, null, 2)));
        assertEquals(List.of("prepare", "execute query", "close rows", "close statement"), db.events);
    }

    private static void assertOrgsScope(String sql) {
        assertSql(sql, "select co.tenant_id, co.id, co.name from iam.company co where co.tenant_id = ?::uuid"
                + " and co.tenant_id = iam.current_tenant() and co.id = ?::uuid and co.state = 'active'");
        assertSql(sql, "select 1::smallint as kind, d.id, d.name from current_company co join iam.department d"
                + " on (d.tenant_id, d.company_id) = (co.tenant_id, co.id) where d.state = 'active'");
        for (String forbidden : List.of(".parent_id", "iam.person", "iam.appointment", "iam.position")) {
            assertFalse(sql.contains(forbidden), sql);
        }
        assertNoNonDirectoryFieldsOrUnboundedPaging(sql);
    }

    private static void assertNoNonDirectoryFieldsOrUnboundedPaging(String sql) {
        for (String forbidden : List.of("*", "iam.account", ".person_no", ".subject", ".issuer", ".authz_epoch",
                ".primary_flag", ".code", ".row_version", ".created_", ".updated_", "offset", "count(", "distinct",
                "statement_timestamp", "clock_timestamp", "current_timestamp", "now(")) {
            assertFalse(sql.contains(forbidden), sql);
        }
    }

    private static void assertSql(String sql, String fragment) {
        assertTrue(sql.contains(fragment), () -> "Expected SQL fragment [" + fragment + "] in [" + sql + "]");
    }

    private static Row row(Kind kind, UUID id, String name) { return new Row(new Key(kind, id), name); }
    private static Raw raw(Integer rank, Object id, String name) { return new Raw(rank, id, name); }
    private static UUID id(long n) { return new UUID(0, n); }
    private record Raw(Integer rank, Object id, String name) {}

    private static final class Jdbc {
        final List<String> events = new ArrayList<>();
        final Map<Integer, Object> bindings = new HashMap<>();
        final Connection connection;
        boolean autoCommit;
        int isolation = Connection.TRANSACTION_READ_COMMITTED;
        int columnReads;
        String sql;
        SQLException nextFailure;
        private final Raw[] rows;

        Jdbc(Raw... rows) {
            this.rows = rows;
            connection = fake(Connection.class, (p, method, args) -> switch (method.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> isolation;
                case "prepareStatement" -> prepare((String) args[0]);
                default -> throw new AssertionError("Unexpected Connection call: " + method.getName());
            });
        }

        private PreparedStatement prepare(String query) {
            sql = query.strip().toLowerCase(Locale.ROOT).replaceAll("\\s+", " ");
            events.add("prepare");
            return fake(PreparedStatement.class, (p, method, args) -> switch (method.getName()) {
                case "setObject", "setInt" -> {
                    int i = (Integer) args[0];
                    assertFalse(bindings.containsKey(i), "repeated bind");
                    bindings.put(i, args[1]);
                    yield null;
                }
                case "executeQuery" -> {
                    int expected = (int) sql.chars().filter(ch -> ch == '?').count();
                    assertEquals(expected, bindings.size());
                    for (int i = 1; i <= expected; i++) assertTrue(bindings.containsKey(i));
                    events.add("execute query");
                    yield resultSet();
                }
                case "close" -> { events.add("close statement"); yield null; }
                default -> throw new AssertionError("Unexpected PreparedStatement call: " + method.getName());
            });
        }

        private ResultSet resultSet() {
            int[] index = {-1};
            return fake(ResultSet.class, (p, method, args) -> switch (method.getName()) {
                case "next" -> {
                    if (nextFailure != null) throw nextFailure;
                    yield ++index[0] < rows.length;
                }
                case "getShort" -> {
                    assertEquals("kind", args[0]);
                    columnReads++;
                    var rank = rows[index[0]].rank();
                    yield rank == null ? (short) 0 : rank.shortValue();
                }
                case "wasNull" -> rows[index[0]].rank() == null;
                case "getObject" -> { assertEquals("id", args[0]); columnReads++; yield rows[index[0]].id(); }
                case "getString" -> { assertEquals("name", args[0]); columnReads++; yield rows[index[0]].name(); }
                case "close" -> { events.add("close rows"); yield null; }
                default -> throw new AssertionError("Unexpected ResultSet call: " + method.getName());
            });
        }
    }

    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
