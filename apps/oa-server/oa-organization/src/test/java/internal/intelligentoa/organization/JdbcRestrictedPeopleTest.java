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
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** JDBC contract tests only: proxies return fixture rows and do not interpret SQL. */
class JdbcRestrictedPeopleTest {
    private static final UUID TENANT = id(1), COMPANY = id(2), NAMED = id(5), ID_ONLY = id(6), OUTSIDE = id(7);
    private static final Instant AT = Instant.parse("2026-01-02T03:04:05.123456Z");
    private static final Slice PEOPLE = new Slice(TENANT, COMPANY, Action.PEOPLE, AT);
    private static final PeopleVisibility.Plan MIXED = new PeopleVisibility.Plan(Set.of(NAMED, ID_ONLY), Set.of(NAMED));
    private static final List<String> COMPLETE = List.of("create 1", "create 2", "prepare", "execute", "close rows",
            "close statement", "free 2", "free 1");
    private final OrganizationDirectory.RestrictedRows repository = new JdbcOrganizationDirectory();

    @Test
    void firstPageBindsSeparateUuidArraysAndProjectsOnlyAllowedNamesBeforeLimit() throws SQLException {
        var db = new Jdbc(person(NAMED, "合成人员"), person(ID_ONLY, null));
        var result = repository.readRestrictedPeople(db.connection, PEOPLE, MIXED, null, 2);
        assertEquals(List.of(new Row(key(NAMED), "合成人员"), new Row(key(ID_ONLY), null)), result);
        assertThrows(UnsupportedOperationException.class, result::clear);
        assertBindings(db, MIXED, null, 2);
        assertEquals(COMPLETE, db.events);
        assertTrue(db.sql.startsWith("select 2::smallint as kind, p.id, case when p.id = any (?::uuid[])"
                + " then p.name else null end as name from iam.company co join iam.person p on p.tenant_id = co.tenant_id"), db.sql);
        assertTrue(db.sql.contains("cross join (values (?::timestamptz)) as checked_at(at_time)"), db.sql);
        assertTrue(db.sql.contains("where co.tenant_id = ?::uuid and co.tenant_id = iam.current_tenant()"
                + " and co.id = ?::uuid and co.state = 'active' and p.state = 'active' and exists ("), db.sql);
        assertTrue(db.sql.contains("join iam.department d on (d.tenant_id, d.company_id, d.id) ="
                + " (ap.tenant_id, ap.company_id, ap.department_id)"), db.sql);
        assertTrue(db.sql.contains("join iam.position pos on (pos.tenant_id, pos.company_id, pos.id) ="
                + " (ap.tenant_id, ap.company_id, ap.position_id)"), db.sql);
        assertTrue(db.sql.endsWith("where (ap.tenant_id, ap.company_id, ap.person_id) = (co.tenant_id, co.id, p.id)"
                + " and ap.state = 'active' and d.state = 'active' and pos.state = 'active'"
                + " and ap.valid_from <= checked_at.at_time and (ap.valid_to is null or checked_at.at_time < ap.valid_to) )"
                + " and p.id = any (?::uuid[]) order by p.id limit ?"), db.sql);
        for (String forbidden : List.of("offset", "count(", "iam.account", ".person_no", "select *", "p.id >")) {
            assertFalse(db.sql.contains(forbidden), db.sql);
        }
    }

    @Test
    void continuationBindsStrictKeyAfterWhitelistWithEmptyNamedArrayAndUnsignedUuidOrder() throws SQLException {
        var after = key(new UUID(0, Long.MAX_VALUE));
        var next = new UUID(0, Long.MIN_VALUE);
        var last = new UUID(Long.MIN_VALUE, 0);
        var visibility = new PeopleVisibility.Plan(Set.of(next, last), Set.of());
        var db = new Jdbc(person(next, null), person(last, null));
        assertEquals(List.of(new Row(key(next), null), new Row(key(last), null)),
                repository.readRestrictedPeople(db.connection, PEOPLE, visibility, after, 101));
        assertBindings(db, visibility, after, 101);
        assertTrue(db.sql.endsWith("and p.id = any (?::uuid[]) and p.id > ?::uuid order by p.id limit ?"), db.sql);
        assertEquals(COMPLETE, db.events);
    }

    @Test
    void emptyVisibilityStillRejectsInvalidScopeAndConnectionWithoutPreparingSql() throws SQLException {
        var empty = new PeopleVisibility.Plan(Set.of(), Set.of());
        var db = new Jdbc();
        assertEquals(List.of(), repository.readRestrictedPeople(db.connection, PEOPLE, empty, null, 2));
        assertThrows(SQLException.class, () -> repository.readRestrictedPeople(null, PEOPLE, empty, null, 2));
        assertThrows(SQLException.class, () -> repository.readRestrictedPeople(db.connection, null, empty, null, 2));
        assertThrows(SQLException.class, () -> repository.readRestrictedPeople(db.connection, PEOPLE, null, null, 2));
        for (var scope : List.of(new Slice(TENANT, COMPANY, Action.ORGS, AT), new Slice(TENANT, id(0), Action.PEOPLE, AT),
                new Slice(TENANT, COMPANY, Action.PEOPLE, AT.plusNanos(1)))) {
            assertThrows(SQLException.class, () -> repository.readRestrictedPeople(db.connection, scope, empty, null, 2));
        }
        assertThrows(SQLException.class, () -> repository.readRestrictedPeople(db.connection, PEOPLE, empty,
                new Key(Kind.COMPANY, COMPANY), 2));
        assertThrows(SQLException.class, () -> repository.readRestrictedPeople(db.connection, PEOPLE, empty, null, 102));
        db.autoCommit = true;
        assertThrows(SQLException.class, () -> repository.readRestrictedPeople(db.connection, PEOPLE, empty, null, 2));
        db.autoCommit = false;
        db.isolation = Connection.TRANSACTION_REPEATABLE_READ;
        assertThrows(SQLException.class, () -> repository.readRestrictedPeople(db.connection, PEOPLE, empty, null, 2));
        db.isolation = Connection.TRANSACTION_READ_COMMITTED;
        db.closed = true;
        assertThrows(SQLException.class, () -> repository.readRestrictedPeople(db.connection, PEOPLE, empty, null, 2));
        assertTrue(db.events.isEmpty());
    }

    @Test
    void invalidOrInvisibleKeysDoNotReadTheirNamesOrReturnAnEarlierValidRow() {
        for (var raw : List.of(person(OUTSIDE, "synthetic private"), new Raw(1, ID_ONLY, "synthetic private"),
                new Raw(null, ID_ONLY, "synthetic private"), person(null, "synthetic private"),
                person(id(0), "synthetic private"), person(ID_ONLY.toString(), "synthetic private"))) {
            var db = new Jdbc(person(NAMED, "valid"), raw);
            assertMalformed(db, MIXED, null, 2);
            assertEquals(1, db.nameReads);
            assertEquals(COMPLETE, db.events);
        }
    }

    @Test
    void mismatchedAndUnsafeNameProjectionFailsWithoutEchoingAnyRowValues() {
        var leaked = new Jdbc(person(NAMED, "valid"), person(ID_ONLY, "synthetic private"));
        assertMalformed(leaked, MIXED, null, 2);
        assertEquals(2, leaked.nameReads);
        assertEquals(COMPLETE, leaked.events);
        for (var raw : List.of(person(NAMED, null), person(NAMED, "  "), person(NAMED, "x\u0000"),
                person(NAMED, "\uD800"), person(NAMED, "a".repeat(101)))) {
            var db = new Jdbc(raw);
            assertMalformed(db, MIXED, null, 2);
            assertEquals(COMPLETE, db.events);
        }
    }

    @Test
    void rejectsRepeatedDescendingAndOverflowRowsBeforeReadingTheirNames() {
        var visible = new PeopleVisibility.Plan(Set.of(NAMED, ID_ONLY, OUTSIDE), Set.of());
        for (var raw : List.of(person(ID_ONLY, null), person(NAMED, null))) {
            var db = new Jdbc(person(ID_ONLY, null), raw);
            assertMalformed(db, visible, null, 2);
            assertEquals(1, db.nameReads);
        }
        for (var atOrBefore : List.of(ID_ONLY, NAMED)) {
            var db = new Jdbc(person(atOrBefore, null));
            assertMalformed(db, visible, key(ID_ONLY), 2);
            assertEquals(0, db.nameReads);
        }
        var overLimit = new Jdbc(person(NAMED, null), person(ID_ONLY, null), person(OUTSIDE, "not read"));
        assertMalformed(overLimit, visible, null, 2);
        assertEquals(2, overLimit.nameReads);
        assertEquals(2 * 3, overLimit.columnReads);
        assertEquals(COMPLETE, overLimit.events);
    }

    @Test
    void freesAllocatedArraysOnPartialAcquisitionAndStillFreesBothWhenAFreeFails() {
        var partial = new Jdbc();
        partial.secondArrayFailure = new SQLException("synthetic second array failure");
        assertSame(partial.secondArrayFailure,
                assertThrows(SQLException.class, () -> repository.readRestrictedPeople(partial.connection, PEOPLE, MIXED, null, 2)));
        assertEquals(List.of("create 1", "create 2", "free 1"), partial.events);

        var cleanup = new Jdbc(person(ID_ONLY, "synthetic private"));
        cleanup.secondFreeFailure = new SQLException("synthetic free failure");
        var error = assertMalformed(cleanup, MIXED, null, 2);
        assertEquals(List.of(cleanup.secondFreeFailure), List.of(error.getSuppressed()));
        assertEquals(COMPLETE, cleanup.events);
    }

    private SQLException assertMalformed(Jdbc db, PeopleVisibility.Plan visibility, Key after, int limit) {
        var error = assertThrows(SQLException.class,
                () -> repository.readRestrictedPeople(db.connection, PEOPLE, visibility, after, limit));
        assertEquals("Invalid organization directory result", error.getMessage());
        return error;
    }

    private static void assertBindings(Jdbc db, PeopleVisibility.Plan visibility, Key after, int limit) {
        assertEquals(List.of(visibility.namedIds(), visibility.visibleIds()), db.arrayIds);
        var prefix = Map.of(1, db.arrays.get(0), 2, AT.atOffset(ZoneOffset.UTC), 3, TENANT, 4, COMPANY, 5, db.arrays.get(1));
        var expected = new HashMap<Integer, Object>(prefix);
        if (after == null) expected.put(6, limit);
        else {
            expected.put(6, after.id());
            expected.put(7, limit);
        }
        assertEquals(expected, db.bindings);
    }

    private static UUID id(long n) { return new UUID(0, n); }
    private static Key key(UUID id) { return new Key(Kind.PERSON, id); }
    private static Raw person(Object id, String name) { return new Raw(2, id, name); }
    private record Raw(Integer rank, Object id, String name) {}

    private static final class Jdbc {
        final List<String> events = new ArrayList<>();
        final Map<Integer, Object> bindings = new HashMap<>();
        final List<Set<UUID>> arrayIds = new ArrayList<>();
        final List<Array> arrays = new ArrayList<>();
        final Connection connection;
        boolean closed;
        boolean autoCommit;
        int isolation = Connection.TRANSACTION_READ_COMMITTED;
        String sql;
        int columnReads;
        int nameReads;
        SQLException secondArrayFailure;
        SQLException secondFreeFailure;
        private final Raw[] rows;

        Jdbc(Raw... rows) {
            this.rows = rows;
            connection = fake(Connection.class, (p, method, args) -> switch (method.getName()) {
                case "isClosed" -> closed;
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> isolation;
                case "createArrayOf" -> createArray((String) args[0], (UUID[]) args[1]);
                case "prepareStatement" -> prepare((String) args[0]);
                default -> throw new AssertionError("Unexpected Connection call: " + method.getName());
            });
        }

        private Array createArray(String type, UUID[] ids) throws SQLException {
            assertEquals("uuid", type);
            int number = arrays.size() + 1;
            events.add("create " + number);
            if (number == 2 && secondArrayFailure != null) throw secondArrayFailure;
            arrayIds.add(Set.of(ids));
            var handle = fake(Array.class, (p, method, args) -> switch (method.getName()) {
                case "free" -> {
                    events.add("free " + number);
                    if (number == 2 && secondFreeFailure != null) throw secondFreeFailure;
                    yield null;
                }
                case "equals" -> p == args[0];
                case "hashCode" -> System.identityHashCode(p);
                case "toString" -> "synthetic uuid[] " + number;
                default -> throw new AssertionError("Unexpected Array call: " + method.getName());
            });
            arrays.add(handle);
            return handle;
        }

        private PreparedStatement prepare(String query) {
            sql = query.strip().toLowerCase(Locale.ROOT).replaceAll("\\s+", " ");
            events.add("prepare");
            return fake(PreparedStatement.class, (p, method, args) -> switch (method.getName()) {
                case "setArray", "setObject", "setInt" -> {
                    int position = (Integer) args[0];
                    String expected = position == 1 || position == 5 ? "setArray" : args[1] instanceof Integer ? "setInt" : "setObject";
                    assertEquals(expected, method.getName());
                    assertFalse(bindings.containsKey(position), "repeated bind");
                    bindings.put(position, args[1]);
                    yield null;
                }
                case "executeQuery" -> {
                    assertEquals(sql.chars().filter(ch -> ch == '?').count(), bindings.size());
                    events.add("execute");
                    yield resultSet();
                }
                case "close" -> { events.add("close statement"); yield null; }
                default -> throw new AssertionError("Unexpected PreparedStatement call: " + method.getName());
            });
        }

        private ResultSet resultSet() {
            int[] index = {-1};
            return fake(ResultSet.class, (p, method, args) -> switch (method.getName()) {
                case "next" -> ++index[0] < rows.length;
                case "getShort" -> {
                    assertEquals("kind", args[0]);
                    columnReads++;
                    var rank = rows[index[0]].rank();
                    yield rank == null ? (short) 0 : rank.shortValue();
                }
                case "wasNull" -> rows[index[0]].rank() == null;
                case "getObject" -> { assertEquals("id", args[0]); columnReads++; yield rows[index[0]].id(); }
                case "getString" -> {
                    assertEquals("name", args[0]);
                    nameReads++;
                    columnReads++;
                    yield rows[index[0]].name();
                }
                case "close" -> { events.add("close rows"); yield null; }
                default -> throw new AssertionError("Unexpected ResultSet call: " + method.getName());
            });
        }
    }

    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
