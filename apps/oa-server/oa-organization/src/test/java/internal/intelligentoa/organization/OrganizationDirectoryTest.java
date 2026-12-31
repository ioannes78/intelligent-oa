package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static internal.intelligentoa.organization.OrganizationDirectory.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import internal.intelligentoa.identity.JdbcCurrentHumanSession.Context;
import internal.intelligentoa.organization.DirectoryReadPort.Entry;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.UnaryOperator;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class OrganizationDirectoryTest {
    private static final UUID TENANT = id(1), COMPANY = id(2), SESSION = id(3);
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00.123456Z");
    private static final AuthenticatedSession HUMAN = new AuthenticatedSession(new VerifiedHuman("https://issuer.invalid", "synthetic"), SESSION);
    private static final Context CURRENT = new Context(TENANT, SESSION, id(4), id(5), id(6), COMPANY, id(7), id(8), 1, 2, 3);
    private static final Row COMPANY_ROW = new Row(new Key(Kind.COMPANY, COMPANY), "Synthetic company");
    private static final Row DEPT_ROW = new Row(new Key(Kind.DEPARTMENT, COMPANY), "Synthetic department");
    private static final Row PERSON_A = new Row(new Key(Kind.PERSON, id(10)), "Synthetic person A");
    private static final Row PERSON_B = new Row(new Key(Kind.PERSON, id(11)), "Synthetic person B");

    @Test void onlyQueriesWithServerBoundScopeAfterExactActionAndProjectionAreAuthorized() throws SQLException {
        var f = new Fixture();
        f.result = List.of(COMPANY_ROW, DEPT_ROW);
        var page = f.service.orgs(HUMAN, null, null);
        assertEquals(List.of("bind", "session", "authority", "rows", "commit"), f.calls);
        assertEquals(List.of(entry(COMPANY_ROW), entry(DEPT_ROW)), page.items());
        assertNull(page.nextCursor());
        assertEquals(new Slice(TENANT, COMPANY, Action.ORGS, NOW), f.scope);
        assertEquals("org.read", f.scope.action().code);
        assertEquals(Set.of(Kind.COMPANY, Kind.DEPARTMENT), f.target.kinds());
        assertEquals(Set.of("kind", "id", "name"), f.target.fields());
        assertEquals(21, f.limit);
    }

    @Test void nextPageUsesOnlyVisibleBoundaryAndRechecksCurrentAuthorization() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        var page = f.service.people(HUMAN, 1, null);
        assertEquals(List.of(entry(PERSON_A)), page.items());
        assertNotNull(page.nextCursor());
        assertFalse(page.nextCursor().contains(PERSON_A.key().id().toString()));
        assertEquals(2, f.limit);
        assertEquals("person.read", f.scope.action().code);
        f.calls.clear();
        f.result = List.of(PERSON_B);
        var next = f.service.people(HUMAN, 1, page.nextCursor());
        assertEquals(PERSON_A.key(), f.after);
        assertEquals(List.of(entry(PERSON_B)), next.items());
        assertNull(next.nextCursor());
        assertEquals(List.of("bind", "session", "authority", "visibility", "restrictedRows", "commit"), f.calls);
    }

    @Test void absentExpiredDeniedOrPartialEvidencePreventsAnyDataRead() {
        for (var edit : List.<UnaryOperator<Evidence>>of(e -> null,
                e -> replace(e, Scope.OTHER, e.coverage(), e.roleTemplate(), e.validTo()),
                e -> replace(e, e.scope(), Coverage.EXPLICIT_DENY, e.roleTemplate(), e.validTo()),
                e -> replace(e, e.scope(), Coverage.INCOMPLETE, e.roleTemplate(), e.validTo()),
                e -> replace(e, e.scope(), e.coverage(), "R01", e.validTo()),
                e -> replace(e, e.scope(), e.coverage(), e.roleTemplate(), NOW),
                e -> new Evidence(new Target(e.target().actor(), e.target().slice(), e.target().kinds(), Set.of("id")),
                        e.scope(), e.coverage(), e.roleTemplate(), e.role(), e.rule(), e.revision(), e.validFrom(), e.validTo()))) {
            var f = new Fixture();
            f.evidenceEdit = edit;
            assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> f.service.people(HUMAN, 1, null)).code());
            assertEquals(List.of("bind", "session", "authority", "rollback"), f.calls);
        }
    }

    @Test void cursorCannotCrossActionPageSizeSelectionEpochOrPolicyVersion() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        String cursor = f.service.people(HUMAN, 1, null).nextCursor();
        f.calls.clear();
        assertInvalid(() -> f.service.orgs(HUMAN, 1, cursor));
        assertInvalid(() -> f.service.people(HUMAN, 2, cursor));
        f.current = sameSubject(2, 2, 3);
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        f.current = sameSubject(1, 3, 3);
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        f.current = sameSubject(1, 2, 4);
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        f.current = CURRENT;
        f.revision++;
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        f.revision--;
        f.evidenceEdit = e -> new Evidence(e.target(), e.scope(), e.coverage(), e.roleTemplate(),
                e.role(), new Version(e.rule().id(), e.rule().number()+1), e.revision(), e.validFrom(), e.validTo());
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        assertFalse(f.calls.contains("rows"));
        assertFalse(f.calls.contains("restrictedRows"));
    }

    @Test void revokedReadActionCannotUsePreviouslyIssuedCursor() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        String cursor = f.service.people(HUMAN, 1, null).nextCursor();
        f.calls.clear();
        f.evidenceEdit = e -> replace(e, e.scope(), Coverage.EXPLICIT_DENY, e.roleTemplate(), e.validTo());
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> f.service.people(HUMAN, 1, cursor)).code());
        assertEquals(List.of("bind", "session", "authority", "rollback"), f.calls);
    }

    @Test void cursorExpiryAndCapacityAreBoundedWithoutRetainingRows() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        String one = f.service.people(HUMAN, 1, null).nextCursor();
        String two = f.service.people(HUMAN, 1, null).nextCursor();
        String three = f.service.people(HUMAN, 1, null).nextCursor();
        assertNotEquals(two, three);
        f.result = List.of(PERSON_B);
        assertInvalid(() -> f.service.people(HUMAN, 1, one));
        f.ticks = 999_999_999;
        assertEquals(List.of(entry(PERSON_B)), f.service.people(HUMAN, 1, two).items());
        f.ticks++;
        assertInvalid(() -> f.service.people(HUMAN, 1, three));
    }

    @Test void failedTransactionDoesNotIssueCursorOrEvictAnExistingOne() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        String oldest = f.service.people(HUMAN, 1, null).nextCursor();
        assertNotNull(f.service.people(HUMAN, 1, null).nextCursor());
        f.failCommit = true;
        assertThrows(SQLException.class, () -> f.service.people(HUMAN, 1, null));
        f.failCommit = false;
        f.result = List.of(PERSON_B);
        assertEquals(List.of(entry(PERSON_B)), f.service.people(HUMAN, 1, oldest).items());
    }

    @Test void unknownCursorAndCrossSessionOrTenantContextDoesNotReadData() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        String cursor = f.service.people(HUMAN, 1, null).nextCursor();
        f.calls.clear();
        assertInvalid(() -> f.service.people(HUMAN, 1, "f".repeat(32)));
        var other = new AuthenticatedSession(HUMAN.human(), id(30));
        f.current = new Context(TENANT, other.key(), CURRENT.account(), CURRENT.person(), CURRENT.appointment(),
                COMPANY, CURRENT.department(), CURRENT.position(), 1, 2, 3);
        assertInvalid(() -> f.service.people(other, 1, cursor));
        f.current = new Context(id(29), other.key(), CURRENT.account(), CURRENT.person(), CURRENT.appointment(),
                COMPANY, CURRENT.department(), CURRENT.position(), 1, 2, 3);
        assertEquals(CONTEXT_INVALID, assertThrows(Failure.class, () -> f.service.people(other, 1, cursor)).code());
        assertFalse(f.calls.contains("rows"));
        assertFalse(f.calls.contains("restrictedRows"));
    }

    @Test void wrongKindMalformedProjectionAndBadOrderDoNotReturnPartialResults() {
        var f = new Fixture();
        for (var rows : List.of(List.of(COMPANY_ROW), List.of(PERSON_B, PERSON_A), List.of(PERSON_A, PERSON_A),
                List.of(PERSON_A, new Row(PERSON_B.key(), "unsafe\nname")),
                List.of(PERSON_A, PERSON_B, new Row(new Key(Kind.PERSON, id(12)), "extra")))) {
            f.result = rows;
            assertThrows(SQLException.class, () -> f.service.people(HUMAN, 1, null));
        }
        assertFalse(f.calls.contains("commit"));
    }

    @Test void unsignedUuidOrderMatchesPostgresRatherThanJavaUuidNaturalOrder() throws SQLException {
        var f = new Fixture();
        var lower = new Row(new Key(Kind.PERSON, new UUID(0x7fff_ffff_ffff_ffffL, 0)), "Lower");
        var higher = new Row(new Key(Kind.PERSON, new UUID(0x8000_0000_0000_0000L, 0)), "Higher");
        assertTrue(lower.key().id().compareTo(higher.key().id()) > 0);
        f.rules = List.of(rule(lower, GRANTED), rule(higher, GRANTED));
        f.result = List.of(lower, higher);
        assertEquals(List.of(entry(lower), entry(higher)), f.service.people(HUMAN, 2, null).items());
    }

    @Test void invalidLimitsAndMalformedHandleNeverBorrowConnection() {
        var f = new Fixture();
        assertInvalid(() -> f.service.orgs(HUMAN, 0, null));
        assertInvalid(() -> f.service.orgs(HUMAN, 101, null));
        assertInvalid(() -> f.service.people(HUMAN, null, "abc"));
        assertTrue(f.calls.isEmpty());
    }

    private static final PeopleVisibility.FieldRead GRANTED = new PeopleVisibility.FieldRead(PeopleVisibility.Classification.L2, true, false);
    private static final PeopleVisibility.FieldRead DENIED_NAME = new PeopleVisibility.FieldRead(PeopleVisibility.Classification.L3, true, true);

    @Test void restrictedDirectoryPreservesOnlyAuthorizedRowsAndOmitsUnauthorizedNames() throws SQLException {
        var f = new Fixture(true);
        f.rules = List.of(rule(PERSON_A, GRANTED), rule(PERSON_B, DENIED_NAME),
                new PeopleVisibility.Rule(id(12), true, true, GRANTED, GRANTED),
                new PeopleVisibility.Rule(id(13), true, false, null, GRANTED));
        f.result = List.of(PERSON_A, new Row(PERSON_B.key(), null));
        var page = f.service.people(HUMAN, 3, null);
        assertEquals(List.of("bind", "session", "authority", "visibility", "restrictedRows", "commit"), f.calls);
        assertEquals(Set.of(PERSON_A.key().id(), PERSON_B.key().id()), f.plan.visibleIds());
        assertEquals(Set.of(PERSON_A.key().id()), f.plan.namedIds());
        assertEquals(PERSON_A.name(), page.items().get(0).name());
        assertNull(page.items().get(1).name());
        assertNull(page.nextCursor());
    }

    @Test void incompleteOrMismatchedSnapshotRollsBackRatherThanReadingWholeSlice() {
        var f = new Fixture(true);
        f.rules = List.of(rule(PERSON_A, GRANTED));
        for (var edit : List.<UnaryOperator<PeopleVisibility.Snapshot>>of(s -> null,
                s -> altered(s, s.target(), false, s.people()),
                s -> altered(s, new Target(s.target().actor(), s.target().slice(), s.target().kinds(), Set.of("name")), true, s.people()),
                s -> altered(s, s.target(), true, List.of(s.people().getFirst(), s.people().getFirst())),
                s -> altered(s, s.target(), true, java.util.Collections.nCopies(257, s.people().getFirst())),
                s -> new PeopleVisibility.Snapshot(s.target(), s.role(), s.rule(), s.revision()+1, s.fieldPolicy(), true, s.people()))) {
            f.calls.clear(); f.snapshotEdit = edit;
            assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> f.service.people(HUMAN, 3, null)).code());
            assertEquals(List.of("bind", "session", "authority", "visibility", "rollback"), f.calls);
        }
    }

    @Test void completeEmptyProjectionDoesNotFetchRowsAndPartialWiringCannotDowngrade() throws SQLException {
        var f = new Fixture(true);
        var notCleared = new PeopleVisibility.FieldRead(PeopleVisibility.Classification.L4, false, false);
        f.rules = List.of(new PeopleVisibility.Rule(id(14), true, false, notCleared, GRANTED));
        var page = f.service.people(HUMAN, null, null);
        assertEquals(List.of(), page.items());
        assertNull(page.nextCursor());
        assertEquals(List.of("bind", "session", "authority", "visibility", "commit"), f.calls);
        f.calls.clear(); f.coverage = Coverage.VERIFIED_WHOLE_SLICE;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> f.service.people(HUMAN, null, null)).code());
        assertEquals(List.of("bind", "session", "authority", "rollback"), f.calls);
        var legacy = new Fixture(false); legacy.coverage = Coverage.VERIFIED_WHOLE_SLICE;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> legacy.service.people(HUMAN, null, null)).code());
        assertTrue(legacy.calls.isEmpty());
        f.calls.clear(); f.coverage = Coverage.VERIFIED_RESTRICTED_SLICE;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> f.service.orgs(HUMAN, null, null)).code());
        assertEquals(List.of("bind", "session", "authority", "rollback"), f.calls);
    }

    @Test void restrictedCursorChecksFieldVersionAndEffectiveProjectionEveryPage() throws SQLException {
        var f = new Fixture(true);
        f.rules = List.of(rule(PERSON_A, GRANTED), rule(PERSON_B, GRANTED));
        f.result = List.of(PERSON_A, PERSON_B);
        var cursor = f.service.people(HUMAN, 1, null).nextCursor();
        f.calls.clear();
        f.fieldVersion++;
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        f.fieldVersion--;
        f.rules = List.of(rule(PERSON_A, GRANTED), rule(PERSON_B, DENIED_NAME));
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        assertFalse(f.calls.contains("restrictedRows"));
        f.rules = List.of(rule(PERSON_B, GRANTED), rule(PERSON_A, GRANTED)); // same effective plan, different input order
        f.result = List.of(PERSON_B);
        assertEquals(List.of(entry(PERSON_B)), f.service.people(HUMAN, 1, cursor).items());
        assertEquals(PERSON_A.key(), f.after);
    }

    @Test void rowsAndLookaheadOutsideExactProjectionNeverReachCaller() {
        var f = new Fixture(true);
        f.rules = List.of(rule(PERSON_A, GRANTED), rule(PERSON_B, DENIED_NAME));
        for (var badRows : List.of(List.of(PERSON_A, PERSON_B), List.of(COMPANY_ROW),
                List.of(new Row(PERSON_A.key(), null)), List.of(new Row(new Key(Kind.PERSON, id(12)), null)))) {
            f.result = badRows;
            assertThrows(SQLException.class, () -> f.service.people(HUMAN, 1, null));
        }
        assertFalse(f.calls.contains("commit"));
    }

    @Test void shortenedButStillActiveApprovalWindowInvalidatesTheCursorBeforeRows() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        String cursor = f.service.people(HUMAN, 1, null).nextCursor();
        f.calls.clear();
        f.evidenceEdit = e -> replace(e, e.scope(), e.coverage(), e.roleTemplate(), NOW.plusMillis(500));
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        assertEquals(List.of("bind", "session", "authority", "visibility", "rollback"), f.calls);
    }

    @Test void revokedSessionDoesNotResolveAnOldPeopleCursorOrReadAuthority() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        String cursor = f.service.people(HUMAN, 1, null).nextCursor();
        f.calls.clear();
        f.current = null;
        assertEquals(CONTEXT_INVALID, assertThrows(Failure.class, () -> f.service.people(HUMAN, 1, cursor)).code());
        assertEquals(List.of("bind", "session", "rollback"), f.calls);
    }

    @Test void revokingAVisibleIdCannotLeakAContinuationOrItsName() throws SQLException {
        var f = new Fixture();
        f.result = List.of(PERSON_A, PERSON_B);
        String cursor = f.service.people(HUMAN, 1, null).nextCursor();
        f.calls.clear();
        f.rules = List.of(rule(PERSON_A, GRANTED), new PeopleVisibility.Rule(PERSON_B.key().id(), true, false, DENIED_NAME, GRANTED));
        assertInvalid(() -> f.service.people(HUMAN, 1, cursor));
        assertEquals(List.of("bind", "session", "authority", "visibility", "rollback"), f.calls);
        f.result = List.of(PERSON_A);
        var fresh = f.service.people(HUMAN, 1, null);
        assertEquals(List.of(entry(PERSON_A)), fresh.items());
        assertNull(fresh.nextCursor());
        assertEquals(Set.of(PERSON_A.key().id()), f.plan.visibleIds());
        assertEquals(Set.of(PERSON_A.key().id()), f.plan.namedIds());
    }

    private static PeopleVisibility.Rule rule(Row row, PeopleVisibility.FieldRead name) {
        return new PeopleVisibility.Rule(row.key().id(), true, false, GRANTED, name);
    }
    private static PeopleVisibility.Snapshot altered(PeopleVisibility.Snapshot s, Target target, boolean complete,
                                                     List<PeopleVisibility.Rule> people) {
        return new PeopleVisibility.Snapshot(target, s.role(), s.rule(), s.revision(), s.fieldPolicy(), complete, people);
    }

    private static Entry entry(Row row) { return new Entry(DirectoryReadPort.Kind.valueOf(row.key().kind().name()), row.key().id(), row.name()); }
    private static Evidence replace(Evidence e, Scope scope, Coverage coverage, String role, Instant until) {
        return new Evidence(e.target(), scope, coverage, role, e.role(), e.rule(), e.revision(), e.validFrom(), until);
    }
    private static Context sameSubject(long account, long tenant, long row) {
        return new Context(TENANT, SESSION, CURRENT.account(), CURRENT.person(), CURRENT.appointment(), COMPANY,
                CURRENT.department(), CURRENT.position(), account, tenant, row);
    }
    private static void assertInvalid(org.junit.jupiter.api.function.Executable op) {
        assertEquals(INVALID_REQUEST, assertThrows(Failure.class, op).code());
    }

    private static final class Fixture implements Sessions, Authority, Rows, RestrictedRows, PeopleVisibility.Authority {
        final List<String> calls = new ArrayList<>();
        final Connection connection = proxy(Connection.class, this::jdbc);
        final TenantTransactions tx = new TenantTransactions(proxy(DataSource.class, (p,m,a) -> {
            assertEquals("getConnection", m.getName()); return connection;
        }));
        final OrganizationDirectory service;
        Fixture() { this(true); }
        Fixture(boolean restricted) {
            var cursors = new DirectoryCursors(2, Duration.ofSeconds(1), () -> this.ticks);
            service = new OrganizationDirectory(tx, this, this, this, cursors,
                    restricted ? this : null, restricted ? this : null);
        }
        Context current = CURRENT;
        List<Row> result = List.of();
        Target target;
        Slice scope;
        Key after;
        int limit;
        long ticks, revision = 4, fieldVersion = 1;
        boolean auto = true, failCommit;
        Coverage coverage;
        List<PeopleVisibility.Rule> rules; // Null means the synthetic source authorizes only the fixture's two people.
        PeopleVisibility.Plan plan;
        UnaryOperator<Evidence> evidenceEdit = UnaryOperator.identity();
        UnaryOperator<PeopleVisibility.Snapshot> snapshotEdit = UnaryOperator.identity();

        @Override public UUID tenantFor(AuthenticatedSession session) { return TENANT; }
        @Override public Frame read(Connection c, AuthenticatedSession session, UUID tenant) {
            call(c, "session"); assertEquals(TENANT, tenant); return new Frame(current, NOW);
        }
        @Override public Evidence read(Connection c, Target target) {
            call(c, "authority"); this.target = target;
            var selected = coverage != null ? coverage : target.slice().action() == Action.ORGS
                    ? Coverage.VERIFIED_WHOLE_SLICE : Coverage.VERIFIED_RESTRICTED_SLICE;
            return evidenceEdit.apply(new Evidence(target, Scope.SAME_COMPANY_S2, selected,
                    "R04", new Version(id(15), 1), new Version(id(16), 2), revision, NOW.minusSeconds(1), NOW.plusSeconds(1)));
        }
        @Override public List<Row> read(Connection c, Slice scope, Key after, int limit) {
            call(c, "rows"); this.scope = scope; this.after = after; this.limit = limit; return result;
        }
        @Override public PeopleVisibility.Snapshot read(Connection c, Target target, Evidence e) {
            call(c, "visibility");
            assertEquals(this.target, target);
            return snapshotEdit.apply(new PeopleVisibility.Snapshot(target, e.role(), e.rule(), e.revision(),
                    new Version(id(17), fieldVersion), true, rules == null ? List.of(rule(PERSON_A, GRANTED), rule(PERSON_B, GRANTED)) : rules));
        }
        @Override public List<Row> readRestrictedPeople(Connection c, Slice scope, PeopleVisibility.Plan plan, Key after, int limit) {
            call(c, "restrictedRows"); this.scope = scope; this.plan = plan; this.after = after; this.limit = limit;
            return result;
        }
        private void call(Connection c, String name) { assertSame(connection, c); assertFalse(auto); calls.add(name); }
        private Object jdbc(Object p, java.lang.reflect.Method m, Object[] args) throws SQLException {
            return switch (m.getName()) {
                case "getAutoCommit" -> auto;
                case "setAutoCommit" -> { auto = (boolean) args[0]; yield null; }
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "commit" -> { calls.add("commit"); if (failCommit) throw new SQLException("synthetic commit failure"); yield null; }
                case "rollback" -> { calls.add("rollback"); yield null; }
                case "close" -> { auto = true; yield null; }
                case "prepareStatement" -> proxy(PreparedStatement.class, (q, n, a) -> switch (n.getName()) {
                    case "setString" -> { assertEquals(TENANT.toString(), a[1]); yield null; }
                    case "execute" -> { calls.add("bind"); yield true; }
                    case "executeQuery" -> proxy(ResultSet.class, (r, rm, ra) -> switch (rm.getName()) {
                        case "next", "getBoolean" -> true;
                        case "close" -> null;
                        default -> throw new AssertionError(rm.getName());
                    });
                    case "close" -> null;
                    default -> throw new AssertionError(n.getName());
                });
                default -> throw new AssertionError(m.getName());
            };
        }
    }
    private static UUID id(long value) { return new UUID(0, value); }
    private static <T> T proxy(Class<T> type, InvocationHandler h) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, h));
    }
}
