package internal.intelligentoa.authorization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VALIDATION_FAILED;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.*;
import internal.intelligentoa.authorization.GrantPolicyDraft.*;
import internal.intelligentoa.authorization.LockedRoleDraftAuthority.*;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import internal.intelligentoa.identity.JdbcFencedHumanSession;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;

class LockedRoleDraftAuthorityTest {
    private static final UUID TENANT = id(1), SESSION = id(2), ACCOUNT = id(3), PERSON = id(4), APPOINTMENT = id(5),
            COMPANY = id(6), DEPARTMENT = id(7), POSITION = id(8), DRAFT_ID = id(9), OTHER = id(10);
    private static final String ISSUER = "https://id.invalid/realm", SUBJECT = "synthetic-drafter";
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z"), TO = NOW.plusSeconds(60);
    private static final Window ACTIVE = new Window(NOW, TO);
    private static final AuthenticatedSession AUTH = new AuthenticatedSession(new VerifiedHuman(ISSUER, SUBJECT), SESSION);
    private static final JdbcCurrentHumanSession.Context CURRENT = context(SESSION, ACCOUNT, APPOINTMENT, COMPANY, 3, 1);
    private static final List<String> LOCKED_READS = List.of("fence", "tenant", "lock", "human", "clock");
    private static final Input INPUT = new Input("org-maintainer", List.of("org.update", "org.create"), "ORG_MAINTENANCE", NOW, TO);
    private static final Draft DRAFT = new Draft(new DraftRef(TENANT, DRAFT_ID, 1), Kind.ROLE, INPUT.code(), INPUT.actions(),
            new DraftScope(TENANT, COMPANY, Scope.COMPANY), new Conditions(INPUT.purpose(), ACTIVE));
    private static final Set<String> FIELDS = Set.of("code", "scope", "actions", "conditions");
    private final JdbcFencedHumanSession sessions = new JdbcFencedHumanSession(
            new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(ISSUER, TENANT))));

    @Test void preparesOnlyForTheLockedSelectedHumanAndExactImmutableIntake() throws SQLException {
        var db = new Db(true, true);
        var mutable = new ArrayList<>(INPUT.actions());
        var input = new Input(INPUT.code(), mutable, INPUT.purpose(), NOW, TO);
        mutable.clear();
        var gate = new LockedRoleDraftAuthority(sessions, (c, key) -> {
            assertSame(db.connection, c);
            assertEquals(LOCKED_READS, db.queries);
            assertEquals(new Key(CURRENT, NOW, INPUT), key);
            assertEquals(List.of(TENANT, TENANT, "oa:context:" + TENANT + ":" + SESSION,
                    TENANT, SESSION, ISSUER, SUBJECT, 7L, TENANT, APPOINTMENT), db.bindings);
            return verified(key);
        });
        var plan = gate.prepare(db.connection, AUTH, input);
        assertEquals(DRAFT, plan.draft());
        assertEquals(42, plan.policyRevision());
        assertEquals(new Key(CURRENT, NOW, INPUT), plan.key());
        assertFalse(plan.toString().contains(INPUT.code()));
        assertEquals(LOCKED_READS, db.queries);
    }

    @Test void neverReadsAuthorityForInvalidIntakeOrMissingCurrentSelection() {
        var gate = new LockedRoleDraftAuthority(sessions, (c, key) -> fail("must not read authority"));
        var noQueries = new Db(true, true);
        for (var input : List.of(new Input(INPUT.code(), Arrays.asList("org.update", null), INPUT.purpose(), NOW, TO),
                new Input(INPUT.code(), List.of("role.draft"), INPUT.purpose(), NOW, TO),
                new Input(INPUT.code(), INPUT.actions(), INPUT.purpose(), NOW, NOW),
                new Input(INPUT.code(), INPUT.actions(), INPUT.purpose(), NOW, TO.plusNanos(1)),
                new Input(INPUT.code(), INPUT.actions(), INPUT.purpose(), NOW, Instant.MAX))) {
            assertEquals(VALIDATION_FAILED, assertThrows(Failure.class,
                    () -> gate.prepare(noQueries.connection, AUTH, input)).code());
        }
        assertTrue(noQueries.queries.isEmpty());
        assertDenied(() -> gate.prepare(noQueries.connection,
                new AuthenticatedSession(new VerifiedHuman(ISSUER + "/foreign", SUBJECT), SESSION), INPUT));
        assertTrue(noQueries.queries.isEmpty());
        var missing = new Db(true, false);
        assertDenied(() -> gate.prepare(missing.connection, AUTH, INPUT));
        assertEquals(List.of("fence", "tenant", "lock", "human"), missing.queries);
        var busy = new Db(false, true);
        assertEquals("55P03", assertThrows(SQLException.class,
                () -> gate.prepare(busy.connection, AUTH, INPUT)).getSQLState());
        assertEquals(List.of("fence", "tenant", "lock"), busy.queries);
        var expired = new Input(INPUT.code(), INPUT.actions(), INPUT.purpose(), NOW.minusSeconds(1), NOW);
        assertEquals(VALIDATION_FAILED, assertThrows(Failure.class,
                () -> gate.prepare(new Db(true, true).connection, AUTH, expired)).code());
        noQueries.autoCommit = true;
        assertThrows(SQLException.class, () -> gate.prepare(noQueries.connection, AUTH, INPUT));
        assertTrue(noQueries.queries.isEmpty());
    }

    @Test void rejectsSwappedActorBoundaryIntakeAndDraftFacts() {
        for (var other : List.of(context(OTHER, ACCOUNT, APPOINTMENT, COMPANY, 3, 1),
                context(SESSION, OTHER, APPOINTMENT, COMPANY, 3, 1), context(SESSION, ACCOUNT, OTHER, COMPANY, 3, 1),
                context(SESSION, ACCOUNT, APPOINTMENT, OTHER, 3, 1), context(SESSION, ACCOUNT, APPOINTMENT, COMPANY, 2, 1),
                context(SESSION, ACCOUNT, APPOINTMENT, COMPANY, 3, 2))) {
            denies(s -> withKey(s, new Key(other, NOW, INPUT)));
        }
        denies(s -> withKey(s, new Key(CURRENT, NOW.minusSeconds(1), INPUT)));
        denies(s -> withKey(s, new Key(new JdbcCurrentHumanSession.Context(TENANT, SESSION, ACCOUNT, PERSON, APPOINTMENT,
                COMPANY, DEPARTMENT, POSITION, 3, 6, 1), NOW, INPUT)));
        denies(s -> withKey(s, new Key(CURRENT, NOW, new Input(INPUT.code(), INPUT.actions().reversed(), INPUT.purpose(), NOW, TO))));
        denies(s -> new Snapshot(s.key(), -1, s.draft(), s.capability(), s.delegation()));
        for (var other : List.of(new Draft(new DraftRef(TENANT, DRAFT_ID, 2), Kind.ROLE, DRAFT.code(), INPUT.actions(), DRAFT.scope(), DRAFT.conditions()),
                new Draft(new DraftRef(TENANT, OTHER, 1), Kind.ROLE, DRAFT.code(), INPUT.actions(), DRAFT.scope(), DRAFT.conditions()),
                new Draft(DRAFT.ref(), Kind.DENY_POLICY, DRAFT.code(), INPUT.actions(), DRAFT.scope(), DRAFT.conditions()),
                new Draft(DRAFT.ref(), Kind.ROLE, DRAFT.code(), INPUT.actions(), new DraftScope(TENANT, OTHER, Scope.COMPANY), DRAFT.conditions()))) {
            denies(s -> withDraft(s, other));
        }
        // Even matching capability/delegation cannot authorize a proposal substituted after intake.
        for (var other : List.of(new Draft(DRAFT.ref(), Kind.ROLE, "other-code", INPUT.actions(), DRAFT.scope(), DRAFT.conditions()),
                new Draft(DRAFT.ref(), Kind.ROLE, DRAFT.code(), INPUT.actions().reversed(), DRAFT.scope(), DRAFT.conditions()),
                new Draft(DRAFT.ref(), Kind.ROLE, DRAFT.code(), INPUT.actions(), DRAFT.scope(), new Conditions("OTHER_USE", ACTIVE)),
                new Draft(DRAFT.ref(), Kind.ROLE, DRAFT.code(), INPUT.actions(), DRAFT.scope(), new Conditions(INPUT.purpose(), new Window(NOW, TO.minusSeconds(1)))))) {
            denies(s -> verified(s.key(), other));
        }
    }

    @Test void refusesIncompleteOrMalformedAuthorityAndRequiresIndependentExactDelegation() {
        denies(s -> null);
        denies(s -> new Snapshot(s.key(), s.policyRevision(), DRAFT, s.capability(), null));
        denies(s -> new Snapshot(s.key(), s.policyRevision(), DRAFT, s.capability(), new VerifiedDelegation(s.capability().actor(),
                id(12), DRAFT, new Window(NOW, TO.minusSeconds(1)))));
        denies(s -> withDenials(s, List.of(), false));
        denies(s -> withDenials(s, null, true));
        denies(s -> withDenials(s, Arrays.asList((Rule) null), true));
        denies(s -> withDenials(s, List.of(deny(COMPANY, "role_version", Set.of("scope"), "")), true));
        for (var malformed : List.of(deny(id(0), "role_version", FIELDS, ""), deny(COMPANY, "wrong_kind", FIELDS, ""),
                deny(COMPANY, "role_version", Set.of("scpoe"), ""), deny(COMPANY, "role_version", FIELDS, " "))) {
            denies(s -> withDenials(s, List.of(malformed), true));
        }
        // A well-formed denial scoped to a different company must not become a match.
        var gate = new LockedRoleDraftAuthority(sessions,
                (c, key) -> withDenials(verified(key), List.of(deny(OTHER, "role_version", FIELDS, "")), true));
        assertDoesNotThrow(() -> gate.prepare(new Db(true, true).connection, AUTH, INPUT));
    }

    @Test void rejectsDelegationAtItsExactExpiryWhileTheLockedProposalAndCapabilityRemainCurrent() throws SQLException {
        var db = new Db(true, true);
        var expired = new Window(NOW.minusSeconds(60), NOW);
        var current = new Window(expired.from(), TO);
        // Only the independently supplied delegation window changes across these two checks.
        var evidence = List.of(expired, current).iterator();
        var gate = new LockedRoleDraftAuthority(sessions, (c, key) -> {
            assertSame(db.connection, c);
            assertEquals(NOW, key.checkedAt());
            var snapshot = verified(key);
            return new Snapshot(key, snapshot.policyRevision(), DRAFT, snapshot.capability(),
                    new VerifiedDelegation(snapshot.capability().actor(), id(12), DRAFT, evidence.next()));
        });
        assertDenied(() -> gate.prepare(db.connection, AUTH, INPUT));
        assertEquals(DRAFT, gate.prepare(db.connection, AUTH, INPUT).draft());
        assertFalse(evidence.hasNext());
    }

    @Test void currentCapabilityForDraftVersionTwoCannotBorrowDelegationForVersionOne() throws SQLException {
        var revised = new Draft(new DraftRef(TENANT, DRAFT_ID, 2), Kind.ROLE, DRAFT.code(), DRAFT.actions(),
                DRAFT.scope(), DRAFT.conditions());
        var evidence = List.of(DRAFT, revised).iterator();
        var gate = new LockedRoleDraftAuthority(sessions, (c, key) -> {
            var snapshot = verified(key, revised);
            // The authority already resolved a v2 capability; both delegations remain in their active window.
            return new Snapshot(key, snapshot.policyRevision(), revised, snapshot.capability(),
                    new VerifiedDelegation(snapshot.capability().actor(), id(12), evidence.next(), ACTIVE));
        });
        assertDenied(() -> gate.prepare(new Db(true, true).connection, AUTH, INPUT));
        var plan = gate.prepare(new Db(true, true).connection, AUTH, INPUT);
        assertEquals(revised, plan.draft());
        assertEquals(42, plan.policyRevision());
        assertFalse(evidence.hasNext());
    }

    private void denies(UnaryOperator<Snapshot> modify) {
        var gate = new LockedRoleDraftAuthority(sessions, (c, key) -> modify.apply(verified(key)));
        assertDenied(() -> gate.prepare(new Db(true, true).connection, AUTH, INPUT));
    }
    private static void assertDenied(org.junit.jupiter.api.function.Executable operation) {
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, operation).code());
    }
    private static Snapshot verified(Key key) { return verified(key, DRAFT); }
    private static Snapshot verified(Key key, Draft draft) {
        var current = key.actor();
        var actor = new Context(current.tenant(), current.appointment(), SubjectKind.HUMAN, current.person(), current.company(),
                current.department(), true);
        var target = new Resource(TENANT, DRAFT_ID, "role_version", COMPANY, null, null, Level.L2, true, false, false, false);
        var allow = new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, false, "role.draft", Operation.WRITE, "role_version",
                Scope.COMPANY, null, COMPANY, Level.L2, "PM-06", FIELDS, ACTIVE, true);
        return new Snapshot(key, 42, draft, new VerifiedCapability(actor, draft.ref(), target, id(11), Candidate.R04, null,
                allow, List.of(), true), new VerifiedDelegation(actor, id(12), draft, ACTIVE));
    }
    private static Snapshot withKey(Snapshot s, Key key) { return new Snapshot(key, s.policyRevision(), s.draft(), s.capability(), s.delegation()); }
    private static Snapshot withDraft(Snapshot s, Draft draft) { return new Snapshot(s.key(), s.policyRevision(), draft, s.capability(), s.delegation()); }
    private static Snapshot withDenials(Snapshot s, List<Rule> denials, boolean complete) {
        var cap = s.capability();
        return new Snapshot(s.key(), s.policyRevision(), s.draft(), new VerifiedCapability(cap.actor(), cap.ref(), cap.resource(),
                cap.capabilityId(), cap.candidate(), cap.candidateApproval(), cap.allow(), denials, complete), s.delegation());
    }
    private static Rule deny(UUID company, String kind, Set<String> fields, String purpose) {
        return new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, true, "role.draft", Operation.WRITE, kind, Scope.COMPANY,
                null, company, Level.L2, purpose, fields, ACTIVE, true);
    }
    private static JdbcCurrentHumanSession.Context context(UUID session, UUID account, UUID appointment, UUID company,
                                                           long accountEpoch, long rowVersion) {
        return new JdbcCurrentHumanSession.Context(TENANT, session, account, PERSON, appointment, company, DEPARTMENT, POSITION,
                accountEpoch, 7, rowVersion);
    }
    private static UUID id(long value) { return new UUID(0, value); }

    private static final class Db {
        final List<String> queries = new ArrayList<>();
        final List<Object> bindings = new ArrayList<>();
        final Connection connection;
        boolean autoCommit;
        Db(boolean locked, boolean current) {
            var row = Map.ofEntries(Map.entry("tenant_id", TENANT), Map.entry("session_id", SESSION), Map.entry("account_id", ACCOUNT),
                    Map.entry("person_id", PERSON), Map.entry("appointment_id", APPOINTMENT), Map.entry("company_id", COMPANY),
                    Map.entry("department_id", DEPARTMENT), Map.entry("position_id", POSITION), Map.entry("account_epoch", 3L),
                    Map.entry("tenant_epoch", 7L), Map.entry("row_version", 1L));
            connection = proxy(Connection.class, (p, method, a) -> switch (method.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> {
                    String sql = (String) a[0];
                    List<?> rows;
                    if (sql.contains("from iam.org_write_guard")) {
                        assertTrue(sql.contains("for share nowait"));
                        queries.add("fence");
                        rows = List.of(Map.of("tenant_id", TENANT));
                    } else if (sql.contains("select authz_epoch from iam.tenant")) {
                        queries.add("tenant");
                        rows = List.of(7L);
                    } else if (sql.contains("pg_try_advisory_xact_lock")) {
                        queries.add("lock");
                        rows = List.of(locked);
                    } else if (sql.contains("from iam.context_session")) {
                        queries.add("human");
                        rows = current ? List.of(row) : List.of();
                    } else if (sql.contains("with decision_clock")) {
                        queries.add("clock");
                        rows = List.of(NOW.atOffset(ZoneOffset.UTC));
                    } else throw new AssertionError("Unexpected SQL");
                    yield proxy(PreparedStatement.class, (s, m, args) -> switch (m.getName()) {
                        case "setObject", "setString", "setLong" -> { bindings.add(args[1]); yield null; }
                        case "executeQuery" -> result(rows);
                        case "close" -> null;
                        default -> throw new AssertionError(m.getName());
                    });
                }
                default -> throw new AssertionError(method.getName());
            });
        }
        private static ResultSet result(List<?> rows) {
            int[] index = {-1};
            return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
                case "next" -> ++index[0] < rows.size();
                case "getBoolean", "getLong", "getObject" -> {
                    var value = rows.get(index[0]);
                    yield value instanceof Map<?, ?> fields ? fields.get(a[0]) : value;
                }
                case "wasNull" -> false;
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
        private static <T> T proxy(Class<T> type, InvocationHandler handler) {
            return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
        }
    }
}
