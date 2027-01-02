package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantReviewDecisionTransaction.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static internal.intelligentoa.authorization.LockedGrantAuthority.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.LockedGrantReviewAuthority.HistoryKey;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.Key;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.Snapshot;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.Visibility;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.VisibilityProof;
import internal.intelligentoa.bootstrap.pm01.Pm07GrantDecisionRuntime;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.sql.DataSource;

/** Test-only bridge: use the real decision transaction and policy against synthetic sources, never a live pool. */
public final class Pm07GrantDecisionFixture implements Pm07GrantDecisionRuntime, Governance {
    public enum Case {
        APPROVE_ONLY(Action.APPROVE), REJECT_ONLY(Action.REJECT), ORGANIZATION_ADMIN(Action.REJECT),
        REQUESTER(Action.REJECT), EXPLICIT_DENY(Action.REJECT), APPOINTMENT_ENDS(Action.REJECT);

        private final Action published;
        Case(Action published) { this.published = published; }
    }

    public enum HistoryVisibility { NO_HISTORY, EXACT, MISSING, WRONG_HISTORY, EXPIRED }

    public static final UUID REQUEST = id(7), PRIOR_DECISION = id(34);
    private static final UUID TENANT = id(11), COMPANY = id(12), ACCOUNT = id(13), PERSON = id(14), APPOINTMENT = id(15),
            BENEFICIARY = id(16), BENEFICIARY_APPOINTMENT = id(17), PROPOSAL = id(18), REASON_REF = id(19), REQUESTER = id(20);
    private static final Version TARGET = new Version(id(21), 2), REVIEWER = new Version(id(22), 3);
    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z"), RECHECK = START.plusSeconds(1);
    private static final Window EFFECTIVE = new Window(START.minusSeconds(5), START.plusSeconds(30));
    private static final long EPOCH = 8;
    private final List<String> events = new ArrayList<>();
    private final Case scenario;
    private final HistoryVisibility visibility;
    private final Transition priorDecision;
    private final String issuer, protectedReason;
    private final GrantReviewDecisionTransaction application;
    private AuthenticatedSession session;
    private UUID trace;
    private Transition pending;
    private Transition committed;
    private boolean autoCommit = true;
    private Instant dbTime;

    public Pm07GrantDecisionFixture(Case scenario, HistoryVisibility visibility, String issuer, String protectedReason) {
        this.scenario = scenario;
        this.visibility = visibility;
        // Same actor/action as the incoming command; a prior decision is not a replayable receipt.
        this.priorDecision = visibility == HistoryVisibility.NO_HISTORY ? null : new Transition(TENANT, REQUEST,
                PROPOSAL, 17, PRIOR_DECISION, 1, scenario.published, PERSON, 41, null, START.minusMillis(500));
        this.issuer = issuer;
        this.protectedReason = protectedReason;
        var sessions = new JdbcGrantHumanSession(new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(issuer, TENANT))));
        var tx = new TenantTransactions(proxy(DataSource.class, (p, m, a) -> switch (m.getName()) {
            case "getConnection" -> connection;
            default -> throw new AssertionError(m.getName());
        }));
        application = new GrantReviewDecisionTransaction(tx, sessions, new GrantAppointmentReader()::read, this,
                (c, key, now) -> {
                    events.add("reason");
                    assertSame(connection, c);
                    assertEquals(REASON_REF, key.command().reasonRef());
                    return new ReasonBinding(key, EFFECTIVE.from(), EFFECTIVE.to());
                }, (c, receipt) -> {
                    events.add("receipt");
                    assertSame(connection, c);
                    assertEquals(receipt.outcome().id(), pending.id());
                    return new ReceiptInsert(1, receipt);
                }, (c, event) -> {
                    events.add("audit");
                    assertSame(connection, c);
                    assertEquals(pending, event.outcome());
                    assertEquals(trace, event.traceId());
                    return 1;
                });
    }

    public List<String> takeEvents() {
        var result = List.copyOf(events);
        events.clear();
        return result;
    }

    public Transition committedDecision() { return committed; }

    @Override public UUID approve(AuthenticatedSession human, UUID lookup, long sequence, String reason,
                                  String key, RequestIds ids) throws SQLException {
        return decide(Action.APPROVE, human, lookup, sequence, reason, key, ids);
    }

    @Override public UUID reject(AuthenticatedSession human, UUID lookup, long sequence, String reason,
                                 String key, RequestIds ids) throws SQLException {
        return decide(Action.REJECT, human, lookup, sequence, reason, key, ids);
    }

    private UUID decide(Action action, AuthenticatedSession human, UUID lookup, long sequence, String reason,
                        String key, RequestIds ids) throws SQLException {
        assertEquals(new IdentityDirectory.VerifiedHuman(issuer, "synthetic-human"), human.human());
        assertEquals(action == Action.REJECT ? protectedReason : null, reason);
        session = human;
        trace = UUID.fromString(ids.traceId());
        // Simulate a trusted protected-reason binding (including optional-text approval), never parse text as a ref.
        return application.decide(human, new Command(lookup, action, sequence, REASON_REF), key, trace);
    }

    @Override public Snapshot read(Connection c, Key key) {
        events.add("policy:" + key.action().code());
        assertSame(connection, c);
        assertEquals(new Performer(TENANT, ACCOUNT, PERSON, APPOINTMENT), key.actor());
        assertEquals(REQUEST, key.proposal().request().id());
        var target = new RoleRelease(TENANT, TARGET, "R04", Publication.CURRENT_PUBLISHED);
        var reviewer = new RoleRelease(TENANT, REVIEWER, scenario == Case.ORGANIZATION_ADMIN ? "R04" : "R11",
                Publication.CURRENT_PUBLISHED);
        var action = new PublishedAction(REVIEWER, new Version(id(scenario.published == Action.APPROVE ? 23 : 24), 4),
                scenario.published);
        var bound = new Key(key.boundary(), key.actor(), key.proposal(), scenario.published);
        var delegation = new LockedGrantReviewAuthority.Delegation(bound, Scope.COMPANY_S2, new Version(id(25), 5),
                TARGET, action.version(), id(26), id(27), EFFECTIVE, EFFECTIVE,
                LockedGrantReviewAuthority.DelegationState.INDEPENDENT_EFFECTIVE);
        return new Snapshot(key, 42, scenario == Case.EXPLICIT_DENY ? Denials.MATCH : Denials.COMPLETE_CLEAR,
                target, reviewer, action, delegation);
    }

    @Override public VisibilityProof visibility(Connection c, HistoryKey key) {
        events.add("visibility");
        assertSame(connection, c);
        assertNotNull(priorDecision, "A pending proposal has no history to authorize");
        assertEquals(List.of(priorDecision), key.exactHistory());
        assertEquals(scenario.published, key.review().action());
        assertEquals(dbTime, key.review().boundary().now());
        if (visibility == HistoryVisibility.MISSING) return null;
        if (visibility == HistoryVisibility.WRONG_HISTORY) {
            var other = new Transition(priorDecision.tenant(), priorDecision.requestId(), priorDecision.proposalRef(),
                    priorDecision.proposalVersion(), id(35), priorDecision.sequence(), priorDecision.action(),
                    priorDecision.actorPerson(), priorDecision.policyRevision(), priorDecision.approvalId(), priorDecision.at());
            key = new HistoryKey(key.review(), List.of(other));
        }
        var window = visibility == HistoryVisibility.EXPIRED ? new Window(EFFECTIVE.from(), dbTime) : EFFECTIVE;
        return new VisibilityProof(key, new Version(id(36), 6), window, Visibility.ALLOWED);
    }

    private final Connection connection = proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
        case "getAutoCommit" -> autoCommit;
        case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
        case "setAutoCommit" -> { autoCommit = (boolean) a[0]; dbTime = START; yield null; }
        case "prepareStatement" -> statement((String) a[0]);
        case "commit" -> { events.add("commit"); committed = pending; pending = null; yield null; }
        case "rollback" -> { events.add("rollback"); pending = null; yield null; }
        case "close" -> { autoCommit = true; yield null; }
        default -> throw new AssertionError(m.getName());
    });

    private PreparedStatement statement(String sql) {
        var binds = new HashMap<Integer, Object>();
        return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
            case "setString", "setInt", "setLong", "setObject" -> { binds.put((Integer) a[0], a[1]); yield null; }
            case "executeQuery" -> query(sql, binds);
            case "execute" -> {
                assertTrue(sql.contains("set_config"));
                assertEquals(Map.of(1, TENANT.toString()), binds);
                yield false;
            }
            case "executeUpdate" -> {
                assertTrue(sql.contains("insert into iam.grant_review_transition"));
                assertEquals(REQUEST, binds.get(2));
                assertEquals(1, binds.get(3));
                assertEquals(scenario.published.code(), binds.get(7));
                events.add("decision");
                pending = new Transition(TENANT, REQUEST, PROPOSAL, 17, (UUID) binds.get(4), 1, scenario.published,
                        PERSON, 42, null, RECHECK);
                yield 1;
            }
            case "close" -> null;
            default -> throw new AssertionError(m.getName());
        });
    }

    private ResultSet query(String sql, Map<Integer, Object> binds) {
        if (sql.contains("current_setting")) return row(Map.of(1, true));
        if (sql.contains("org_write_guard")) return row(Map.of("tenant_id", TENANT));
        if (sql.contains("with held")) return row(Map.of("id", TENANT, "checked_at", START.atOffset(ZoneOffset.UTC), "authz_epoch", EPOCH));
        if (sql.contains("with tick")) {
            dbTime = RECHECK;
            return row(Map.of("id", TENANT, "checked_at", dbTime.atOffset(ZoneOffset.UTC)));
        }
        if (sql.contains("pg_try_advisory_xact_lock")) return row(Map.of(1, true));
        if (sql.contains("from iam.context_session")) {
            events.add("appointment");
            assertEquals(Map.of(1, TENANT, 2, session.key(), 3, issuer, 4, "synthetic-human", 5, EPOCH), binds);
            assertTrue(sql.contains("ap.valid_to is null or pg_catalog.statement_timestamp() < ap.valid_to"));
            if (scenario == Case.APPOINTMENT_ENDS && !dbTime.isBefore(RECHECK)) return row(null);
            return row(Map.ofEntries(Map.entry("tenant_id", TENANT), Map.entry("session_id", session.key()),
                    Map.entry("account_id", ACCOUNT), Map.entry("person_id", PERSON), Map.entry("appointment_id", APPOINTMENT),
                    Map.entry("company_id", COMPANY), Map.entry("department_id", id(31)), Map.entry("position_id", id(32)),
                    Map.entry("account_epoch", 3L), Map.entry("tenant_epoch", EPOCH), Map.entry("row_version", 1L)));
        }
        if (sql.contains("from iam.grant_proposal")) {
            assertEquals(Map.of(1, TENANT, 2, REQUEST, 3, PROPOSAL, 4, 17L), binds);
            return row(Map.ofEntries(Map.entry("tenant_id", TENANT), Map.entry("request_id", REQUEST), Map.entry("proposal_ref", PROPOSAL),
                    Map.entry("proposal_version", 17L), Map.entry("company_id", COMPANY), Map.entry("beneficiary_appointment_id", BENEFICIARY_APPOINTMENT),
                    Map.entry("beneficiary_person_id", BENEFICIARY), Map.entry("published_role_release_id", TARGET.id()),
                    Map.entry("purpose", "synthetic-decision"), Map.entry("valid_from", START.atOffset(ZoneOffset.UTC)),
                    Map.entry("valid_to", START.plusSeconds(20).atOffset(ZoneOffset.UTC))));
        }
        if (sql.contains("from iam.grant_review_request")) {
            assertEquals(Map.of(1, TENANT, 2, REQUEST), binds);
            return row(Map.of("tenant_id", TENANT, "id", REQUEST, "requester_person_id", scenario == Case.REQUESTER ? PERSON : REQUESTER,
                    "beneficiary_appointment_id", BENEFICIARY_APPOINTMENT, "beneficiary_person_id", BENEFICIARY,
                    "proposal_type", "ISSUE", "proposed_grant_id", id(33), "proposal_ref", PROPOSAL,
                    "proposal_version", 17L, "requested_at", START.minusSeconds(1).atOffset(ZoneOffset.UTC)));
        }
        if (sql.contains("from iam.appointment aa")) {
            events.add("membership");
            assertEquals(Map.of(1, TENANT, 2, APPOINTMENT, 3, PERSON, 4, BENEFICIARY_APPOINTMENT, 5, BENEFICIARY, 6, COMPANY), binds);
            return row(Map.ofEntries(Map.entry("tenant_id", TENANT), Map.entry("actor_appointment_id", APPOINTMENT), Map.entry("actor_person_id", PERSON),
                    Map.entry("actor_company_id", COMPANY), Map.entry("beneficiary_appointment_id", BENEFICIARY_APPOINTMENT),
                    Map.entry("beneficiary_person_id", BENEFICIARY), Map.entry("beneficiary_company_id", COMPANY),
                    Map.entry("appointment_state", "ACTIVE"), Map.entry("person_state", "ACTIVE"), Map.entry("company_state", "ACTIVE"),
                    Map.entry("department_state", "ACTIVE"), Map.entry("position_state", "ACTIVE"), Map.entry("valid_from", EFFECTIVE.from().atOffset(ZoneOffset.UTC))));
        }
        if (sql.contains("from iam.grant_review_transition")) {
            events.add("history");
            assertEquals(Map.of(1, TENANT, 2, REQUEST), binds);
            if (priorDecision == null) return row(null);
            return row(Map.of("tenant_id", priorDecision.tenant(), "request_id", priorDecision.requestId(),
                    "transition_seq", priorDecision.sequence(), "transition_id", priorDecision.id(),
                    "proposal_ref", priorDecision.proposalRef(), "proposal_version", priorDecision.proposalVersion(),
                    "action_code", priorDecision.action().code(), "actor_person_id", priorDecision.actorPerson(),
                    "policy_revision", priorDecision.policyRevision(), "occurred_at", priorDecision.at().atOffset(ZoneOffset.UTC)));
        }
        throw new AssertionError(sql);
    }

    private static ResultSet row(Map<?, ?> data) {
        boolean[] first = {true};
        return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
            case "next" -> { boolean present = first[0] && data != null; first[0] = false; yield present; }
            case "getInt", "getLong", "getString", "getObject", "getBoolean" -> data.get(a[0]);
            case "wasNull" -> false;
            case "close" -> null;
            default -> throw new AssertionError(m.getName());
        });
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }

    private static UUID id(long value) { return new UUID(0, value); }
}
