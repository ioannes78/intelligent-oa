package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantReviewDecisionTransaction.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static internal.intelligentoa.authorization.LockedGrantReviewAuthority.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.GrantAppointmentReader.BeneficiaryState;
import internal.intelligentoa.authorization.GrantAppointmentReader.Membership;
import internal.intelligentoa.authorization.GrantExecution.Boundary;
import internal.intelligentoa.authorization.GrantExecution.HumanSessionSource;
import internal.intelligentoa.authorization.GrantExecution.Proposal;
import internal.intelligentoa.authorization.GrantExecution.Terms;
import internal.intelligentoa.authorization.LockedGrantAuthority.Denials;
import internal.intelligentoa.authorization.LockedGrantAuthority.Publication;
import internal.intelligentoa.authorization.LockedGrantAuthority.PublishedAction;
import internal.intelligentoa.authorization.LockedGrantAuthority.RoleRelease;
import internal.intelligentoa.authorization.LockedGrantAuthority.Scope;
import internal.intelligentoa.authorization.LockedGrantAuthority.Version;
import internal.intelligentoa.authorization.LockedGrantAuthority.Window;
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
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class GrantReviewDecisionTransactionTest {
    private static final UUID T = id(1), R = id(2), PROPOSAL_REF = id(3), REASON = id(4), TRACE = id(5), ROLE = id(6);
    private static final Performer ACTOR = new Performer(T, id(7), id(8), id(9));
    private static final AuthenticatedSession SESSION = new AuthenticatedSession(new VerifiedHuman("https://issuer.invalid", "synthetic"), id(10));
    private static final Instant LOCKED_AT = Instant.parse("2026-01-01T00:00:00Z"), RECHECKED_AT = LOCKED_AT.plusSeconds(1);
    private static final long EPOCH = 21;
    private static final String KEY = "case-7";
    private static final Request REQUEST = new Request(T, R, id(11), id(12), id(13), Operation.ISSUE, id(14), null,
            PROPOSAL_REF, 17, LOCKED_AT.minusSeconds(1));
    private static final Terms TERMS = new Terms(T, id(15), REQUEST.beneficiaryAppointment(), REQUEST.beneficiaryPerson(),
            ROLE, "synthetic", LOCKED_AT, LOCKED_AT.plusSeconds(10));
    private static final Proposal PROPOSAL = new Proposal(REQUEST, TERMS);
    private static final Version TARGET = new Version(ROLE, 2), REVIEWER = new Version(id(16), 3), ACTION = new Version(id(17), 4);
    private static final Window WINDOW = new Window(LOCKED_AT.minusSeconds(10), LOCKED_AT.plusSeconds(20));
    private static final List<String> ORDER = List.of("begin", "clean", "bind", "fence", "tenant", "human", "request", "proposal",
            "membership", "authority", "history", "reason", "clock", "human", "membership", "authority", "history",
            "reason", "journal", "receipt", "audit", "commit", "close");

    @Test void decisionsCommitExactJournalReceiptAndMinimalAuditTogether() throws SQLException {
        for (Action action : List.of(Action.APPROVE, Action.REJECT)) {
            var f = new Fixture();
            var command = command(action, 0);
            var decision = f.decide(command);
            var expected = new Transition(T, R, PROPOSAL_REF, 17, decision, 1, action, ACTOR.person(), 42, null, RECHECKED_AT);
            assertEquals(new Receipt(new ReasonKey(ACTOR, PROPOSAL, command, KEY), expected), f.receipt);
            assertEquals(new AuditEvent(ACTOR, expected, TRACE), f.event);
            assertEquals(Map.ofEntries(Map.entry(1, T), Map.entry(2, R), Map.entry(3, 1), Map.entry(4, decision),
                    Map.entry(5, PROPOSAL_REF), Map.entry(6, 17L), Map.entry(7, action.code()), Map.entry(8, ACTOR.person()),
                    Map.entry(9, 42L), Map.entry(10, stamp(RECHECKED_AT)), Map.entry(11, T)), f.journalBinds);
            assertEquals(ORDER, f.calls);
            assertEquals(List.of("journal", "receipt", "audit"), f.committed);
        }
    }

    @Test void anyUnconfirmedWriteRollsBackEvenIfPortAlreadyStagedAWrite() {
        for (String fault : List.of("journal-zero", "receipt-null", "receipt-zero", "receipt-rebound", "audit-zero", "audit-throw", "commit")) {
            var f = new Fixture(); f.fault = fault;
            if (fault.equals("audit-zero")) assertEquals(AUDIT_UNAVAILABLE, assertThrows(Failure.class, f::approve).code());
            else assertThrows(SQLException.class, f::approve, fault);
            assertEquals(List.of("rollback", "close"), f.calls.subList(f.calls.size() - 2, f.calls.size()), fault);
            assertTrue(f.staged.isEmpty() && f.committed.isEmpty(), fault);
            if (fault.startsWith("journal")) assertFalse(f.calls.contains("receipt"));
            if (fault.startsWith("receipt")) assertFalse(f.calls.contains("audit"));
        }
    }

    @Test void revalidatesClockExactCurrentHumanCurrentAuthorityAndExactUnexpiredReasonBeforeWriting() {
        for (String fault : List.of("clock-back", "actor-moved", "authority-denied", "authority-revised", "delegation-expired",
                "reason-expired", "reason-rebound", "reason-replaced")) {
            var f = new Fixture(); f.fault = fault;
            if (fault.equals("clock-back")) assertThrows(SQLException.class, f::approve);
            else assertEquals(fault.equals("actor-moved") ? CONTEXT_INVALID : ACCESS_DENIED,
                    assertThrows(Failure.class, f::approve).code(), fault);
            assertTrue(f.calls.contains("clock") && f.calls.contains("rollback"), fault);
            assertFalse(f.calls.contains("journal"), fault);
            assertFalse(f.calls.contains("receipt"), fault);
        }
    }

    @Test void priorDecisionIsNotReplayedAndNeedsIndependentVisibilityEvenForConflict() throws SQLException {
        var f = new Fixture();
        f.approve();
        assertNotNull(f.receipt);
        f.calls.clear();
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::approve).code());
        assertTrue(f.calls.contains("visibility"));
        assertFalse(f.calls.contains("receipt"));
        f.calls.clear(); f.visible = true;
        assertEquals(VERSION_CONFLICT, assertThrows(Failure.class, f::approve).code());
        assertEquals(VERSION_CONFLICT, assertThrows(Failure.class, () -> f.decide(command(Action.REJECT, 1))).code());
        assertFalse(f.calls.contains("receipt"));
        assertEquals(List.of("journal", "receipt", "audit"), f.committed);
    }

    @Test void rejectsMissingPortsAndNonDecisionCommandsAndNeverUsesV008AsAuthority() {
        var f = new Fixture();
        assertThrows(NullPointerException.class, () -> f.service(null, f));
        assertThrows(NullPointerException.class, () -> f.service(f, null));
        assertEquals(INVALID_REQUEST, assertThrows(Failure.class, () -> f.decide(command(Action.ACTIVATE, 0))).code());
        assertTrue(f.calls.isEmpty());
        f.fault = "authority-missing";
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::approve).code());
        assertTrue(f.calls.contains("proposal"));
        assertFalse(f.calls.contains("history"));
        assertFalse(f.calls.contains("reason"));
        assertFalse(f.calls.contains("journal"));
    }

    private static final class Fixture implements HumanSessionSource, Governance, ReasonSource, Receipts, CriticalAudit {
        final List<String> calls = new ArrayList<>(), staged = new ArrayList<>(), committed = new ArrayList<>();
        boolean autoCommit = true, visible;
        String fault = "";
        List<Map<String,Object>> history = List.of();
        Map<Integer,Object> journalBinds;
        Receipt receipt;
        AuditEvent event;
        final Connection connection = fake(Connection.class, (p, m, a) -> switch (m.getName()) {
            case "getAutoCommit" -> autoCommit;
            case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
            case "setAutoCommit" -> { autoCommit = (boolean)a[0]; calls.add("begin"); yield null; }
            case "prepareStatement" -> statement((String)a[0]);
            case "commit" -> {
                if (fault.equals("commit")) throw new SQLException("synthetic commit failure");
                calls.add("commit"); committed.addAll(staged); staged.clear();
                history = List.of(historyRow(receipt.outcome())); yield null;
            }
            case "rollback" -> { calls.add("rollback"); staged.clear(); yield null; }
            case "close" -> { calls.add("close"); autoCommit = true; yield null; }
            default -> throw new AssertionError(m.getName());
        });
        final TenantTransactions tx = new TenantTransactions(fake(DataSource.class, (p, m, a) -> {
            assertEquals("getConnection", m.getName()); return connection;
        }));
        final GrantReviewDecisionTransaction service = service(this, this);

        GrantReviewDecisionTransaction service(Receipts receipts, CriticalAudit audit) {
            return new GrantReviewDecisionTransaction(tx, this, (c, b, actor, terms) -> {
                call(c, "membership"); assertEquals(ACTOR, actor); assertEquals(TERMS, terms);
                return new Membership(b, actor, terms.company(), terms, BeneficiaryState.CURRENT);
            }, this, this, receipts, audit);
        }
        UUID approve() throws SQLException { return decide(command(Action.APPROVE, 0)); }
        UUID decide(Command command) throws SQLException { return service.decide(SESSION, command, KEY, TRACE); }
        @Override public UUID tenantFor(AuthenticatedSession session) { assertEquals(SESSION, session); return T; }
        @Override public Performer current(Connection c, AuthenticatedSession session, Boundary boundary) {
            call(c, "human"); assertEquals(SESSION, session); assertEquals(T, boundary.tenant()); assertEquals(EPOCH, boundary.epoch());
            if (fault.equals("actor-moved") && RECHECKED_AT.equals(boundary.now())) return new Performer(T, ACTOR.account(), ACTOR.person(), id(77));
            return ACTOR;
        }
        @Override public Snapshot read(Connection c, Key key) {
            call(c, "authority"); assertEquals(PROPOSAL, key.proposal()); assertEquals(ACTOR, key.actor());
            if (fault.equals("authority-missing")) return null;
            boolean rechecked = RECHECKED_AT.equals(key.boundary().now());
            var delegation = new Delegation(key, Scope.COMPANY_S2, new Version(id(50), 5), TARGET, ACTION, id(51), id(52),
                    fault.equals("delegation-expired") ? new Window(LOCKED_AT, RECHECKED_AT) : WINDOW, WINDOW,
                    DelegationState.INDEPENDENT_EFFECTIVE);
            return new Snapshot(key, rechecked && fault.equals("authority-revised") ? 43 : 42,
                    rechecked && fault.equals("authority-denied") ? Denials.MATCH : Denials.COMPLETE_CLEAR,
                    new RoleRelease(T, TARGET, "R04", Publication.CURRENT_PUBLISHED),
                    new RoleRelease(T, REVIEWER, "R11", Publication.CURRENT_PUBLISHED), new PublishedAction(REVIEWER, ACTION, key.action()), delegation);
        }
        @Override public VisibilityProof visibility(Connection c, HistoryKey key) {
            call(c, "visibility"); assertEquals(1, key.exactHistory().size());
            return visible ? new VisibilityProof(key, ACTION, WINDOW, Visibility.ALLOWED) : null;
        }
        @Override public ReasonBinding read(Connection c, ReasonKey key, Instant now) {
            call(c, "reason"); assertEquals(PROPOSAL, key.proposal()); assertEquals(KEY, key.commandKey());
            boolean rechecked = RECHECKED_AT.equals(now);
            var bound = rechecked && fault.equals("reason-rebound")
                    ? new ReasonKey(key.actor(), key.proposal(), key.command(), "different") : key;
            return new ReasonBinding(bound, rechecked && fault.equals("reason-replaced") ? LOCKED_AT : WINDOW.from(),
                    fault.equals("reason-expired") ? RECHECKED_AT : WINDOW.to());
        }
        @Override public ReceiptInsert insert(Connection c, Receipt value) {
            call(c, "receipt"); staged.add("receipt"); receipt = value;
            return switch (fault) {
                case "receipt-null" -> null;
                case "receipt-zero" -> new ReceiptInsert(0, value);
                case "receipt-rebound" -> new ReceiptInsert(1, new Receipt(value.binding(), null));
                default -> new ReceiptInsert(1, value);
            };
        }
        @Override public int append(Connection c, AuditEvent value) throws SQLException {
            call(c, "audit"); staged.add("audit"); event = value;
            if (fault.equals("audit-throw")) throw new SQLException("synthetic append failure");
            return fault.equals("audit-zero") ? 0 : 1;
        }
        private void call(Connection c, String name) { assertSame(connection, c); assertFalse(autoCommit); calls.add(name); }
        private PreparedStatement statement(String sql) {
            String name = sql.contains("current_setting") ? "clean" : sql.contains("set_config") ? "bind"
                    : sql.contains("org_write_guard") ? "fence" : sql.contains("with held") ? "tenant"
                    : sql.contains("with tick") ? "clock" : sql.contains("iam.grant_proposal") ? "proposal"
                    : sql.contains("iam.grant_review_request") ? "request" : sql.contains("order by transition_seq") ? "history"
                    : sql.contains("insert into iam.grant_review_transition") ? "journal" : "unknown";
            var binds = new HashMap<Integer, Object>();
            return fake(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "setString", "setInt", "setLong", "setObject" -> { binds.put((Integer)a[0], a[1]); yield null; }
                case "close" -> null;
                case "execute" -> { call(connection, name); assertEquals("bind", name); assertEquals(Map.of(1, T.toString()), binds); yield false; }
                case "executeUpdate" -> {
                    call(connection, name); assertEquals("journal", name); assertFalse(sql.contains("on conflict"));
                    journalBinds = Map.copyOf(binds); staged.add("journal"); yield fault.equals("journal-zero") ? 0 : 1;
                }
                case "executeQuery" -> {
                    call(connection, name);
                    yield switch (name) {
                        case "clean" -> rows(List.of(Map.of(1, true)));
                        case "fence" -> {
                            assertTrue(sql.contains("for no key update nowait")); assertEquals(Map.of(1, T), binds);
                            yield rows(List.of(Map.of("tenant_id", T)));
                        }
                        case "tenant" -> {
                            assertTrue(sql.contains("for no key update nowait")); assertEquals(Map.of(1, T), binds);
                            yield rows(List.of(Map.of("id", T, "checked_at", stamp(LOCKED_AT), "authz_epoch", EPOCH)));
                        }
                        case "clock" -> {
                            assertTrue(sql.contains("clock_timestamp()")); assertEquals(Map.of(1, T, 2, EPOCH), binds);
                            yield rows(List.of(Map.of("id", T, "checked_at", stamp(fault.equals("clock-back") ? LOCKED_AT.minusSeconds(1) : RECHECKED_AT))));
                        }
                        case "request" -> { assertEquals(Map.of(1, T, 2, R), binds); yield rows(List.of(requestRow())); }
                        case "proposal" -> { assertEquals(Map.of(1, T, 2, R, 3, PROPOSAL_REF, 4, 17L), binds); yield rows(List.of(proposalRow())); }
                        case "history" -> { assertEquals(Map.of(1, T, 2, R), binds); yield rows(history); }
                        default -> throw new AssertionError(sql);
                    };
                }
                default -> throw new AssertionError(m.getName());
            });
        }
    }

    private static Map<String,Object> requestRow() {
        return Map.of("tenant_id", T, "id", R, "requester_person_id", REQUEST.requesterPerson(),
                "beneficiary_appointment_id", TERMS.appointment(), "beneficiary_person_id", TERMS.person(), "proposal_type", "ISSUE",
                "proposed_grant_id", REQUEST.grantId(), "proposal_ref", PROPOSAL_REF, "proposal_version", 17L, "requested_at", stamp(REQUEST.requestedAt()));
    }
    private static Map<String,Object> proposalRow() {
        return Map.ofEntries(Map.entry("tenant_id", T), Map.entry("request_id", R), Map.entry("proposal_ref", PROPOSAL_REF),
                Map.entry("proposal_version", 17L), Map.entry("company_id", TERMS.company()), Map.entry("beneficiary_appointment_id", TERMS.appointment()),
                Map.entry("beneficiary_person_id", TERMS.person()), Map.entry("published_role_release_id", ROLE), Map.entry("purpose", TERMS.purpose()),
                Map.entry("valid_from", stamp(TERMS.validFrom())), Map.entry("valid_to", stamp(TERMS.validTo())));
    }
    private static Map<String,Object> historyRow(Transition t) {
        return Map.of("tenant_id", T, "request_id", R, "transition_seq", t.sequence(), "proposal_ref", PROPOSAL_REF, "proposal_version", 17L,
                "transition_id", t.id(), "action_code", t.action().code(), "actor_person_id", ACTOR.person(), "policy_revision", 42L,
                "occurred_at", stamp(t.at()));
    }
    private static ResultSet rows(List<? extends Map<?,?>> values) {
        int[] index = {-1}; boolean[] wasNull = {false};
        return fake(ResultSet.class, (p, m, a) -> switch (m.getName()) {
            case "next" -> ++index[0] < values.size();
            case "close" -> null;
            case "wasNull" -> wasNull[0];
            case "getObject", "getString", "getBoolean", "getInt", "getLong" -> {
                var raw = values.get(index[0]).get(a[0]); wasNull[0] = raw == null;
                yield switch (m.getName()) {
                    case "getInt" -> raw == null ? 0 : ((Number)raw).intValue();
                    case "getLong" -> raw == null ? 0L : ((Number)raw).longValue();
                    default -> raw;
                };
            }
            default -> throw new AssertionError(m.getName());
        });
    }
    private static <T> T fake(Class<T> type, InvocationHandler fn) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, fn));
    }
    private static Command command(Action action, long sequence) { return new Command(R, action, sequence, REASON); }
    private static OffsetDateTime stamp(Instant instant) { return instant.atOffset(ZoneOffset.UTC); }
    private static UUID id(long v) { return new UUID(0, v); }
}
