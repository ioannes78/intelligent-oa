package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantExecution.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static org.junit.jupiter.api.Assertions.*;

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
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class GrantExecutionTest {
    private static final UUID T = id(1), R = id(2), G = id(3), P = id(4), APPROVAL = id(5), REASON = id(6), TRACE = id(90);
    private static final Performer EXECUTOR = new Performer(T, id(7), id(8), id(9));
    private static final UUID BENEFICIARY = id(10), APPOINTMENT = id(11);
    private static final AuthenticatedSession SESSION = new AuthenticatedSession(new VerifiedHuman("https://issuer.invalid/realm", "synthetic"), id(12));
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final Terms TERMS = new Terms(T, id(13), APPOINTMENT, BENEFICIARY, id(14), "ops", NOW.minusSeconds(10), NOW.plusSeconds(10));
    private static final List<String> WRITES = List.of("journal", "cas", "epoch", "audit", "outbox", "save");

    @Test void issuanceCommitsAllWritesAfterCurrentSessionScopeAndOriginalApproval() throws SQLException {
        var f = new Fixture(Operation.ISSUE);
        var effect = f.execute();
        assertEquals(State.ACTIVE, effect.state());
        assertEquals(0, effect.version());
        assertEquals(G, effect.grant());
        assertEquals(APPROVAL, f.change.approval().id());
        assertEquals(APPROVAL, f.change.execution().approvalId());
        assertEquals(effect.execution(), f.change.execution().id());
        assertEquals(17, f.change.previousEpoch());
        assertEquals(18, f.change.nextEpoch());
        assertEquals(new ReceiptKey(T, EXECUTOR.account(), EXECUTOR.appointment(), "key-01"), f.receiptKey);
        assertEquals(WRITES, f.committed);
        assertEquals(List.of("begin", "bind", "lock", "human", "request", "proposal", "history", "capability", "reason",
                "receipt", "live", "journal", "cas", "epoch", "audit", "outbox", "save", "commit", "close"), f.calls);
    }

    @Test void revocationOfExpiredGrantForFormerBeneficiaryIsNotBlocked() throws SQLException {
        var f = new Fixture(Operation.REVOKE);
        var expired = new Terms(T, TERMS.company(), APPOINTMENT, BENEFICIARY, TERMS.publishedRoleRelease(), TERMS.purpose(),
                NOW.minusSeconds(30), NOW.minusSeconds(1));
        f.proposal = new Proposal(f.request, expired);
        f.live = new Head(G, 0, State.ACTIVE, id(20), id(21), expired);
        f.eligible = false;
        var effect = f.execute();
        assertEquals(State.REVOKED, effect.state());
        assertEquals(1, effect.version());
        assertEquals(expired, f.change.before().terms());
        assertEquals(WRITES, f.committed);
    }

    @Test void everyUnconfirmedWriteRollsBackWholeCandidateEvenIfPortStagedAWrite() {
        for (String write : WRITES) {
            for (boolean throwsException : List.of(false, true)) {
                var f = new Fixture(Operation.ISSUE);
                f.failAt = write;
                f.throwsAtWrite = throwsException;
                assertThrows(SQLException.class, f::execute, write);
                assertEquals(List.of(), f.committed, write);
                assertEquals(List.of(), f.pending, write);
                assertNull(f.receipt, write);
                assertEquals(List.of(f.approval), f.history, write);
                assertTrue(f.calls.contains("rollback"), write);
                assertFalse(f.calls.contains("commit"), write);
            }
        }
    }

    @Test void missingRequiredSinkHasNoDefaultAndBeginsNoWork() {
        var f = new Fixture(Operation.ISSUE);
        assertThrows(NullPointerException.class, () -> new GrantExecution(f.tx, f, f, f, f, f, f, null));
        assertTrue(f.calls.isEmpty());
    }

    @Test void unmappedHumanDoesNotBeginTransactionAndCrossTenantPerformerNeverReadsRequest() {
        var f = new Fixture(Operation.ISSUE);
        f.mappedTenant = null;
        assertEquals(CONTEXT_INVALID, assertThrows(Failure.class, f::execute).code());
        assertTrue(f.calls.isEmpty());
        f.mappedTenant = T;
        f.actor = new Performer(id(95), EXECUTOR.account(), EXECUTOR.person(), EXECUTOR.appointment());
        assertEquals(CONTEXT_INVALID, assertThrows(Failure.class, f::execute).code());
        assertTrue(f.calls.contains("rollback"));
        assertFalse(f.calls.contains("request"));
    }

    @Test void exactReplayUsesCurrentAuthorizationAndReadVisibilityWithoutMutatingAgain() throws SQLException {
        var f = new Fixture(Operation.ISSUE);
        var original = f.execute();
        f.calls.clear();
        assertEquals(original, f.execute());
        assertEquals(WRITES, f.committed);
        assertFalse(f.calls.contains("live"));
        assertTrue(f.calls.contains("visibility"));
        f.visible = false;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        assertEquals(WRITES, f.committed);
        f.allowed = false;
        f.calls.clear();
        assertEquals(Rejection.DENIED, assertThrows(Rejected.class, f::execute).reason());
        assertFalse(f.calls.contains("receipt"));
    }

    @Test void changedCommandOrMalformedHistoricalReceiptDoesNotRevealOrReapplyEffects() throws SQLException {
        var f = new Fixture(Operation.ISSUE);
        f.execute();
        var cmd = f.command;
        f.command = new Command(R, G, Action.ACTIVATE, APPROVAL, null, id(99));
        assertEquals(IDEMPOTENCY_CONFLICT, assertThrows(Failure.class, f::execute).code());
        f.command = cmd;
        f.receipt = new Receipt(cmd, new Effect(G, 0, State.ACTIVE, id(99)));
        assertThrows(SQLException.class, f::execute);
        assertEquals(WRITES, f.committed);
    }

    @Test void differentKeyCannotExecuteTheSameApprovedIntentAgain() throws SQLException {
        var f = new Fixture(Operation.ISSUE);
        f.execute();
        assertEquals(VERSION_CONFLICT, assertThrows(Failure.class, () -> f.service.execute(SESSION, f.command, "key-02", TRACE)).code());
        assertEquals(WRITES, f.committed);
    }

    @Test void wrongApprovalOrWrongCurrentHumanCannotReadReceipt() {
        var f = new Fixture(Operation.ISSUE);
        f.command = new Command(R, G, Action.ACTIVATE, id(99), null, REASON);
        assertEquals(Rejection.INVALID_TRANSITION, assertThrows(Rejected.class, f::execute).reason());
        assertFalse(f.calls.contains("receipt"));
        f.actor = null;
        assertEquals(CONTEXT_INVALID, assertThrows(Failure.class, f::execute).code());
        assertFalse(f.calls.contains("receipt"));
    }

    @Test void exactProposalAndLiveVersionAreRequiredForRevocation() {
        var f = new Fixture(Operation.REVOKE);
        f.command = new Command(R, G, Action.REVOKE, APPROVAL, 1L, REASON);
        assertEquals(VERSION_CONFLICT, assertThrows(Failure.class, f::execute).code());
        f.command = new Command(R, G, Action.REVOKE, APPROVAL, 0L, REASON);
        f.live = new Head(G, 1, State.REVOKED, id(20), id(21), TERMS);
        assertEquals(Rejection.STALE, assertThrows(Rejected.class, f::execute).reason());
        f.live = new Head(G, 0, State.ACTIVE, id(20), id(21), TERMS);
        f.proposal = new Proposal(f.request, new Terms(T, id(99), APPOINTMENT, BENEFICIARY, TERMS.publishedRoleRelease(), TERMS.purpose(),
                TERMS.validFrom(), TERMS.validTo()));
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        assertTrue(f.committed.isEmpty());
    }

    @Test void completedRevocationDoesNotRevealStaleVersionWithoutIndependentVisibility() throws SQLException {
        var f = new Fixture(Operation.REVOKE);
        f.live = new Head(G, 0, State.ACTIVE, id(20), id(21), TERMS);
        f.execute();
        f.command = new Command(R, G, Action.REVOKE, APPROVAL, 1L, REASON);
        f.visible = false;
        f.calls.clear();
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        assertTrue(f.calls.contains("visibility"));
        assertFalse(f.calls.contains("receipt"));
        assertFalse(f.calls.contains("reason"));
        f.visible = true;
        assertEquals(VERSION_CONFLICT, assertThrows(Failure.class, f::execute).code());
        assertFalse(f.calls.contains("receipt"));
        assertEquals(WRITES, f.committed);
    }

    @Test void approvalCannotBeReboundToAnotherGrantOrRevealItsVersion() {
        var f = new Fixture(Operation.REVOKE);
        f.command = new Command(R, id(99), Action.REVOKE, APPROVAL, 1L, REASON);
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        assertFalse(f.calls.contains("receipt"));
        assertFalse(f.calls.contains("reason"));
        assertTrue(f.committed.isEmpty());
    }

    @Test void absentOrReboundAuthorityEvidenceFailsBeforeAnyWrites() {
        var f = new Fixture(Operation.ISSUE);
        f.approvalEffective = false;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        f.approvalEffective = true;
        f.eligible = false;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        f.eligible = true;
        f.reboundProof = true;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        f.reboundProof = false;
        f.reasonVerified = false;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        assertFalse(f.calls.contains("receipt"));
        assertFalse(f.calls.contains("journal"));
    }

    @Test void tenantEpochCannotWrapOrAllowPartialWrite() {
        var f = new Fixture(Operation.ISSUE);
        f.epoch = Long.MAX_VALUE;
        assertThrows(SQLException.class, f::execute);
        assertFalse(f.calls.contains("journal"));
    }

    @Test void reasonMustBindExactActorApprovalAndImmutableProposalBeforeReceiptLookup() {
        var f = new Fixture(Operation.ISSUE);
        var wrongActor = new Performer(T, EXECUTOR.account(), EXECUTOR.person(), id(99));
        var wrongApproval = new Command(R, G, Action.ACTIVATE, id(99), null, REASON);
        for (var bad : List.of(new ReasonBinding(wrongActor, f.proposal, f.command, f.acceptedAt, f.validUntil),
                new ReasonBinding(EXECUTOR, new Proposal(f.request, null), f.command, f.acceptedAt, f.validUntil),
                new ReasonBinding(EXECUTOR, f.proposal, wrongApproval, f.acceptedAt, f.validUntil),
                new ReasonBinding(EXECUTOR, f.proposal, f.command, NOW.plusSeconds(1), f.validUntil))) {
            f.reasonOverride = bad;
            assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
            assertFalse(f.calls.contains("receipt"));
        }
    }

    @Test void expiredReasonCannotStartEffectButMayReplayExactEffectWithinOriginalWindow() throws SQLException {
        var f = new Fixture(Operation.ISSUE);
        f.now = f.validUntil;
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        assertFalse(f.calls.contains("live"));
        assertFalse(f.calls.contains("receipt"));
        f.now = NOW;
        var original = f.execute();
        f.now = f.validUntil;
        assertEquals(original, f.service.execute(SESSION, f.command, "key-01", id(99)));
        assertEquals(WRITES, f.committed);
        f.validUntil = NOW; // Rebound reason excludes the time of the committed execution.
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, f::execute).code());
        assertEquals(WRITES, f.committed);
    }

    @Test void lockedAuthorityDenialsDoNotReadReceiptOrStageWrites() {
        for (var fault : List.of("missing", "scope", "action", "role-version", "approval-version", "approval-expired",
                "delegation-expired", "delegation-limit", "denied", "incomplete")) {
            var f = new Fixture(Operation.ISSUE);
            assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> f.executeWith(lockedAuthority(f, fault)), fault).code());
            assertFalse(f.calls.contains("reason"), fault);
            assertFalse(f.calls.contains("receipt"), fault);
            assertFalse(f.calls.contains("live"), fault);
            assertTrue(f.pending.isEmpty() && f.committed.isEmpty(), fault);
            assertTrue(f.calls.contains("rollback"), fault);
        }
    }

    @Test void lockedAuthorityRechecksOriginalApprovalOnReplayAndDoesNotInferReadPermission() throws SQLException {
        var f = new Fixture(Operation.ISSUE);
        var allow = lockedAuthority(f, "allow");
        var effect = f.executeWith(allow);
        assertEquals(effect, f.executeWith(allow));
        f.calls.clear();
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                () -> f.executeWith(lockedAuthority(f, "approval-expired"))).code());
        assertFalse(f.calls.contains("receipt"));
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> f.executeWith(lockedAuthority(f, "visibility"))).code());
        assertTrue(f.calls.contains("visibility"));
        assertFalse(f.calls.contains("receipt"));
        assertEquals(WRITES, f.committed);
    }

    @Test void historicalPublishedTargetMayBeRevokedButNotIssued() throws SQLException {
        var issue = new Fixture(Operation.ISSUE);
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                () -> issue.executeWith(lockedAuthority(issue, "historical-release"))).code());
        assertFalse(issue.calls.contains("receipt"));
        var revoke = new Fixture(Operation.REVOKE);
        revoke.live = new Head(G, 0, State.ACTIVE, id(20), id(21), TERMS);
        revoke.eligible = false;
        assertEquals(State.REVOKED, revoke.executeWith(lockedAuthority(revoke, "historical-release")).state());
    }

    private static LockedGrantAuthority lockedAuthority(Fixture f, String fault) {
        return new LockedGrantAuthority((c, b, actor, terms) -> {
            f.call(c, "membership");
            assertEquals(new Boundary(T, f.now, f.epoch), b);
            return new GrantAppointmentReader.Membership(b, actor, terms.company(), terms,
                    f.eligible ? GrantAppointmentReader.BeneficiaryState.CURRENT : GrantAppointmentReader.BeneficiaryState.HISTORICAL);
        }, new LockedGrantAuthority.Source() {
            @Override public LockedGrantAuthority.Snapshot read(Connection c, LockedGrantAuthority.DecisionKey key) {
                f.call(c, "authority");
                assertEquals(f.actor, key.actor());
                assertEquals(f.proposal, key.proposal());
                assertEquals(f.approval, key.approval());
                if (fault.equals("missing")) return null;
                var target = new LockedGrantAuthority.Version(TERMS.publishedRoleRelease(), 3);
                var executor = new LockedGrantAuthority.Version(id(30), 2);
                var active = LockedGrantAuthority.Publication.CURRENT_PUBLISHED;
                var targetRelease = new LockedGrantAuthority.RoleRelease(T, target, "R05",
                        fault.equals("historical-release") ? LockedGrantAuthority.Publication.HISTORICAL_PUBLISHED : active);
                var action = new LockedGrantAuthority.PublishedAction(fault.equals("role-version")
                        ? new LockedGrantAuthority.Version(executor.id(), 1) : executor, new LockedGrantAuthority.Version(id(31), 4),
                        fault.equals("action") ? Action.REVOKE : key.action());
                var window = new LockedGrantAuthority.Window(NOW.minusSeconds(20), NOW.plusSeconds(20));
                var expired = new LockedGrantAuthority.Window(window.from(), NOW);
                var mandate = new LockedGrantAuthority.Mandate(new LockedGrantAuthority.Version(id(32), 2), f.actor,
                        new LockedGrantAuthority.RoleRelease(T, executor, "R04", active), action, key.action(),
                        fault.equals("scope") ? LockedGrantAuthority.Scope.UNSUPPORTED : LockedGrantAuthority.Scope.COMPANY_S2,
                        TERMS.company(), TERMS.purpose(), target, id(33), id(34),
                        fault.equals("delegation-expired") ? expired : window,
                        fault.equals("delegation-limit") ? expired : window, LockedGrantAuthority.MandateState.INDEPENDENT_ACTIVE);
                var proof = new LockedGrantAuthority.OriginalApproval(f.proposal, f.approval,
                        fault.equals("approval-version") ? new LockedGrantAuthority.Version(target.id(), 2) : target,
                        id(35), "R11", fault.equals("approval-expired") ? expired : window,
                        LockedGrantAuthority.ApprovalState.INDEPENDENT_EFFECTIVE);
                var denials = switch (fault) {
                    case "denied" -> LockedGrantAuthority.Denials.MATCH;
                    case "incomplete" -> LockedGrantAuthority.Denials.INCOMPLETE;
                    default -> LockedGrantAuthority.Denials.COMPLETE_CLEAR;
                };
                return new LockedGrantAuthority.Snapshot(key, 57, denials, targetRelease, mandate, proof);
            }
            @Override public LockedGrantAuthority.VisibilityProof visibility(Connection c, LockedGrantAuthority.VisibilityKey key) {
                f.call(c, "visibility");
                return new LockedGrantAuthority.VisibilityProof(key, fault.equals("visibility")
                        ? LockedGrantAuthority.Visibility.DENIED_OR_UNVERIFIED : LockedGrantAuthority.Visibility.CURRENT_ALLOWED);
            }
        });
    }

    private static final class Fixture implements Store, HumanSessionSource, EvidenceSource, ReasonSource, Receipts, CriticalAudit, Outbox {
        final List<String> calls = new ArrayList<>(), pending = new ArrayList<>(), committed = new ArrayList<>();
        final Request request;
        final Transition approval;
        final Connection connection = proxy(Connection.class, this::jdbc);
        final TenantTransactions tx = new TenantTransactions(proxy(DataSource.class, (p, m, a) -> {
            assertEquals("getConnection", m.getName()); return connection;
        }));
        final GrantExecution service = new GrantExecution(tx, this, this, this, this, this, this, this);
        Performer actor = EXECUTOR;
        UUID mappedTenant = T;
        Command command;
        Proposal proposal;
        Head live;
        List<Transition> history;
        Transition stagedExecution;
        ReceiptKey receiptKey, stagedKey;
        Receipt receipt, stagedReceipt;
        Change change;
        boolean autoCommit = true, allowed = true, visible = true, approvalEffective = true, eligible = true;
        boolean reasonVerified = true, reboundProof, throwsAtWrite;
        String failAt;
        long epoch = 17;
        Instant now = NOW, acceptedAt = NOW.minusSeconds(1), validUntil = NOW.plusSeconds(2);
        ReasonBinding reasonOverride;

        Fixture(Operation op) {
            var act = op == Operation.ISSUE ? Action.ACTIVATE : Action.REVOKE;
            Long version = op == Operation.ISSUE ? null : 0L;
            request = new Request(T, R, id(15), APPOINTMENT, BENEFICIARY, op, G, version, P, 2, NOW.minusSeconds(1));
            command = new Command(R, G, act, APPROVAL, version, REASON);
            proposal = new Proposal(request, TERMS);
            approval = new Transition(T, R, P, 2, APPROVAL, 1, Action.APPROVE, id(16), 22, null, NOW.minusSeconds(1));
            history = List.of(approval);
        }
        Effect execute() throws SQLException { return service.execute(SESSION, command, "key-01", TRACE); }
        Effect executeWith(EvidenceSource evidence) throws SQLException {
            return new GrantExecution(tx, this, this, evidence, this, this, this, this)
                    .execute(SESSION, command, "key-01", TRACE);
        }
        @Override public Boundary lock(Connection c, UUID tenant) { call(c, "lock"); assertEquals(T, tenant); return new Boundary(T, now, epoch); }
        @Override public UUID tenantFor(AuthenticatedSession session) { assertEquals(SESSION, session); return mappedTenant; }
        @Override public Performer current(Connection c, AuthenticatedSession session, Boundary boundary) {
            call(c, "human"); assertEquals(SESSION, session); assertEquals(epoch, boundary.epoch()); return actor;
        }
        @Override public Request request(Connection c, UUID tenant, UUID id) { call(c, "request"); assertEquals(T, tenant); assertEquals(R, id); return request; }
        @Override public Proposal proposal(Connection c, Request r) { call(c, "proposal"); assertEquals(request, r); return proposal; }
        @Override public List<Transition> history(Connection c, Request r) { call(c, "history"); assertEquals(request, r); return history; }
        @Override public Decision read(Connection c, Boundary boundary, Performer who, Proposal p, Action action, Transition a) {
            call(c, "capability"); assertEquals(actor, who); assertEquals(now, boundary.now()); assertEquals(approval, a);
            if (!approvalEffective) return null;
            return new Decision(boundary, reboundProof ? new Proposal(request, null) : p, a,
                    new Capability(request, who, action, "R04", 23, true, true, true, !allowed),
                    eligible ? Beneficiary.CURRENT : Beneficiary.HISTORICAL);
        }
        @Override public ReasonBinding read(Connection c, Performer who, UUID reference, Instant at) {
            call(c, "reason"); assertEquals(actor, who); assertEquals(now, at); assertEquals(command.reasonRef(), reference);
            if (!reasonVerified) return null;
            return reasonOverride != null ? reasonOverride : new ReasonBinding(who, proposal, command, acceptedAt, validUntil);
        }
        @Override public boolean canReadEffect(Connection c, Boundary boundary, Performer actor, Proposal p, Effect old) { call(c, "visibility"); return visible; }
        @Override public Head grant(Connection c, UUID tenant, UUID grant) { call(c, "live"); assertEquals(T, tenant); assertEquals(G, grant); return live; }
        @Override public Receipt read(Connection c, ReceiptKey key) { call(c, "receipt"); return key.equals(receiptKey) ? receipt : null; }
        @Override public int appendExecution(Connection c, Plan plan) throws SQLException { stagedExecution = plan.entry(); return write(c, "journal"); }
        @Override public int compareAndSet(Connection c, Change change) throws SQLException { this.change = change; return write(c, "cas"); }
        @Override public int advanceEpoch(Connection c, Change change) throws SQLException { assertSame(this.change, change); return write(c, "epoch"); }
        @Override public int append(Connection c, Change change, UUID traceId) throws SQLException {
            assertSame(this.change, change); assertEquals(TRACE, traceId); return write(c, "audit");
        }
        @Override public int enqueue(Connection c, Change change) throws SQLException { assertSame(this.change, change); return write(c, "outbox"); }
        @Override public int save(Connection c, ReceiptKey key, Receipt value) throws SQLException {
            stagedKey = key; stagedReceipt = value; return write(c, "save");
        }
        private void call(Connection c, String name) { assertSame(connection, c); assertFalse(autoCommit); calls.add(name); }
        private int write(Connection c, String name) throws SQLException {
            call(c, name); pending.add(name);
            if (name.equals(failAt)) { if (throwsAtWrite) throw new SQLException("synthetic failure"); return 0; }
            return 1;
        }
        private Object jdbc(Object proxy, java.lang.reflect.Method method, Object[] args) {
            return switch (method.getName()) {
                case "getAutoCommit" -> autoCommit;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "setAutoCommit" -> { assertEquals(false, args[0]); autoCommit = false; calls.add("begin"); yield null; }
                case "prepareStatement" -> statement((String) args[0]);
                case "commit" -> {
                    calls.add("commit"); committed.addAll(pending); pending.clear();
                    if (stagedReceipt != null) {
                        receipt = stagedReceipt; receiptKey = stagedKey; history = List.of(approval, stagedExecution);
                        stagedReceipt = null; stagedExecution = null;
                    }
                    yield null;
                }
                case "rollback" -> { calls.add("rollback"); pending.clear(); stagedReceipt = null; stagedExecution = null; yield null; }
                case "close" -> { calls.add("close"); autoCommit = true; yield null; }
                default -> throw new AssertionError(method.getName());
            };
        }
        private PreparedStatement statement(String sql) {
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "setString" -> { assertTrue(sql.contains("set_config")); assertEquals(T.toString(), a[1]); yield null; }
                case "execute" -> { assertTrue(sql.contains("set_config")); calls.add("bind"); yield true; }
                case "executeQuery" -> {
                    assertTrue(sql.contains("current_setting"));
                    yield proxy(ResultSet.class, (r, rm, ra) -> switch (rm.getName()) {
                        case "next", "getBoolean" -> true;
                        case "close" -> null;
                        default -> throw new AssertionError(rm.getName());
                    });
                }
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
    }
    private static <T> T proxy(Class<T> type, InvocationHandler h) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, h));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
