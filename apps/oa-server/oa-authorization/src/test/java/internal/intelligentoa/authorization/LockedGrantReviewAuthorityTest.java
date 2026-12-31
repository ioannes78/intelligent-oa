package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantExecution.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static internal.intelligentoa.authorization.LockedGrantAuthority.*;
import static internal.intelligentoa.authorization.LockedGrantReviewAuthority.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.GrantAppointmentReader.BeneficiaryState;
import internal.intelligentoa.authorization.GrantAppointmentReader.Membership;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.Snapshot;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class LockedGrantReviewAuthorityTest {
    private static final UUID T = id(1), COMPANY = id(2), TARGET = id(3), PERSON = id(4), APPOINTMENT = id(5);
    private static final Performer ACTOR = new Performer(T, id(11), id(12), id(13));
    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final Boundary B = new Boundary(T, NOW, 7);
    private static final Window VALID = new Window(NOW.minusSeconds(2), NOW.plusSeconds(30));
    private static final Version TARGET_VERSION = new Version(TARGET, 5), REVIEWER_VERSION = new Version(id(20), 2),
            ACTION_VERSION = new Version(id(21), 3), DELEGATION_VERSION = new Version(id(22), 6);
    private static final Terms TERMS = new Terms(T, COMPANY, APPOINTMENT, PERSON, TARGET, "scope.review", NOW, NOW.plusSeconds(20));

    @Test void validApprovalAndRejectionAreDistinctPlansNotWrites() throws SQLException {
        var f = new Fixture();
        var approved = f.prepare(Action.APPROVE, 0);
        assertEquals(List.of("membership", "decision", "history"), f.calls);
        assertEquals(Action.APPROVE, approved.entry().action());
        assertEquals(1, approved.entry().sequence());
        assertEquals(42, approved.entry().policyRevision());
        assertNull(approved.execution()); assertNull(approved.entry().approvalId());
        f.calls.clear();
        var rejected = f.prepare(Action.REJECT, 0);
        assertEquals(Action.REJECT, rejected.entry().action());
        assertEquals(List.of("membership", "decision", "history"), f.calls);
    }

    @Test void missingOrMismatchedFactsStopBeforeHistory() {
        for (String fault : List.of("company", "missing", "unbound", "deny", "incomplete", "wrong-action", "action-release",
                "delegation-release", "delegation-actor", "self", "wrong-target", "expired", "ceiling", "role", "draft", "review-release")) {
            var f = new Fixture(); f.fault = fault;
            denied(ACCESS_DENIED, () -> f.prepare(Action.APPROVE, 1));
            assertFalse(f.calls.contains("history"), fault);
        }
    }

    @Test void validatesIdentitySeparationAndTransactionBeforeConsultingSources() {
        var f = new Fixture();
        var samePerson = new Performer(T, id(25), PERSON, id(26));
        denied(ACCESS_DENIED, () -> f.authority.prepare(f.connection, B, samePerson, f.proposal, Action.APPROVE, 0, id(90)));
        denied(ACCESS_DENIED, () -> f.prepare(Action.ACTIVATE, 0));
        assertThrows(SQLException.class, () -> f.authority.prepare(null, B, ACTOR, f.proposal, Action.APPROVE, 0, id(90)));
        assertTrue(f.calls.isEmpty());
    }

    @Test void noVersionDisclosureWithoutExactCurrentHistoryVisibility() throws SQLException {
        var f = new Fixture();
        var existing = f.prepare(Action.APPROVE, 0).entry();
        f.history = List.of(existing);
        for (var fault : List.of("hidden", "proof-version", "proof-expired", "proof-other-action")) {
            f.fault = fault; f.calls.clear();
            denied(ACCESS_DENIED, () -> f.prepare(Action.REJECT, 1));
            assertEquals(List.of("membership", "decision", "history", "visibility"), f.calls);
        }
        f.fault = "";
        denied(VERSION_CONFLICT, () -> f.prepare(Action.REJECT, 0));
        denied(VERSION_CONFLICT, () -> f.prepare(Action.REJECT, 1));
        f.history = List.of(new Transition(T, id(99), existing.proposalRef(), existing.proposalVersion(), existing.id(), 1,
                Action.APPROVE, ACTOR.person(), 42, null, NOW));
        denied(ACCESS_DENIED, () -> f.prepare(Action.REJECT, 1));
    }

    @Test void historicalBeneficiaryAndReleaseCanOnlySupportRevokeOrRejection() throws SQLException {
        var f = new Fixture(); f.fault = "historical";
        denied(ACCESS_DENIED, () -> f.prepare(Action.APPROVE, 0));
        assertEquals(Action.REJECT, f.prepare(Action.REJECT, 0).entry().action());
        f.proposal = proposal(Operation.REVOKE);
        assertEquals(Action.APPROVE, f.prepare(Action.APPROVE, 0).entry().action());
    }

    private static final class Fixture implements LockedGrantReviewAuthority.Source {
        final List<String> calls = new ArrayList<>();
        final Connection connection = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(), new Class<?>[]{Connection.class},
                (ignored, m, args) -> switch (m.getName()) {
                    case "getAutoCommit" -> false;
                    case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                    default -> throw new AssertionError(m.getName());
                });
        Proposal proposal = proposal(Operation.ISSUE);
        String fault = "";
        List<Transition> history = List.of();
        final LockedGrantReviewAuthority authority = new LockedGrantReviewAuthority((c, b, a, terms) -> {
            assertSame(connection, c); calls.add("membership");
            return new Membership(b, a, fault.equals("company") ? id(77) : COMPANY, terms,
                    fault.equals("historical") ? BeneficiaryState.HISTORICAL : BeneficiaryState.CURRENT);
        }, this);

        Plan prepare(Action a, long version) throws SQLException { return authority.prepare(connection, B, ACTOR, proposal, a, version, id(90)); }

        @Override public Snapshot read(Connection c, Key k) {
            assertSame(connection, c); calls.add("decision");
            if (fault.equals("missing")) return null;
            var target = new RoleRelease(T, fault.equals("wrong-target") ? new Version(id(73), 5) : TARGET_VERSION,
                    "R04", fault.equals("historical") ? Publication.HISTORICAL_PUBLISHED : Publication.CURRENT_PUBLISHED);
            var reviewer = new RoleRelease(T, REVIEWER_VERSION, fault.equals("role") ? "R04" : "R11",
                    fault.equals("draft") ? Publication.UNVERIFIED : fault.equals("review-release")
                            ? Publication.HISTORICAL_PUBLISHED : Publication.CURRENT_PUBLISHED);
            var action = new PublishedAction(fault.equals("action-release") ? TARGET_VERSION : REVIEWER_VERSION, ACTION_VERSION,
                    fault.equals("wrong-action") ? Action.REJECT : k.action());
            var other = new Key(k.boundary(), k.actor(), k.proposal(), k.action() == Action.APPROVE ? Action.REJECT : Action.APPROVE);
            var delegation = new Delegation(fault.equals("delegation-actor") ? other : k, Scope.COMPANY_S2, DELEGATION_VERSION,
                    TARGET_VERSION, fault.equals("delegation-release") ? TARGET_VERSION : ACTION_VERSION, id(55),
                    fault.equals("self") ? ACTOR.person() : id(56),
                    fault.equals("expired") ? new Window(NOW.minusSeconds(2), NOW) : VALID,
                    fault.equals("ceiling") ? new Window(NOW, NOW.plusSeconds(1)) : VALID, DelegationState.INDEPENDENT_EFFECTIVE);
            return new Snapshot(fault.equals("unbound") ? other : k, 42, fault.equals("deny") ? Denials.MATCH
                    : fault.equals("incomplete") ? Denials.INCOMPLETE : Denials.COMPLETE_CLEAR, target, reviewer, action, delegation);
        }
        @Override public List<Transition> history(Connection c, Key k) {
            assertSame(connection, c); calls.add("history"); return history;
        }
        @Override public LockedGrantReviewAuthority.VisibilityProof visibility(Connection c, HistoryKey k) {
            assertSame(connection, c); calls.add("visibility"); assertEquals(history, k.exactHistory());
            var review = k.review();
            var wrong = new HistoryKey(new Key(review.boundary(), review.actor(), review.proposal(), Action.APPROVE), k.exactHistory());
            return new LockedGrantReviewAuthority.VisibilityProof(fault.equals("proof-other-action") ? wrong : k,
                    fault.equals("proof-version") ? null : ACTION_VERSION,
                    fault.equals("proof-expired") ? new Window(NOW.minusSeconds(2), NOW) : VALID,
                    fault.equals("hidden") ? LockedGrantReviewAuthority.Visibility.DENIED_OR_MISSING : LockedGrantReviewAuthority.Visibility.ALLOWED);
        }
    }
    private static Proposal proposal(Operation operation) {
        return new Proposal(new Request(T, id(62), id(63), APPOINTMENT, PERSON, operation, id(64),
                operation == Operation.ISSUE ? null : 0L, id(65), 1, NOW.minusSeconds(1)), TERMS);
    }
    private static UUID id(long v) { return new UUID(0, v); }
    private static void denied(ErrorCode code, Executable call) { assertEquals(code, assertThrows(Failure.class, call).code()); }
}
