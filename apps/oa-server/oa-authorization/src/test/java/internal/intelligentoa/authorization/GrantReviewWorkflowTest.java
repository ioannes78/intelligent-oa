package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class GrantReviewWorkflowTest {
    private static final UUID TENANT = id(1), REQUESTER = id(2), REQUEST = id(3), BENEFICIARY = id(4), GRANT = id(5), PROPOSAL = id(6);
    private static final UUID APPROVAL = id(7), EXECUTION = id(8);
    private static final Instant BASE = Instant.parse("2026-01-01T00:00:00Z"), LATER = BASE.plusSeconds(1);
    private static final Request ISSUE = request(Operation.ISSUE, null);
    private static final Request REVOKE = request(Operation.REVOKE, 3L);
    private static final Performer APPROVER = actor(id(10)), EXECUTOR = actor(id(11));

    @Test void approveAndIssueAreDistinctPlansWithExactApprovalAndRevision() {
        var approved = decision(ISSUE, Action.APPROVE);
        var observed = new GrantObservation(TENANT, GRANT, null, GrantState.ABSENT);
        var execution = execution(ISSUE, approved, Action.ACTIVATE, observed);
        assertEquals(1, approved.sequence());
        assertNull(approved.approvalId());
        assertEquals(APPROVAL, execution.entry().approvalId());
        assertEquals(2, execution.entry().sequence());
        assertEquals(EXECUTION, execution.entry().id());
        assertEquals(ISSUE.proposalRef(), execution.entry().proposalRef());
        assertEquals(ISSUE.proposalVersion(), execution.entry().proposalVersion());
        assertEquals(42L, execution.entry().policyRevision());
        assertEquals(observed, execution.execution().grant());
    }

    @Test void independentlyApprovedRevokeRequiresLiveGrantExactVersion() {
        var approved = decision(REVOKE, Action.APPROVE);
        assertEquals(Action.REVOKE, execution(REVOKE, approved, Action.REVOKE,
                new GrantObservation(TENANT, GRANT, 3L, GrantState.ACTIVE)).entry().action());
        for (var stale : List.of(new GrantObservation(TENANT, GRANT, 4L, GrantState.ACTIVE),
                new GrantObservation(TENANT, GRANT, 3L, GrantState.INACTIVE),
                new GrantObservation(id(99), GRANT, 3L, GrantState.ACTIVE),
                new GrantObservation(TENANT, id(99), 3L, GrantState.ACTIVE))) {
            reject(Rejection.STALE, () -> execution(REVOKE, approved, Action.REVOKE, stale));
        }
    }

    @Test void rejectionCannotBeExecutedOrUndoneAndIssuesCannotOverwriteExistingGrants() {
        var existing = new GrantObservation(TENANT, GRANT, 0L, GrantState.ACTIVE);
        var rejected = decision(ISSUE, Action.REJECT);
        reject(Rejection.INVALID_TRANSITION, () -> execution(ISSUE, rejected, Action.ACTIVATE, existing));
        reject(Rejection.INVALID_TRANSITION, () -> plan(ISSUE, List.of(rejected), APPROVER,
                new Intent(REQUEST, Action.APPROVE, 1, null), cap(ISSUE, APPROVER, Action.APPROVE, "R11"), null, EXECUTION, LATER));
        reject(Rejection.STALE, () -> execution(ISSUE, decision(ISSUE, Action.APPROVE), Action.ACTIVATE, existing));
    }

    @Test void staleSequenceWrongApprovalAndWrongOperationFailClosed() {
        var approved = decision(ISSUE, Action.APPROVE);
        var obs = new GrantObservation(TENANT, GRANT, null, GrantState.ABSENT);
        var ev = evidence(ISSUE, approved, obs);
        for (var intent : List.of(new Intent(REQUEST, Action.ACTIVATE, 1, id(88)),
                new Intent(REQUEST, Action.ACTIVATE, 1, null), new Intent(REQUEST, Action.REVOKE, 1, APPROVAL))) {
            reject(Rejection.INVALID_TRANSITION, () -> plan(ISSUE, List.of(approved), EXECUTOR, intent,
                    cap(ISSUE, EXECUTOR, intent.action(), "R04"), ev, EXECUTION, LATER));
        }
        reject(Rejection.STALE, () -> plan(ISSUE, List.of(approved), EXECUTOR,
                new Intent(REQUEST, Action.ACTIVATE, 0, APPROVAL), cap(ISSUE, EXECUTOR, Action.ACTIVATE, "R04"), ev, EXECUTION, LATER));
        var completed = execution(ISSUE, approved, Action.ACTIVATE, obs);
        reject(Rejection.STALE, () -> plan(ISSUE, List.of(approved, completed.entry()), EXECUTOR,
                new Intent(REQUEST, Action.ACTIVATE, 1, APPROVAL), cap(ISSUE, EXECUTOR, Action.ACTIVATE, "R04"), ev, id(14), LATER));
    }

    @Test void differentAccountsAndAppointmentsCannotBypassNaturalPersonSeparation() {
        for (var subject : List.of(actor(REQUESTER), actor(BENEFICIARY), new Performer(id(98), id(80), id(81), id(82)))) {
            reject(Rejection.DENIED, () -> plan(ISSUE, List.of(), subject, new Intent(REQUEST, Action.APPROVE, 0, null),
                    cap(ISSUE, subject, Action.APPROVE, "R11"), null, APPROVAL, BASE));
        }
        var samePerson = new Performer(TENANT, id(79), APPROVER.person(), id(78));
        var approved = decision(ISSUE, Action.APPROVE);
        reject(Rejection.INVALID_TRANSITION, () -> plan(ISSUE, List.of(approved), samePerson,
                new Intent(REQUEST, Action.ACTIVATE, 1, APPROVAL), cap(ISSUE, samePerson, Action.ACTIVATE, "R04"),
                evidence(ISSUE, approved, new GrantObservation(TENANT, GRANT, null, GrantState.ABSENT)), EXECUTION, LATER));
    }

    @Test void roleLabelsDoNotSupplyPositiveAuthorityAndDecisionDenialWins() {
        var wrongRole = cap(ISSUE, APPROVER, Action.APPROVE, "R04");
        var denied = new Capability(ISSUE, APPROVER, Action.APPROVE, "R11", 42L, true, true, true, true);
        var missingDelegation = new Capability(ISSUE, APPROVER, Action.APPROVE, "R03", 42L, true, true, false, false);
        var wrongAction = cap(ISSUE, APPROVER, Action.REJECT, "R11");
        var incomplete = new Capability(ISSUE, APPROVER, Action.APPROVE, "R03", 42L, true, false, true, false);
        var noncurrent = new Capability(ISSUE, APPROVER, Action.APPROVE, "R11", 42L, false, true, true, false);
        for (var cap : Arrays.asList(null, wrongRole, denied, missingDelegation, wrongAction, incomplete, noncurrent)) {
            reject(Rejection.DENIED, () -> plan(ISSUE, List.of(), APPROVER, new Intent(REQUEST, Action.APPROVE, 0, null),
                    cap, null, APPROVAL, BASE));
        }
        var approved = decision(ISSUE, Action.APPROVE);
        reject(Rejection.DENIED, () -> plan(ISSUE, List.of(approved), EXECUTOR,
                new Intent(REQUEST, Action.ACTIVATE, 1, APPROVAL), cap(ISSUE, EXECUTOR, Action.ACTIVATE, "R11"),
                evidence(ISSUE, approved, new GrantObservation(TENANT, GRANT, null, GrantState.ABSENT)), EXECUTION, LATER));
    }

    @Test void executionMustRecheckEffectiveApprovalBeneficiaryAndProposalTogether() {
        var approved = decision(ISSUE, Action.APPROVE);
        var grant = new GrantObservation(TENANT, GRANT, null, GrantState.ABSENT);
        for (var ev : Arrays.asList(null, new ExecutionEvidence(ISSUE, approved, true, false, true, true, grant),
                new ExecutionEvidence(ISSUE, approved, true, true, false, true, grant),
                new ExecutionEvidence(ISSUE, approved, true, true, true, false, grant),
                new ExecutionEvidence(ISSUE, approved, false, true, true, true, grant), evidence(REVOKE, approved, grant))) {
            reject(Rejection.DENIED, () -> plan(ISSUE, List.of(approved), EXECUTOR,
                    new Intent(REQUEST, Action.ACTIVATE, 1, APPROVAL), cap(ISSUE, EXECUTOR, Action.ACTIVATE, "R04"), ev, EXECUTION, LATER));
        }
    }

    @Test void malformedHistoryProposalOrPrecisionDoesNotCreateJournalFacts() {
        var good = decision(ISSUE, Action.APPROVE);
        var wrongProposal = new Transition(TENANT, REQUEST, PROPOSAL, good.proposalVersion() + 1, APPROVAL, 1,
                Action.APPROVE, APPROVER.person(), 42L, null, BASE);
        var approvalIntent = new Intent(REQUEST, Action.APPROVE, 0, null);
        var auth = cap(ISSUE, APPROVER, Action.APPROVE, "R11");
        reject(Rejection.INVALID, () -> plan(ISSUE, List.of(wrongProposal), APPROVER, approvalIntent, auth, null, EXECUTION, BASE));
        reject(Rejection.INVALID, () -> plan(ISSUE, List.of(), APPROVER, approvalIntent, auth, null, APPROVAL, BASE.plusNanos(1)));
        reject(Rejection.INVALID, () -> plan(request(Operation.REVOKE, null), List.of(), APPROVER, approvalIntent, auth, null, APPROVAL, BASE));
        reject(Rejection.INVALID, () -> plan(ISSUE, List.of(), APPROVER, approvalIntent, auth, null, APPROVAL, BASE.minusSeconds(1)));
    }

    @Test void deniedApproverCannotDistinguishPendingCompletedOrMalformedHistory() {
        var intent = new Intent(REQUEST, Action.APPROVE, 0, null);
        var completed = decision(ISSUE, Action.APPROVE);
        var histories = List.of(List.<Transition>of(), List.of(completed), Arrays.asList((Transition) null));
        for (var history : histories) {
            reject(Rejection.DENIED, () -> plan(ISSUE, history, APPROVER, intent, null, null, id(90), LATER));
            var requester = actor(REQUESTER);
            reject(Rejection.DENIED, () -> plan(ISSUE, history, requester, intent,
                    cap(ISSUE, requester, Action.APPROVE, "R11"), null, id(90), LATER));
        }
        reject(Rejection.STALE, () -> plan(ISSUE, List.of(completed), APPROVER, intent,
                cap(ISSUE, APPROVER, Action.APPROVE, "R11"), null, id(90), LATER));
    }

    @Test void nilIdentifiersAndNonPortableTimesAreRejected() {
        var intent = new Intent(REQUEST, Action.APPROVE, 0, null);
        var capability = cap(ISSUE, APPROVER, Action.APPROVE, "R11");
        reject(Rejection.INVALID, () -> plan(ISSUE, List.of(), APPROVER, intent, capability, null, id(0), BASE));
        reject(Rejection.INVALID, () -> plan(ISSUE, List.of(), APPROVER, intent, capability, null, id(90),
                Instant.parse("+10000-01-01T00:00:00Z")));
        var malformed = new Transition(TENANT, REQUEST, PROPOSAL, ISSUE.proposalVersion(), id(0), 1,
                Action.APPROVE, APPROVER.person(), 42L, null, BASE);
        reject(Rejection.INVALID, () -> plan(ISSUE, List.of(malformed), APPROVER, intent, capability, null, id(90), LATER));
    }

    private static Transition decision(Request request, Action action) {
        return plan(request, List.of(), APPROVER, new Intent(request.id(), action, 0, null),
                cap(request, APPROVER, action, "R11"), null, APPROVAL, BASE).entry();
    }
    private static Plan execution(Request request, Transition approval, Action action, GrantObservation grant) {
        return plan(request, List.of(approval), EXECUTOR, new Intent(request.id(), action, 1, APPROVAL),
                cap(request, EXECUTOR, action, "R04"), evidence(request, approval, grant), EXECUTION, LATER);
    }
    private static ExecutionEvidence evidence(Request request, Transition approval, GrantObservation grant) {
        return new ExecutionEvidence(request, approval, true, true, request.operation() == Operation.ISSUE, true, grant);
    }
    private static Capability cap(Request request, Performer performer, Action action, String role) {
        return new Capability(request, performer, action, role, 42L, true, true, true, false);
    }
    private static Request request(Operation op, Long version) {
        return new Request(TENANT, REQUEST, REQUESTER, id(21), BENEFICIARY, op, GRANT, version, PROPOSAL, 1L, BASE);
    }
    private static Performer actor(UUID person) { return new Performer(TENANT, id(20), person, id(22)); }
    private static UUID id(long n) { return new UUID(0, n); }
    private static void reject(Rejection reason, Runnable attempt) {
        assertEquals(reason, assertThrows(Rejected.class, attempt::run).reason());
    }
}
