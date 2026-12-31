package internal.intelligentoa.authorization;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** PM-07/08 only: plans single immutable journal transitions, never issues authority. */
public final class GrantReviewWorkflow {
    private GrantReviewWorkflow() {}

    public enum Operation { ISSUE, REVOKE }
    public enum Action {
        APPROVE("grant.approve"), REJECT("grant.reject"), ACTIVATE("grant.activate"), REVOKE("grant.revoke");
        private final String code;
        Action(String code) { this.code = code; }
        public String code() { return code; }
        private boolean execution() { return this == ACTIVATE || this == REVOKE; }
    }
    public enum Rejection { INVALID, STALE, DENIED, INVALID_TRANSITION }
    public static final class Rejected extends RuntimeException {
        private final Rejection reason;
        private Rejected(Rejection reason) { super(reason.name()); this.reason = reason; }
        public Rejection reason() { return reason; }
    }

    /** Not a new applicant command. Comes from an authorized upstream workflow. */
    public record Request(UUID tenant, UUID id, UUID requesterPerson, UUID beneficiaryAppointment, UUID beneficiaryPerson,
                          Operation operation, UUID grantId, Long expectedGrantVersion,
                          UUID proposalRef, long proposalVersion, Instant requestedAt) {}
    public record Transition(UUID tenant, UUID requestId, UUID proposalRef, long proposalVersion,
                             UUID id, int sequence, Action action, UUID actorPerson,
                             long policyRevision, UUID approvalId, Instant at) {}
    /** All performer values are server-owned human identity derived from the current appointment. */
    public record Performer(UUID tenant, UUID account, UUID person, UUID appointment) {}
    /** expectedSequence is a compare-and-set: 0 for a new decision, 1 to execute an approval. */
    public record Intent(UUID requestId, Action action, int expectedSequence, UUID approvalId) {}
    /** Exact positive chain must be supplied by the authority that also checked all applicable denials. */
    public record Capability(Request request, Performer performer, Action action, String roleTemplate,
                             long policyRevision, boolean currentHuman, boolean completeActionAndScope,
                             boolean delegatedWithinLimit, boolean explicitlyDenied) {}
    /** For execution, a trusted reader must supply the exact historical beneficiary and locked live grant state.
     * Issuance also requires a currently eligible beneficiary; an inactive beneficiary must not prevent revocation.
     */
    public record ExecutionEvidence(Request request, Transition approval, boolean approvalStillEffective,
                                    boolean sameBeneficiary, boolean beneficiaryEligibleForIssue,
                                    boolean completeProposal, GrantObservation grant) {}
    public record GrantObservation(UUID tenant, UUID grantId, Long version, GrantState state) {}
    public enum GrantState { ABSENT, ACTIVE, INACTIVE }
    public static final class Plan {
        private final Request request;
        private final Transition entry;
        private final ExecutionEvidence execution;

        private Plan(Request request, Transition entry, ExecutionEvidence execution) {
            this.request = request; this.entry = entry; this.execution = execution;
        }
        public Request request() { return request; }
        public Transition entry() { return entry; }
        public ExecutionEvidence execution() { return execution; }
    }

    /** No mutation. A future transaction may persist an execution plan ONLY alongside the live grant CAS,
     * epoch invalidation, critical audit and Outbox. The proposal, persons, current policy, and evidence must
     * first be loaded by trusted server-side adapters under the same tenant fence, using database time.
     */
    public static Plan plan(Request request, List<Transition> history, Performer performer, Intent intent,
                            Capability capability, ExecutionEvidence evidence, UUID transitionId, Instant now) {
        if (!valid(request) || history == null || history.size() > 2 || !valid(performer) || intent == null
                || !request.id().equals(intent.requestId()) || intent.action() == null || !id(transitionId)
                || !exact(now) || now.isBefore(request.requestedAt())) throw reject(Rejection.INVALID);
        Action action = intent.action();
        if (!request.tenant().equals(performer.tenant()) || request.requesterPerson().equals(performer.person())
                || request.beneficiaryPerson().equals(performer.person()) || !allowed(request, performer, action, capability)) {
            throw reject(Rejection.DENIED);
        }
        // A denied action must not reveal whether this request has a pending or completed transition.
        verifyHistory(request, history);
        if (intent.expectedSequence() != history.size()) throw reject(Rejection.STALE);
        Transition entry;
        if (!action.execution()) {
            if (!history.isEmpty() || intent.approvalId() != null || evidence != null) throw reject(Rejection.INVALID_TRANSITION);
            entry = entry(request, transitionId, 1, action, performer, capability, null, now);
        } else {
            if (history.size() != 1 || !matches(request.operation(), action)) throw reject(Rejection.INVALID_TRANSITION);
            var approval = history.getFirst();
            if (approval.action() != Action.APPROVE || !approval.id().equals(intent.approvalId())
                    || approval.id().equals(transitionId) || approval.actorPerson().equals(performer.person())
                    || now.isBefore(approval.at())) throw reject(Rejection.INVALID_TRANSITION);
            if (!executable(request, approval, evidence)) throw reject(Rejection.DENIED);
            if (!matches(request, evidence.grant())) throw reject(Rejection.STALE);
            entry = entry(request, transitionId, 2, action, performer, capability, approval.id(), now);
        }
        return new Plan(request, entry, evidence);
    }

    /** Checks current action authorization and the original approval before any receipt lookup. */
    static void authorizeExecution(Request request, List<Transition> history, Performer performer, Intent intent,
                                   Capability capability, Instant now) {
        if (!valid(request) || !valid(performer) || history == null || history.isEmpty() || history.size() > 2
                || !exact(now) || intent == null || !request.id().equals(intent.requestId())
                || intent.expectedSequence() != 1 || intent.action() == null || !intent.action().execution()) {
            throw reject(Rejection.INVALID);
        }
        verifyHistory(request, history);
        var approval = history.getFirst();
        if (!request.tenant().equals(performer.tenant()) || request.requesterPerson().equals(performer.person())
                || request.beneficiaryPerson().equals(performer.person()) || approval.actorPerson().equals(performer.person())
                || !allowed(request, performer, intent.action(), capability)) throw reject(Rejection.DENIED);
        if (!matches(request.operation(), intent.action()) || approval.action() != Action.APPROVE
                || !approval.id().equals(intent.approvalId()) || now.isBefore(approval.at())) {
            throw reject(Rejection.INVALID_TRANSITION);
        }
    }

    /** Exact historical effect only; never reconstruct a grant observation to replay a mutation. */
    static Transition replay(Request request, List<Transition> history, Performer performer, Intent intent,
                             Capability capability, Instant now) {
        if (!valid(request) || !valid(performer) || history == null || history.size() != 2 || !exact(now)
                || intent == null || !request.id().equals(intent.requestId()) || intent.expectedSequence() != 1
                || intent.action() == null || !intent.action().execution()) throw reject(Rejection.INVALID);
        verifyHistory(request, history);
        var executed = history.getLast();
        if (!request.tenant().equals(performer.tenant()) || !executed.actorPerson().equals(performer.person())
                || !allowed(request, performer, intent.action(), capability)) throw reject(Rejection.DENIED);
        if (executed.action() != intent.action() || !executed.approvalId().equals(intent.approvalId())
                || now.isBefore(executed.at())) throw reject(Rejection.INVALID_TRANSITION);
        return executed;
    }

    private static boolean executable(Request request, Transition approval, ExecutionEvidence evidence) {
        return evidence != null && request.equals(evidence.request()) && approval.equals(evidence.approval())
                && evidence.approvalStillEffective() && evidence.sameBeneficiary() && evidence.completeProposal()
                && (request.operation() == Operation.REVOKE || evidence.beneficiaryEligibleForIssue());
    }

    private static boolean matches(Request request, GrantObservation observation) {
        if (observation == null || !request.tenant().equals(observation.tenant())
                || !request.grantId().equals(observation.grantId())) return false;
        return switch (request.operation()) {
            case ISSUE -> observation.state() == GrantState.ABSENT && observation.version() == null;
            case REVOKE -> observation.state() == GrantState.ACTIVE && request.expectedGrantVersion().equals(observation.version());
        };
    }

    private static boolean allowed(Request request, Performer performer, Action action, Capability cap) {
        if (cap == null || !request.equals(cap.request()) || !performer.equals(cap.performer()) || action != cap.action()
                || cap.policyRevision() < 0 || !cap.currentHuman() || !cap.completeActionAndScope()
                || !cap.delegatedWithinLimit() || cap.explicitlyDenied()) return false;
        String role = cap.roleTemplate();
        return "R02".equals(role) || "R03".equals(role) || (action.execution() ? "R04".equals(role) : "R11".equals(role));
    }

    private static void verifyHistory(Request request, List<Transition> history) {
        for (int i = 0; i < history.size(); i++) {
            var entry = history.get(i);
            if (entry == null || !request.tenant().equals(entry.tenant()) || !request.id().equals(entry.requestId())
                    || !request.proposalRef().equals(entry.proposalRef()) || request.proposalVersion() != entry.proposalVersion()
                    || !id(entry.id()) || entry.sequence() != i + 1 || entry.action() == null
                    || !id(entry.actorPerson()) || entry.policyRevision() < 0 || !exact(entry.at())
                    || entry.at().isBefore(request.requestedAt()) || entry.actorPerson().equals(request.requesterPerson())
                    || entry.actorPerson().equals(request.beneficiaryPerson())) throw reject(Rejection.INVALID);
            if (i == 0) {
                if (entry.action().execution() || entry.approvalId() != null) throw reject(Rejection.INVALID);
            } else {
                var approval = history.getFirst();
                if (approval.action() != Action.APPROVE || !approval.id().equals(entry.approvalId())
                        || approval.id().equals(entry.id()) || approval.actorPerson().equals(entry.actorPerson())
                        || entry.at().isBefore(approval.at()) || !matches(request.operation(), entry.action())) throw reject(Rejection.INVALID);
            }
        }
    }

    private static boolean matches(Operation operation, Action action) {
        return operation == Operation.ISSUE ? action == Action.ACTIVATE : action == Action.REVOKE;
    }

    private static Transition entry(Request request, UUID id, int sequence, Action action, Performer performer,
                                    Capability capability, UUID approval, Instant now) {
        return new Transition(request.tenant(), request.id(), request.proposalRef(), request.proposalVersion(), id,
                sequence, action, performer.person(), capability.policyRevision(), approval, now);
    }

    private static boolean valid(Request r) {
        return r != null && id(r.tenant()) && id(r.id()) && id(r.requesterPerson())
                && id(r.beneficiaryAppointment()) && id(r.beneficiaryPerson()) && r.operation() != null
                && id(r.grantId()) && id(r.proposalRef()) && r.proposalVersion() >= 0 && exact(r.requestedAt())
                && (r.operation() == Operation.ISSUE ? r.expectedGrantVersion() == null
                    : r.expectedGrantVersion() != null && r.expectedGrantVersion() >= 0);
    }

    private static boolean valid(Performer p) {
        return p != null && id(p.tenant()) && id(p.account()) && id(p.person()) && id(p.appointment());
    }

    private static final Instant EARLIEST = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant LATEST = Instant.parse("9999-12-31T23:59:59.999999Z");
    private static boolean exact(Instant instant) {
        return instant != null && !instant.isBefore(EARLIEST) && !instant.isAfter(LATEST) && instant.getNano() % 1_000 == 0;
    }
    private static boolean id(UUID id) { return id != null && (id.getMostSignificantBits() != 0 || id.getLeastSignificantBits() != 0); }
    private static Rejected reject(Rejection why) { return new Rejected(Objects.requireNonNull(why)); }
}
