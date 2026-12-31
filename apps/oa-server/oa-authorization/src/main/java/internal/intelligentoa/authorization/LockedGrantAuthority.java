package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantExecution.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;

import internal.intelligentoa.authorization.GrantAppointmentReader.Membership;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Same-company human S2 only. Checks a locked authority projection; never publishes, delegates, or approves. */
final class LockedGrantAuthority implements EvidenceSource {
    private final MembershipSource memberships;
    private final Source authority;

    LockedGrantAuthority(GrantAppointmentReader memberships, Source authority) {
        this(Objects.requireNonNull(memberships)::read, authority);
    }

    LockedGrantAuthority(MembershipSource memberships, Source authority) {
        this.memberships = Objects.requireNonNull(memberships);
        this.authority = Objects.requireNonNull(authority);
    }

    @Override public Decision read(Connection c, Boundary boundary, Performer actor, Proposal p, Action action,
                                   Transition approval) throws SQLException {
        if (!bound(boundary, actor, p) || !matches(p.request(), action, approval, boundary.now())) return null;
        requireTransaction(c);
        var m = memberships.read(c, boundary, actor, p.terms());
        if (m == null || !boundary.equals(m.boundary()) || !actor.equals(m.actor()) || !p.terms().equals(m.terms())
                || !p.terms().company().equals(m.actorCompany()) || m.beneficiary() == null) return null;

        var key = new DecisionKey(boundary, actor, p, action, approval);
        var snapshot = authority.read(c, key);
        if (snapshot == null || !key.equals(snapshot.key()) || snapshot.policyRevision() < 0
                || snapshot.denials() != Denials.COMPLETE_CLEAR) return null;
        var target = snapshot.target();
        var original = snapshot.approval();
        var mandate = snapshot.mandate();
        if (!targetMatches(key, target) || !approved(key, target, original) || !delegated(key, target, mandate)) return null;

        var capability = new Capability(p.request(), actor, action, mandate.executorRole().template(),
                snapshot.policyRevision(), true, true, true, false);
        return new Decision(boundary, p, approval, capability, switch (m.beneficiary()) {
            case CURRENT -> Beneficiary.CURRENT;
            case HISTORICAL -> Beneficiary.HISTORICAL;
        });
    }

    @Override public boolean canReadEffect(Connection c, Boundary boundary, Performer actor, Proposal p, Effect old) throws SQLException {
        if (!bound(boundary, actor, p) || old == null || !p.request().grantId().equals(old.grant()) || !id(old.execution())
                || (p.request().operation() == Operation.ISSUE ? old.state() != State.ACTIVE || old.version() != 0
                        : old.state() != State.REVOKED || old.version() != 1)) return false;
        requireTransaction(c);
        var key = new VisibilityKey(boundary, actor, p, old);
        var proof = authority.visibility(c, key);
        return proof != null && key.equals(proof.key()) && proof.state() == Visibility.CURRENT_ALLOWED;
    }

    private static boolean targetMatches(DecisionKey key, RoleRelease target) {
        var t = key.proposal().terms();
        return release(key.boundary().tenant(), target) && t.publishedRoleRelease().equals(target.version().id())
                && (target.publication() == Publication.CURRENT_PUBLISHED
                    || key.action() == Action.REVOKE && target.publication() == Publication.HISTORICAL_PUBLISHED);
    }

    private static boolean approved(DecisionKey key, RoleRelease target, OriginalApproval a) {
        var r = key.proposal().request();
        var t = key.approval();
        return a != null && key.proposal().equals(a.proposal()) && t.equals(a.transition())
                && target.version().equals(a.targetRelease()) && a.state() == ApprovalState.INDEPENDENT_EFFECTIVE
                && id(a.approverAppointment()) && !key.actor().appointment().equals(a.approverAppointment())
                && ("R11".equals(a.approverRole()) || "R02".equals(a.approverRole()) || "R03".equals(a.approverRole()))
                && a.window() != null && a.window().contains(t.at()) && a.window().contains(key.boundary().now())
                && !t.actorPerson().equals(key.actor().person()) && !t.actorPerson().equals(r.requesterPerson())
                && !t.actorPerson().equals(r.beneficiaryPerson());
    }

    private static boolean delegated(DecisionKey key, RoleRelease target, Mandate m) {
        var t = key.proposal().terms();
        var now = key.boundary().now();
        return m != null && key.actor().equals(m.delegate()) && key.action() == m.action()
                && t.company().equals(m.company()) && t.purpose().equals(m.purpose()) && m.scope() == Scope.COMPANY_S2
                && target.version().equals(m.targetRelease()) && versioned(m.version())
                && id(m.approvalRef()) && !key.approval().id().equals(m.approvalRef())
                && id(m.delegatorPerson()) && !key.actor().person().equals(m.delegatorPerson())
                && m.state() == MandateState.INDEPENDENT_ACTIVE && release(t.tenant(), m.executorRole())
                && m.executorRole().publication() == Publication.CURRENT_PUBLISHED
                && m.publishedAction() != null && m.executorRole().version().equals(m.publishedAction().role())
                && versioned(m.publishedAction().version()) && key.action() == m.publishedAction().action()
                && switch (m.executorRole().template()) {
                    case "R02", "R03", "R04" -> true;
                    default -> false;
                }
                && m.window() != null && m.window().contains(now)
                && (key.action() == Action.REVOKE || m.issueLimit() != null && m.issueLimit().covers(t.validFrom(), t.validTo()));
    }

    private static boolean bound(Boundary b, Performer a, Proposal p) {
        if (b == null || !id(b.tenant()) || b.epoch() < 0 || !time(b.now()) || a == null || !b.tenant().equals(a.tenant())
                || !id(a.account()) || !id(a.person()) || !id(a.appointment()) || p == null || p.request() == null || p.terms() == null) {
            return false;
        }
        var r = p.request();
        var t = p.terms();
        return b.tenant().equals(r.tenant()) && b.tenant().equals(t.tenant()) && id(r.id()) && id(r.grantId())
                && id(r.proposalRef()) && r.proposalVersion() >= 0 && time(r.requestedAt()) && !b.now().isBefore(r.requestedAt())
                && id(r.requesterPerson()) && id(t.appointment()) && id(t.person()) && id(t.company()) && id(t.publishedRoleRelease())
                && t.appointment().equals(r.beneficiaryAppointment()) && t.person().equals(r.beneficiaryPerson())
                && t.purpose() != null && !t.purpose().isBlank() && new Window(t.validFrom(), t.validTo()).valid()
                && (r.operation() == Operation.ISSUE && r.expectedGrantVersion() == null
                    || r.operation() == Operation.REVOKE && Long.valueOf(0).equals(r.expectedGrantVersion()));
    }

    private static boolean matches(Request r, Action action, Transition a, Instant now) {
        return (r.operation() == Operation.ISSUE ? action == Action.ACTIVATE : action == Action.REVOKE)
                && a != null && r.tenant().equals(a.tenant()) && r.id().equals(a.requestId()) && r.proposalRef().equals(a.proposalRef())
                && r.proposalVersion() == a.proposalVersion() && id(a.id()) && a.sequence() == 1 && a.action() == Action.APPROVE
                && id(a.actorPerson()) && a.policyRevision() >= 0 && a.approvalId() == null && time(a.at())
                && !a.at().isBefore(r.requestedAt()) && !now.isBefore(a.at());
    }

    private static boolean release(UUID tenant, RoleRelease r) {
        return r != null && tenant.equals(r.tenant()) && versioned(r.version()) && r.template() != null
                && !r.template().isBlank() && !"R20".equals(r.template());
    }
    private static boolean versioned(Version v) { return v != null && id(v.id()) && v.number() >= 0; }
    private static boolean id(UUID id) {
        return id != null && (id.getLeastSignificantBits() != 0 || id.getMostSignificantBits() != 0);
    }
    private static boolean time(Instant t) {
        return t != null && !Instant.MIN.equals(t) && !Instant.MAX.equals(t) && t.getNano() % 1_000 == 0;
    }
    private static void requireTransaction(Connection c) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Locked grant authority requires the bound transaction");
        }
    }

    enum Publication { CURRENT_PUBLISHED, HISTORICAL_PUBLISHED, UNVERIFIED }
    enum Scope { COMPANY_S2, UNSUPPORTED }
    enum Denials { COMPLETE_CLEAR, MATCH, INCOMPLETE }
    enum MandateState { INDEPENDENT_ACTIVE, INACTIVE_OR_UNVERIFIED }
    enum ApprovalState { INDEPENDENT_EFFECTIVE, INVALID_OR_UNVERIFIED }
    enum Visibility { CURRENT_ALLOWED, DENIED_OR_UNVERIFIED }

    record Version(UUID id, long number) {}
    record Window(Instant from, Instant to) {
        boolean valid() { return time(from) && time(to) && from.isBefore(to); }
        boolean contains(Instant at) { return valid() && !at.isBefore(from) && at.isBefore(to); }
        boolean covers(Instant start, Instant end) { return valid() && !start.isBefore(from) && !end.isAfter(to); }
    }
    record RoleRelease(UUID tenant, Version version, String template, Publication publication) {}
    record PublishedAction(Version role, Version version, Action action) {}
    record Mandate(Version version, Performer delegate, RoleRelease executorRole, PublishedAction publishedAction, Action action,
                   Scope scope, UUID company, String purpose, Version targetRelease, UUID approvalRef,
                   UUID delegatorPerson, Window window, Window issueLimit, MandateState state) {}
    record OriginalApproval(Proposal proposal, Transition transition, Version targetRelease, UUID approverAppointment,
                            String approverRole, Window window, ApprovalState state) {}
    record DecisionKey(Boundary boundary, Performer actor, Proposal proposal, Action action, Transition approval) {}
    record Snapshot(DecisionKey key, long policyRevision, Denials denials, RoleRelease target, Mandate mandate,
                    OriginalApproval approval) {}
    record VisibilityKey(Boundary boundary, Performer actor, Proposal proposal, Effect effect) {}
    record VisibilityProof(VisibilityKey key, Visibility state) {}

    @FunctionalInterface interface MembershipSource {
        Membership read(Connection c, Boundary boundary, Performer actor, Terms terms) throws SQLException;
    }

    interface Source {
        /** Read only from governed, tenant-bound facts on the borrowed connection under the same fence. The
         * publisher/approval/delegation writers must participate in that fence or take compatible row locks.
         * Do not copy requested bindings into the projection without matching the stored facts. COMPLETE_CLEAR
         * requires exhaustive applicable denials at the observed policy revision, including inherited restrictions;
         * unsupported or partial evaluation must be INCOMPLETE. INDEPENDENT_ACTIVE requires a single tenant-local,
         * current human assignment chain joining the exact executor role release, action version and separately
         * approved mandate/ceiling, with no self-delegation. INDEPENDENT_EFFECTIVE requires verification of the
         * exact PM-07 decision and the approver's independent authority at that decision's policy revision,
         * and current lifecycle checks. The journal, role labels and a proposal UUID alone prove none of these. */
        Snapshot read(Connection c, DecisionKey key) throws SQLException;

        /** Separate, current permission to see this exact effect; never infer it from permission to execute. */
        VisibilityProof visibility(Connection c, VisibilityKey key) throws SQLException;
    }
}
