package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;

import internal.intelligentoa.authorization.GrantAppointmentReader.BeneficiaryState;
import internal.intelligentoa.authorization.GrantExecution.Boundary;
import internal.intelligentoa.authorization.GrantExecution.Proposal;
import internal.intelligentoa.authorization.LockedGrantAuthority.Denials;
import internal.intelligentoa.authorization.LockedGrantAuthority.MembershipSource;
import internal.intelligentoa.authorization.LockedGrantAuthority.Publication;
import internal.intelligentoa.authorization.LockedGrantAuthority.PublishedAction;
import internal.intelligentoa.authorization.LockedGrantAuthority.RoleRelease;
import internal.intelligentoa.authorization.LockedGrantAuthority.Scope;
import internal.intelligentoa.authorization.LockedGrantAuthority.Version;
import internal.intelligentoa.authorization.LockedGrantAuthority.Window;
import internal.intelligentoa.common.ApiProtocol.Failure;
import java.time.Instant;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/** Unregistered S2 candidate: prepare a pending decision, never append, approve a delegation, or issue a grant. */
final class LockedGrantReviewAuthority {
    private static final Pattern PURPOSE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}");
    private static final Instant MIN = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant MAX = Instant.parse("9999-12-31T23:59:59.999999Z");
    private final MembershipSource membership;
    private final Source source;

    LockedGrantReviewAuthority(MembershipSource membership, Source source) {
        this.membership = Objects.requireNonNull(membership);
        this.source = Objects.requireNonNull(source);
    }

    /** Caller owns the same bound transaction, write fence, tenant row and verified human session lock.
     * This candidate produces a plan only. A future writer still requires a protected reason, idempotency,
     * critical audit and a durable transaction. It must not hand this plan across transactions. */
    Plan prepare(Connection c, Boundary boundary, Performer actor, Proposal proposal, Action action,
                 long expectedSequence, UUID entryId) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Grant review requires the bound transaction");
        }
        if (!bound(boundary, actor, proposal, action) || !id(entryId)) throw denied();
        var terms = proposal.terms();
        var request = proposal.request();
        var member = membership.read(c, boundary, actor, terms);
        if (member == null || !boundary.equals(member.boundary()) || !actor.equals(member.actor())
                || !terms.equals(member.terms()) || !terms.company().equals(member.actorCompany())
                || member.beneficiary() == null || action == Action.APPROVE && request.operation() == Operation.ISSUE
                    && (member.beneficiary() != BeneficiaryState.CURRENT || !boundary.now().isBefore(terms.validTo()))) {
            throw denied();
        }
        var key = new Key(boundary, actor, proposal, action);
        var evidence = source.read(c, key);
        if (evidence == null || !key.equals(evidence.key()) || evidence.policyRevision() < 0
                || evidence.denials() != Denials.COMPLETE_CLEAR || !eligible(key, evidence)) throw denied();

        // Do not examine the journal before exact authority. An action permit alone is not read visibility.
        var history = source.history(c, key);
        if (history == null) throw denied();
        if (history.size() > 2 || history.stream().anyMatch(Objects::isNull)) throw denied();
        history = List.copyOf(history);
        if (!history.isEmpty()) {
            var lookup = new HistoryKey(key, history);
            var proof = source.visibility(c, lookup);
            if (proof == null || !lookup.equals(proof.key()) || !version(proof.version())
                    || proof.state() != Visibility.ALLOWED || !window(proof.window())
                    || !proof.window().contains(boundary.now())) throw denied();
        }
        var cap = new Capability(request, actor, action, evidence.reviewer().template(), evidence.policyRevision(),
                true, true, true, false);
        try {
            var pending = plan(request, history, actor, new Intent(request.id(), action, 0, null), cap, null, entryId, boundary.now());
            if (expectedSequence != 0) throw new Failure(VERSION_CONFLICT);
            return pending;
        } catch (Rejected ex) {
            if (ex.reason() == Rejection.STALE) throw new Failure(VERSION_CONFLICT);
            throw denied();
        }
    }

    private static boolean eligible(Key k, Snapshot e) {
        var t = k.proposal().terms(); var d = e.delegation(); var now = k.boundary().now();
        var reviewer = e.reviewer(); var target = e.target(); var action = e.action();
        return release(t.tenant(), reviewer) && reviewer.publication() == Publication.CURRENT_PUBLISHED
                && ("R11".equals(reviewer.template()) || "R02".equals(reviewer.template()) || "R03".equals(reviewer.template()))
                && action != null && reviewer.version().equals(action.role()) && version(action.version()) && k.action() == action.action()
                && release(t.tenant(), target) && t.publishedRoleRelease().equals(target.version().id())
                && (target.publication() == Publication.CURRENT_PUBLISHED || target.publication() == Publication.HISTORICAL_PUBLISHED
                        && (k.proposal().request().operation() == Operation.REVOKE || k.action() == Action.REJECT))
                && d != null && k.equals(d.key()) && d.scope() == Scope.COMPANY_S2 && version(d.version())
                && target.version().equals(d.targetRelease()) && action.version().equals(d.actionRelease())
                && id(d.approvalRef()) && id(d.approverPerson()) && !k.actor().person().equals(d.approverPerson())
                && d.state() == DelegationState.INDEPENDENT_EFFECTIVE && window(d.window()) && d.window().contains(now)
                && (k.action() != Action.APPROVE || k.proposal().request().operation() != Operation.ISSUE
                        || window(d.issueLimit()) && d.issueLimit().covers(t.validFrom(), t.validTo()));
    }

    private static boolean bound(Boundary b, Performer a, Proposal p, Action action) {
        if (b == null || !id(b.tenant()) || b.epoch() < 0 || !time(b.now()) || a == null || !b.tenant().equals(a.tenant())
                || !id(a.account()) || !id(a.person()) || !id(a.appointment()) || p == null || p.request() == null
                || p.terms() == null || action != Action.APPROVE && action != Action.REJECT) return false;
        var r = p.request(); var t = p.terms();
        return b.tenant().equals(r.tenant()) && b.tenant().equals(t.tenant()) && id(r.id()) && id(r.grantId())
                && id(r.proposalRef()) && r.proposalVersion() >= 0 && time(r.requestedAt()) && !b.now().isBefore(r.requestedAt())
                && id(r.requesterPerson()) && !a.person().equals(r.requesterPerson()) && !a.person().equals(r.beneficiaryPerson())
                && id(t.appointment()) && id(t.person()) && id(t.company()) && id(t.publishedRoleRelease())
                && t.appointment().equals(r.beneficiaryAppointment()) && t.person().equals(r.beneficiaryPerson())
                && t.purpose() != null && PURPOSE.matcher(t.purpose()).matches() && window(new Window(t.validFrom(), t.validTo()))
                && (r.operation() == Operation.ISSUE && r.expectedGrantVersion() == null
                    || r.operation() == Operation.REVOKE && Long.valueOf(0).equals(r.expectedGrantVersion()));
    }

    private static boolean release(UUID tenant, RoleRelease r) {
        return r != null && tenant.equals(r.tenant()) && version(r.version()) && r.template() != null
                && !r.template().isBlank() && !"R20".equals(r.template());
    }
    private static boolean version(Version v) { return v != null && id(v.id()) && v.number() >= 0; }
    private static boolean window(Window w) { return w != null && time(w.from()) && time(w.to()) && w.valid(); }
    private static boolean time(Instant at) { return at != null && !at.isBefore(MIN) && !at.isAfter(MAX) && at.getNano() % 1_000 == 0; }
    private static boolean id(UUID v) { return v != null && (v.getMostSignificantBits() != 0 || v.getLeastSignificantBits() != 0); }
    private static Failure denied() { return new Failure(ACCESS_DENIED); }

    enum Visibility { ALLOWED, DENIED_OR_MISSING }
    enum DelegationState { INDEPENDENT_EFFECTIVE, UNVERIFIED }
    record Key(Boundary boundary, Performer actor, Proposal proposal, Action action) {}
    record Delegation(Key key, Scope scope, Version version, Version targetRelease, Version actionRelease,
                      UUID approvalRef, UUID approverPerson, Window window, Window issueLimit, DelegationState state) {}
    record Snapshot(Key key, long policyRevision, Denials denials, RoleRelease target, RoleRelease reviewer,
                    PublishedAction action, Delegation delegation) {}
    record HistoryKey(Key review, List<Transition> exactHistory) {}
    record VisibilityProof(HistoryKey key, Version version, Window window, Visibility state) {}
    interface Source {
        /** Exact proposal must already come from a governed upstream workflow. Verify stored versions and independent
         * delegation; COMPLETE_CLEAR means the exhaustive applicable denials were checked at this revision. */
        Snapshot read(Connection c, Key key) throws SQLException;
        /** Return only complete history for exactly this proposal, from the same locked snapshot; null if unconfirmed. */
        List<Transition> history(Connection c, Key key) throws SQLException;
        /** An independent, current permission for these exact historical records; never inferred from decision rights. */
        VisibilityProof visibility(Connection c, HistoryKey key) throws SQLException;
    }
}
