package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/** PM-08 TX-01 candidate. Not registered as an entrypoint and has no default authority or sinks. */
final class GrantExecution {
    private static final Pattern PURPOSE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}");
    private final TenantTransactions transactions;
    private final Store store;
    private final HumanSessionSource sessions;
    private final EvidenceSource authority;
    private final ReasonSource reasons;
    private final Receipts receipts;
    private final CriticalAudit audit;
    private final Outbox outbox;

    GrantExecution(TenantTransactions transactions, Store store, HumanSessionSource sessions, EvidenceSource authority,
                   ReasonSource reasons, Receipts receipts, CriticalAudit audit, Outbox outbox) {
        this.transactions = Objects.requireNonNull(transactions);
        this.store = Objects.requireNonNull(store);
        this.sessions = Objects.requireNonNull(sessions);
        this.authority = Objects.requireNonNull(authority);
        this.reasons = Objects.requireNonNull(reasons);
        this.receipts = Objects.requireNonNull(receipts);
        this.audit = Objects.requireNonNull(audit);
        this.outbox = Objects.requireNonNull(outbox);
    }

    /** Session, reason reference and trace come from trusted server adapters, never raw caller claims. */
    Effect execute(AuthenticatedSession session, Command command, String key, UUID traceId) throws SQLException {
        if (session == null || !id(session.key())) throw new Failure(CONTEXT_INVALID);
        if (!valid(command) || !id(traceId)) throw new Failure(INVALID_REQUEST);
        ApiProtocol.idempotencyKey(key);
        UUID tenant = sessions.tenantFor(session);
        if (!id(tenant)) throw new Failure(CONTEXT_INVALID);
        return transactions.run(tenant, c -> {
            Boundary locked = store.lock(c, tenant);
            if (locked == null || !tenant.equals(locked.tenant()) || !exact(locked.now()) || locked.epoch() < 0) {
                throw unavailable();
            }
            var actor = sessions.current(c, session, locked);
            if (actor == null || !tenant.equals(actor.tenant()) || !id(actor.account())
                    || !id(actor.person()) || !id(actor.appointment())) throw new Failure(CONTEXT_INVALID);
            var request = store.request(c, tenant, command.request());
            if (request == null || !tenant.equals(request.tenant()) || !command.request().equals(request.id())) {
                throw new Failure(ACCESS_DENIED);
            }
            var proposal = store.proposal(c, request);
            if (proposal == null || !request.equals(proposal.request()) || !matches(request, proposal.terms())) {
                throw new Failure(ACCESS_DENIED);
            }
            var history = store.history(c, request);
            if (history == null || history.isEmpty() || history.size() > 2) throw new Failure(ACCESS_DENIED);
            var approval = history.getFirst();
            var decision = authority.read(c, locked, actor, proposal, command.action(), approval);
            if (decision == null || !locked.equals(decision.boundary()) || !proposal.equals(decision.proposal())
                    || approval == null || !approval.equals(decision.approval()) || decision.beneficiary() == null) {
                throw new Failure(ACCESS_DENIED);
            }
            var cap = decision.capability();
            var intent = new Intent(command.request(), command.action(), 1, command.approval());
            authorizeExecution(request, history, actor, intent, cap, locked.now());
            boolean eligible = decision.beneficiary() == Beneficiary.CURRENT;
            if (history.size() == 1 && request.operation() == Operation.ISSUE && !eligible) {
                throw new Failure(ACCESS_DENIED);
            }
            // An approval reference is not evidence for any other target supplied by the caller.
            if (!command.grant().equals(request.grantId())) throw new Failure(ACCESS_DENIED);
            // Before disclosing a stale version on a completed request, require independently readable history.
            Transition execution = history.size() == 2 ? replay(request, history, actor, intent, cap, locked.now()) : null;
            Effect expectedEffect = execution == null ? null : effect(request, execution);
            if (expectedEffect != null && !authority.canReadEffect(c, locked, actor, proposal, expectedEffect)) {
                throw new Failure(ACCESS_DENIED);
            }
            if (!Objects.equals(command.expectedVersion(), request.expectedGrantVersion())
                    || execution == null && request.operation() == Operation.ISSUE && !locked.now().isBefore(proposal.terms().validTo())) {
                throw new Failure(VERSION_CONFLICT);
            }
            var reason = reasons.read(c, actor, command.reasonRef(), locked.now());
            if (reason == null || !actor.equals(reason.actor()) || !proposal.equals(reason.proposal())
                    || !command.equals(reason.command()) || !exact(reason.acceptedAt()) || !exact(reason.validUntil())
                    || reason.acceptedAt().isAfter(locked.now()) || !reason.acceptedAt().isBefore(reason.validUntil())) {
                throw new Failure(ACCESS_DENIED);
            }

            Instant reasonAt = execution == null ? locked.now() : execution.at();
            if (reason.acceptedAt().isAfter(reasonAt) || !reasonAt.isBefore(reason.validUntil())) throw new Failure(ACCESS_DENIED);

            // No receipt lookup before current authority, original approval, reason and (for a replay) visibility.
            var receiptKey = new ReceiptKey(actor.tenant(), actor.account(), actor.appointment(), key);
            var previous = receipts.read(c, receiptKey);
            if (previous != null) {
                if (!command.equals(previous.command())) throw new Failure(IDEMPOTENCY_CONFLICT);
                if (expectedEffect == null || !expectedEffect.equals(previous.effect())) throw unavailable();
                return expectedEffect;
            }
            if (execution != null) throw new Failure(VERSION_CONFLICT);
            var live = store.grant(c, request.tenant(), request.grantId());
            var observation = observe(request, proposal, live);
            var proof = new ExecutionEvidence(request, approval, true, true, eligible, true, observation);
            var plan = plan(request, history, actor, intent, cap, proof, UUID.randomUUID(), locked.now());
            if (locked.epoch() == Long.MAX_VALUE) throw unavailable();
            var change = new Change(actor, proposal, approval, plan.entry(), live, effect(request, plan.entry()),
                    locked.epoch(), locked.epoch() + 1);

            // The marker precedes the grant CAS so the grant row can FK to it. Nothing can commit in isolation.
            requireOne(store.appendExecution(c, plan));
            requireOne(store.compareAndSet(c, change));
            requireOne(store.advanceEpoch(c, change));
            requireOne(audit.append(c, change, traceId));
            requireOne(outbox.enqueue(c, change));
            requireOne(receipts.save(c, receiptKey, new Receipt(command, change.effect())));
            return change.effect();
        });
    }

    private static GrantObservation observe(Request r, Proposal p, Head live) throws SQLException {
        if (live == null) return new GrantObservation(r.tenant(), r.grantId(), null, GrantState.ABSENT);
        if (!r.grantId().equals(live.id()) || live.state() == null || live.version() != (live.state() == State.ACTIVE ? 0 : 1)
                || !id(live.issueRequest()) || !id(live.issueTransition()) || !matches(r, live.terms())) throw unavailable();
        if (r.operation() == Operation.REVOKE && !p.terms().equals(live.terms())) throw new Failure(ACCESS_DENIED);
        return new GrantObservation(r.tenant(), r.grantId(), live.version(),
                live.state() == State.ACTIVE ? GrantState.ACTIVE : GrantState.INACTIVE);
    }

    private static Effect effect(Request request, Transition execution) throws SQLException {
        if (request.operation() == Operation.ISSUE) return new Effect(request.grantId(), 0, State.ACTIVE, execution.id());
        if (!Long.valueOf(0).equals(request.expectedGrantVersion())) throw unavailable();
        return new Effect(request.grantId(), 1, State.REVOKED, execution.id());
    }

    private static boolean matches(Request r, Terms t) {
        return t != null && r.tenant().equals(t.tenant()) && id(t.appointment()) && id(t.person())
                && t.appointment().equals(r.beneficiaryAppointment()) && t.person().equals(r.beneficiaryPerson())
                && id(t.company()) && id(t.publishedRoleRelease())
                && t.purpose() != null && PURPOSE.matcher(t.purpose()).matches()
                && exact(t.validFrom()) && exact(t.validTo()) && t.validFrom().isBefore(t.validTo());
    }
    private static boolean valid(Command c) {
        return c != null && id(c.request()) && id(c.grant()) && id(c.approval()) && id(c.reasonRef())
                && (c.action() == Action.ACTIVATE && c.expectedVersion() == null
                    || c.action() == Action.REVOKE && c.expectedVersion() != null && c.expectedVersion() >= 0);
    }
    private static boolean exact(Instant v) {
        return v != null && !v.equals(Instant.MIN) && !v.equals(Instant.MAX) && v.getNano() % 1_000 == 0;
    }
    private static boolean id(UUID v) { return v != null && (v.getMostSignificantBits() != 0 || v.getLeastSignificantBits() != 0); }
    private static void requireOne(int n) throws SQLException { if (n != 1) throw unavailable(); }
    private static SQLException unavailable() { return new SQLException("Grant execution transaction not confirmed"); }

    enum State { ACTIVE, REVOKED }
    record Command(UUID request, UUID grant, Action action, UUID approval, Long expectedVersion, UUID reasonRef) {}
    record Boundary(UUID tenant, Instant now, long epoch) {}
    /** This slice only models same-company human S2 with exact purpose, never PM-01 S0 or cross-company shares. */
    record Terms(UUID tenant, UUID company, UUID appointment, UUID person, UUID publishedRoleRelease,
                 String purpose, Instant validFrom, Instant validTo) {}
    record Proposal(Request request, Terms terms) {}
    enum Beneficiary { CURRENT, HISTORICAL }
    /** Issued only once current policy, immutable terms and original approval have all been verified. */
    record Decision(Boundary boundary, Proposal proposal, Transition approval, Capability capability, Beneficiary beneficiary) {}
    record Head(UUID id, long version, State state, UUID issueRequest, UUID issueTransition, Terms terms) {}
    record Effect(UUID grant, long version, State state, UUID execution) {}
    record Change(Performer actor, Proposal proposal, Transition approval, Transition execution, Head before,
                  Effect effect, long previousEpoch, long nextEpoch) {}
    record ReceiptKey(UUID tenant, UUID account, UUID appointment, String key) {}
    record Receipt(Command command, Effect effect) {}
    /** Only immutable metadata for a verified, protected reason; never the reason text. */
    record ReasonBinding(Performer actor, Proposal proposal, Command command, Instant acceptedAt, Instant validUntil) {}

    /** All participants borrow one bound connection: no commits, external writes, or independent connections. */
    interface Store {
        Boundary lock(Connection c, UUID tenant) throws SQLException;
        Request request(Connection c, UUID tenant, UUID request) throws SQLException;
        Proposal proposal(Connection c, Request request) throws SQLException;
        List<Transition> history(Connection c, Request request) throws SQLException;
        Head grant(Connection c, UUID tenant, UUID grant) throws SQLException;
        int appendExecution(Connection c, Plan plan) throws SQLException;
        int compareAndSet(Connection c, Change change) throws SQLException;
        int advanceEpoch(Connection c, Change change) throws SQLException;
    }
    interface HumanSessionSource {
        UUID tenantFor(AuthenticatedSession session);
        // Lock order: tenant fence, tenant row, then shared session lock. Validate current account, epochs and appointment.
        Performer current(Connection c, AuthenticatedSession session, Boundary locked) throws SQLException;
    }
    interface EvidenceSource {
        // Verify current policy, immutable terms and original approval before any receipt lookup.
        Decision read(Connection c, Boundary boundary, Performer actor, Proposal proposal, Action action,
                      Transition approval) throws SQLException;
        boolean canReadEffect(Connection c, Boundary boundary, Performer actor, Proposal proposal, Effect old) throws SQLException;
    }
    /** Separate trusted resolver. Recheck actor/current access and return immutable reference metadata only. */
    interface ReasonSource {
        ReasonBinding read(Connection c, Performer actor, UUID reference, Instant now) throws SQLException;
    }
    interface Receipts {
        Receipt read(Connection c, ReceiptKey key) throws SQLException;
        int save(Connection c, ReceiptKey key, Receipt receipt) throws SQLException;
    }
    interface CriticalAudit { int append(Connection c, Change change, UUID traceId) throws SQLException; }
    /** Durable local enqueue only. The event contract and implementation must be supplied separately; never publish here. */
    interface Outbox { int enqueue(Connection c, Change change) throws SQLException; }
}
