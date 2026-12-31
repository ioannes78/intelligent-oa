package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;

import internal.intelligentoa.authorization.GrantExecution.Boundary;
import internal.intelligentoa.authorization.GrantExecution.HumanSessionSource;
import internal.intelligentoa.authorization.GrantExecution.Proposal;
import internal.intelligentoa.authorization.LockedGrantAuthority.MembershipSource;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.HistoryKey;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.Key;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.Snapshot;
import internal.intelligentoa.authorization.LockedGrantReviewAuthority.VisibilityProof;
import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Unregistered PM-07 candidate: record a new decision, not a live grant or proof of authority for PM-08. */
final class GrantReviewDecisionTransaction {
    private static final Instant MIN = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant MAX = Instant.parse("9999-12-31T23:59:59.999999Z");
    private final TenantTransactions transactions;
    private final HumanSessionSource sessions;
    private final LockedGrantReviewAuthority authority;
    private final ReasonSource reasons;
    private final Receipts receipts;
    private final CriticalAudit audit;
    private final JdbcVersionedGrantStore facts = new JdbcVersionedGrantStore();
    private final JdbcGrantReviewJournal journal = new JdbcGrantReviewJournal();

    GrantReviewDecisionTransaction(TenantTransactions transactions, HumanSessionSource sessions,
                                   MembershipSource membership, Governance governance, ReasonSource reasons,
                                   Receipts receipts, CriticalAudit audit) {
        this.transactions = Objects.requireNonNull(transactions);
        this.sessions = Objects.requireNonNull(sessions);
        this.reasons = Objects.requireNonNull(reasons);
        this.receipts = Objects.requireNonNull(receipts);
        this.audit = Objects.requireNonNull(audit);
        Objects.requireNonNull(governance);
        this.authority = new LockedGrantReviewAuthority(membership, new LockedGrantReviewAuthority.Source() {
            @Override public Snapshot read(Connection c, Key key) throws SQLException { return governance.read(c, key); }
            @Override public List<Transition> history(Connection c, Key key) throws SQLException {
                return journal.history(c, key.proposal().request());
            }
            @Override public VisibilityProof visibility(Connection c, HistoryKey key) throws SQLException {
                return governance.visibility(c, key);
            }
        });
    }

    /** Verified human, protected reason reference and trace come from trusted server adapters; never pass reason text.
     * The existing V008/V009 JDBC access is owner-only qualification code, not a PM-01 pool or a runtime grant.
     * Ports borrow this exact transaction: no independent writes, commits, tenant changes or external calls. */
    UUID decide(AuthenticatedSession session, Command command, String commandKey, UUID traceId) throws SQLException {
        if (session == null || session.human() == null || !id(session.key())) throw new Failure(CONTEXT_INVALID);
        if (command == null || !id(command.requestId()) || !id(command.reasonRef()) || !id(traceId)
                || command.expectedSequence() < 0 || command.action() != Action.APPROVE && command.action() != Action.REJECT) {
            throw new Failure(INVALID_REQUEST);
        }
        ApiProtocol.idempotencyKey(commandKey);
        UUID tenant = sessions.tenantFor(session);
        if (!id(tenant)) throw new Failure(CONTEXT_INVALID);
        return transactions.run(tenant, c -> {
            // Establish V005 write fence, then tenant row lock, then selected-human session and identity locks.
            Boundary locked = facts.lock(c, tenant);
            if (!time(locked.now())) throw unconfirmed();
            Performer actor = current(c, session, locked);
            Request request = journal.request(c, tenant, command.requestId());
            if (request == null) throw denied();
            Proposal proposal = facts.proposal(c, request);
            if (proposal == null) throw denied();
            UUID decisionId = UUID.randomUUID();
            Plan first = prepare(c, locked, actor, proposal, command, decisionId);
            var key = new ReasonKey(actor, proposal, command, commandKey);
            ReasonBinding reason = reason(c, key, locked.now());

            // Keep the same locks and immutable V008/V009 proposal. Time is not locked: recheck the
            // selected human and provisional decision with fresh DB time before any business write.
            Boundary checked = refresh(c, locked);
            if (!actor.equals(current(c, session, checked))) throw new Failure(CONTEXT_INVALID);
            Plan plan = prepare(c, checked, actor, proposal, command, decisionId);
            if (first.entry().policyRevision() != plan.entry().policyRevision()
                    || !reason.equals(reason(c, key, checked.now()))) throw denied();

            journal.appendDecision(c, plan); // JDBC requires exactly one V008 row, not an upsert.
            var receipt = new Receipt(key, plan.entry());
            var inserted = receipts.insert(c, receipt);
            if (inserted == null || inserted.rows() != 1 || !receipt.equals(inserted.receipt())) throw unconfirmed();
            if (audit.append(c, new AuditEvent(actor, plan.entry(), traceId)) != 1) throw new Failure(AUDIT_UNAVAILABLE);
            return plan.entry().id(); // TenantTransactions returns this only after commit. No prior-receipt lookup.
        });
    }

    private Performer current(Connection c, AuthenticatedSession session, Boundary boundary) throws SQLException {
        var actor = sessions.current(c, session, boundary);
        if (actor == null || !boundary.tenant().equals(actor.tenant())
                || !id(actor.account()) || !id(actor.person()) || !id(actor.appointment())) throw new Failure(CONTEXT_INVALID);
        return actor;
    }

    private Plan prepare(Connection c, Boundary boundary, Performer actor, Proposal proposal, Command command,
                         UUID decisionId) throws SQLException {
        var plan = authority.prepare(c, boundary, actor, proposal, command.action(), command.expectedSequence(), decisionId);
        var entry = plan.entry();
        var expected = new Transition(boundary.tenant(), command.requestId(), proposal.request().proposalRef(),
                proposal.request().proposalVersion(), decisionId, 1, command.action(), actor.person(),
                entry.policyRevision(), null, boundary.now());
        if (!plan.request().equals(proposal.request()) || plan.execution() != null || entry.policyRevision() < 0
                || !expected.equals(entry)) throw unconfirmed();
        return plan;
    }

    private ReasonBinding reason(Connection c, ReasonKey key, Instant now) throws SQLException {
        var proof = reasons.read(c, key, now);
        if (proof == null || !key.equals(proof.key()) || !time(proof.acceptedAt()) || !time(proof.validUntil())
                || now.isBefore(proof.acceptedAt()) || !now.isBefore(proof.validUntil())) throw denied();
        return proof;
    }

    /** Read at a fresh database clock without upgrading/reordering the already-held locks. The second plan's
     * timestamp is the checked decision time; this is not a promise that a window remains open until commit. */
    private static Boundary refresh(Connection c, Boundary locked) throws SQLException {
        try (var q = c.prepareStatement("""
                with tick as materialized (select pg_catalog.clock_timestamp() as checked_at)
                select t.id, tick.checked_at from iam.tenant t cross join tick
                 where t.id = ? and t.id = iam.current_tenant() and t.authz_epoch = ? and t.state = 'ACTIVE'
                   and t.effective_from <= tick.checked_at and (t.effective_to is null or tick.checked_at < t.effective_to)
                """)) {
            q.setObject(1, locked.tenant());
            q.setLong(2, locked.epoch());
            try (var rows = q.executeQuery()) {
                if (!rows.next() || !locked.tenant().equals(rows.getObject("id", UUID.class))) throw unconfirmed();
                var at = rows.getObject("checked_at", OffsetDateTime.class);
                if (at == null || !time(at.toInstant()) || at.toInstant().isBefore(locked.now()) || rows.next()) throw unconfirmed();
                return new Boundary(locked.tenant(), at.toInstant(), locked.epoch());
            }
        }
    }

    record Command(UUID requestId, Action action, long expectedSequence, UUID reasonRef) {}
    /** Exact reason binding, including actor tenant/account/appointment, proposal and command key. */
    record ReasonKey(Performer actor, Proposal proposal, Command command, String commandKey) {}
    record ReasonBinding(ReasonKey key, Instant acceptedAt, Instant validUntil) {}
    record Receipt(ReasonKey binding, Transition outcome) {}
    record ReceiptInsert(int rows, Receipt receipt) {}
    /** Deliberately excludes protected reason, command key, and proposal terms. */
    record AuditEvent(Performer actor, Transition outcome, UUID traceId) {}

    /** Verify the existing upstream request, publication/delegation and complete denials. V008/V009 are not
     * authority. Implementations must retain coverage of all mutable source evidence through the write. */
    interface Governance {
        Snapshot read(Connection c, Key key) throws SQLException;
        VisibilityProof visibility(Connection c, HistoryKey key) throws SQLException;
    }
    /** Verify the protected reference with current permission for the exact key, holding relevant locks. */
    interface ReasonSource { ReasonBinding read(Connection c, ReasonKey key, Instant now) throws SQLException; }
    /** Insert only: confirm the exact durable receipt newly staged on c under unique tenant/account/appointment/key.
     * A duplicate must not return the old receipt, change it, or disclose its outcome. No replay contract here. */
    interface Receipts { ReceiptInsert insert(Connection c, Receipt receipt) throws SQLException; }
    /** Append one critical decision audit record on c, not a notification or an independent security denial audit. */
    interface CriticalAudit { int append(Connection c, AuditEvent event) throws SQLException; }

    private static boolean time(Instant at) { return at != null && !at.isBefore(MIN) && !at.isAfter(MAX) && at.getNano() % 1_000 == 0; }
    private static boolean id(UUID v) { return v != null && (v.getMostSignificantBits() != 0 || v.getLeastSignificantBits() != 0); }
    private static Failure denied() { return new Failure(ACCESS_DENIED); }
    private static SQLException unconfirmed() { return new SQLException("Grant review decision transaction not confirmed"); }
}
