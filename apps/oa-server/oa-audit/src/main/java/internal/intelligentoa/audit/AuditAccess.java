package internal.intelligentoa.audit;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUDIT_UNAVAILABLE;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.CONTEXT_INVALID;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.IDEMPOTENCY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Unregistered PM-55 application boundary. Ports require governed, same-transaction adapters. */
final class AuditAccess<S> {
    private static final Duration MAX_WINDOW = Duration.ofDays(31);
    private static final Instant EARLIEST = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant LATEST = Instant.parse("9999-12-31T23:59:59.999999Z");
    static final Set<Field> PROJECTION = Set.of(Field.ID, Field.ACTION, Field.OUTCOME, Field.OCCURRED_AT);
    private static final Set<String> ACTIONS = Set.of("grant.activate", "grant.revoke");
    private final TenantTransactions transactions;
    private final AuditHumanSessions<S> sessions;
    private final Authority authority;
    private final Rows rows;
    private final AuditPageHandles handles;
    private final Exports exports;
    private final ExportAudit audit;
    private final TenantTransactions securityTransactions;
    private final AuditAccessDenial.Writer denialWriter;
    private final AuditAccessDenial.Health denialHealth;

    AuditAccess(TenantTransactions transactions, AuditHumanSessions<S> sessions, Authority authority, Rows rows,
                AuditPageHandles handles, Exports exports, ExportAudit audit, TenantTransactions securityTransactions,
                 AuditAccessDenial.Writer denialWriter, AuditAccessDenial.Health denialHealth) {
        this.transactions = Objects.requireNonNull(transactions);
        this.sessions = Objects.requireNonNull(sessions);
        this.authority = Objects.requireNonNull(authority);
        this.rows = Objects.requireNonNull(rows);
        this.handles = Objects.requireNonNull(handles);
        this.exports = Objects.requireNonNull(exports);
        this.audit = Objects.requireNonNull(audit);
        this.securityTransactions = Objects.requireNonNull(securityTransactions);
        this.denialWriter = Objects.requireNonNull(denialWriter);
        this.denialHealth = Objects.requireNonNull(denialHealth);
    }

    Page read(S session, Criteria criteria, Integer requestedSize, String cursor, RequestIds ids) {
        requireScope(criteria);
        var trace = trace(ids);
        var size = ApiProtocol.pageSize(requestedSize);
        if (cursor != null && !AuditPageHandles.valid(cursor)) throw new Failure(INVALID_REQUEST);
        var result = inContext(session, AuditAccessDenial.AttemptedAction.READ, trace, (c, current, at) -> {
            var target = new Target(current, Action.READ, criteria, PROJECTION);
            var grant = requireGrant(c, target, at);
            var binding = new Binding(target, grant.version(), grant.from(), grant.until(), size);
            var after = cursor == null ? null : handles.resolve(cursor, binding);
            var records = rows.read(c, target, after, size + 1);
            checkRecords(records, target, after, size + 1);
            var hasMore = records.size() > size;
            var resultRows = records.subList(0, Math.min(size, records.size()));
            var next = hasMore ? key(resultRows.getLast()) : null;
            return new ReadResult(resultRows.stream().map(AuditAccess::project).toList(), binding, next);
        });
        return new Page(result.entries(), result.next() == null ? null : handles.issue(result.binding(), result.next()));
    }

    Accepted requestExport(S session, Criteria criteria, UUID approvalRef, String requestKey, RequestIds ids) {
        requireScope(criteria);
        if (!id(approvalRef)) throw new Failure(INVALID_REQUEST);
        var trace = trace(ids);
        var idem = ApiProtocol.idempotencyKey(requestKey);
        return inContext(session, AuditAccessDenial.AttemptedAction.EXPORT, trace, (c, current, at) -> {
            var read = new Target(current, Action.READ, criteria, PROJECTION);
            var export = new Target(current, Action.EXPORT, criteria, PROJECTION);
            var readGrant = requireGrant(c, read, at);
            var exportGrant = requireGrant(c, export, at);
            var authorization = AuditExportEvidence.requireApproval(authority.approval(c, approvalRef, export, at), approvalRef, export, at);
            var command = new Command(export, approvalRef, authorization.version(), authorization.approverPerson(),
                    readGrant.version(), exportGrant.version(), exportGrant.policyRevision());
            // The adapter must fence this key (tenant/account/appointment/key) through transaction end.
            // Never infer approval from a receipt, and never enqueue again on replay.
            var old = exports.lockAndFind(c, current, idem);
            if (old != null) {
                var visibilityTarget = AuditExportEvidence.replayVisibilityTarget(export, old);
                AuditExportEvidence.requireVisibility(authority.visibility(c, visibilityTarget, old.jobId(), at),
                        visibilityTarget, old.jobId(), at);
                if (!command.equals(old.command())) throw new Failure(IDEMPOTENCY_CONFLICT);
                return new Accepted(old.jobId());
            }
            var effect = new Receipt(command, UUID.randomUUID());
            if (exports.insertQueuedJobAndReceipt(c, current, idem, effect) != 1) throw new Failure(DEPENDENCY_UNAVAILABLE);
            // Must append the critical event in this transaction, not log and continue.
            try {
                if (audit.recordQueued(c, effect, ids) != 1) throw new Failure(AUDIT_UNAVAILABLE);
            } catch (SQLException ignored) {
                throw new Failure(AUDIT_UNAVAILABLE);
            }
            return new Accepted(effect.jobId());
        });
    }

    private Grant requireGrant(Connection c, Target target, Instant at) throws SQLException {
        return requireExactGrant(authority.find(c, target, at), target, at);
    }

    static Grant requireExactGrant(Grant grant, Target target, Instant at) {
        if (grant == null || !target.equals(grant.target()) || !"R19".equals(grant.roleCode())
                || !grant.approvedCompleteSlice() || grant.explicitDeny() || !id(grant.version())
                || (target.action() == Action.EXPORT && (grant.policyRevision() == null || grant.policyRevision() < 0))
                || !active(grant.from(), grant.until(), at)) throw new Failure(ACCESS_DENIED);
        return grant;
    }

    private <T> T inContext(S verified, AuditAccessDenial.AttemptedAction action, UUID trace, Operation<T> work) {
        var key = verified == null ? null : sessions.key(verified);
        if (!id(key)) throw new Failure(AUTH_REQUIRED);
        var tenant = sessions.tenantFor(verified);
        if (!id(tenant)) throw new Failure(ACCESS_DENIED);
        // Capture attribution only after the locked session has been verified; exclude lookup and transport failures.
        final AuditAccessDenial[] pending = {null};
        try {
            return transactions.run(tenant, c -> {
                var value = sessions.readLocked(c, verified, tenant);
                if (value == null || !valid(value, key, tenant)) throw new Failure(CONTEXT_INVALID);
                var current = new Current(value.tenant(), value.session(), value.account(), value.person(), value.appointment(),
                        value.company(), value.contextVersion(), value.accountEpoch(), value.tenantEpoch());
                try {
                    return work.run(c, current, value.at());
                } catch (Failure denied) {
                    if (denied.code() == ACCESS_DENIED) {
                        pending[0] = new AuditAccessDenial(tenant, current.person(), current.appointment(), action, trace);
                    }
                    throw denied;
                }
            });
        } catch (Failure denied) {
            // TenantTransactions has already unwound the business connection before independent append.
            if (pending[0] != null) recordDenial(pending[0]);
            // Do not expose additional information about approval, original job or audit health.
            throw new Failure(denied.code());
        } catch (SQLException ignored) {
            throw new Failure(DEPENDENCY_UNAVAILABLE);
        }
    }

    private void recordDenial(AuditAccessDenial event) {
        try {
            securityTransactions.run(event.tenant(), c -> {
                if (denialWriter.append(c, event) != 1) throw new SQLException("Security audit append unconfirmed");
                return null;
            });
        } catch (SQLException | RuntimeException ignored) {
            try { denialHealth.appendUnconfirmed(); }
            catch (RuntimeException unavailable) { /* Do not let a diagnostic side channel replace the denial. */ }
        }
    }

    private static UUID trace(RequestIds ids) {
        if (ids == null) throw new Failure(INVALID_REQUEST);
        var value = ApiProtocol.parseUuid(ids.traceId());
        if (!id(value)) throw new Failure(INVALID_REQUEST);
        return value;
    }

    private static boolean valid(AuditHumanSessions.Selected value, UUID key, UUID tenant) {
        return tenant.equals(value.tenant()) && key.equals(value.session())
                && id(value.person()) && id(value.account()) && id(value.appointment()) && id(value.company())
                && value.contextVersion() > 0 && value.contextVersion() <= 9_007_199_254_740_991L
                && value.accountEpoch() >= 0 && value.tenantEpoch() >= 0 && timestamp(value.at());
    }

    private static void requireScope(Criteria criteria) {
        if (!validCriteria(criteria)) throw new Failure(INVALID_REQUEST);
    }

    static boolean validCriteria(Criteria criteria) {
        return criteria != null && criteria.scope() == Scope.CURRENT_COMPANY && timestamp(criteria.from()) && timestamp(criteria.to())
                && criteria.from().isBefore(criteria.to()) && Duration.between(criteria.from(), criteria.to()).compareTo(MAX_WINDOW) <= 0;
    }

    private static void checkRecords(List<ScopedRow> records, Target target, Key after, int limit) {
        if (records == null || records.size() > limit) throw new Failure(DEPENDENCY_UNAVAILABLE);
        var last = after;
        for (var row : records) {
            if (row == null || !target.context().tenant().equals(row.tenant()) || !target.context().company().equals(row.company())
                    || !id(row.id()) || !validAction(row.action()) || row.outcome() != Outcome.ALLOW
                    || !active(target.criteria().from(), target.criteria().to(), row.occurredAt())) {
                throw new Failure(DEPENDENCY_UNAVAILABLE);
            }
            var key = key(row);
            if (last != null && last.compareTo(key) >= 0) throw new Failure(DEPENDENCY_UNAVAILABLE);
            last = key;
        }
    }

    static boolean active(Instant from, Instant until, Instant at) {
        return timestamp(from) && timestamp(until) && timestamp(at) && !at.isBefore(from) && at.isBefore(until);
    }

    static boolean timestamp(Instant value) {
        return value != null && !value.isBefore(EARLIEST) && !value.isAfter(LATEST) && value.getNano() % 1_000 == 0;
    }

    static boolean id(UUID value) { return value != null && (value.getMostSignificantBits() != 0 || value.getLeastSignificantBits() != 0); }
    static boolean validAction(String action) { return action != null && ACTIONS.contains(action); }
    private static Entry project(ScopedRow row) { return new Entry(row.id(), row.action(), row.outcome(), row.occurredAt()); }
    private static Key key(ScopedRow row) { return new Key(row.occurredAt(), row.id()); }

    enum Action { READ, EXPORT }
    enum Scope { CURRENT_COMPANY }
    enum Field { ID, ACTION, OUTCOME, OCCURRED_AT }
    enum Outcome { ALLOW, DENY }
    record Current(UUID tenant, UUID session, UUID account, UUID person, UUID appointment, UUID company,
                   long contextVersion, long accountEpoch, long tenantEpoch) {}
    record Criteria(Scope scope, Instant from, Instant to) {}
    record Target(Current context, Action action, Criteria criteria, Set<Field> fields) {}
    record Grant(Target target, String roleCode, UUID version, boolean approvedCompleteSlice, boolean explicitDeny,
                 Instant from, Instant until, Long policyRevision) {}
    enum ApprovalState { APPROVED, REVOKED, PENDING }
    enum Decision { ALLOW, DENY, INCOMPLETE }
    record Approval(UUID ref, Target target, UUID version, UUID approverPerson, ApprovalState state,
                    Instant from, Instant until, ApproverEligibility eligibility) {}
    record ApproverEligibility(UUID person, Target target, UUID approvalRef, UUID approvalVersion,
                               UUID authorityRevision, Decision decision,
                               Instant from, Instant until) {}
    record JobVisibility(UUID jobId, Target target, UUID authorityRevision, Decision decision, Instant from, Instant until) {}
    record ScopedRow(UUID tenant, UUID company, UUID id, String action, Outcome outcome, Instant occurredAt) {}
    record Entry(UUID id, String action, Outcome outcome, Instant occurredAt) {}
    record Page(List<Entry> entries, String nextCursor) {}
    record Accepted(UUID jobId) {}
    record Command(Target target, UUID approvalRef, UUID approvalVersion, UUID approverPerson, UUID readVersion, UUID exportVersion,
                   long exportPolicyRevision) {}
    record Receipt(Command command, UUID jobId) {}
    record Binding(Target target, UUID version, Instant grantFrom, Instant grantUntil, int pageSize) {}
    record ReadResult(List<Entry> entries, Binding binding, Key next) {}
    record Key(Instant time, UUID id) implements Comparable<Key> {
        @Override public int compareTo(Key other) {
            int timeOrder = time.compareTo(other.time);
            if (timeOrder != 0) return timeOrder;
            int high = Long.compareUnsigned(id.getMostSignificantBits(), other.id.getMostSignificantBits());
            return high != 0 ? high : Long.compareUnsigned(id.getLeastSignificantBits(), other.id.getLeastSignificantBits());
        }
    }

    /** Each exact decision checks the approved release, data level, all covered rows/fields and explicit denials.
     * Export must supply the numeric release revision from that decision, never from the request or an epoch. */
    interface Authority {
        Grant find(Connection c, Target target, Instant at) throws SQLException;
        Approval approval(Connection c, UUID ref, Target export, Instant at) throws SQLException;
        /** Independent exact-job decision; do not derive it from the queue receipt or export permission. */
        JobVisibility visibility(Connection c, Target export, UUID jobId, Instant at) throws SQLException;
    }
    /** SQL filters authoritative historical company as of the event before LIMIT; no inference from current appointments. */
    interface Rows { List<ScopedRow> read(Connection c, Target target, Key after, int limit) throws SQLException; }
    interface Exports {
        Receipt lockAndFind(Connection c, Current current, String key) throws SQLException;
        int insertQueuedJobAndReceipt(Connection c, Current current, String key, Receipt effect) throws SQLException;
    }
    /** Append only safe command metadata; do not place approval details, data or credentials in general logs. */
    interface ExportAudit { int recordQueued(Connection c, Receipt effect, RequestIds ids) throws SQLException; }
    interface Operation<T> { T run(Connection c, Current context, Instant at) throws SQLException; }
}
