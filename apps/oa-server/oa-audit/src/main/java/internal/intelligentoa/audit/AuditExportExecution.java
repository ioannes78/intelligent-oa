package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Unwired, internal export generation boundary; no artifact, download, or external effects. */
final class AuditExportExecution {
    private final TenantTransactions transactions;
    private final Attempts attempts;
    private final Requesters requesters;
    private final Authority authority;
    private final Workers workers;
    private final ProtectedPhase phase;
    private final Consumption consumption;

    AuditExportExecution(TenantTransactions transactions, Attempts attempts, Requesters requesters,
                         Authority authority, Workers workers, ProtectedPhase phase, Consumption consumption) {
        this.transactions = Objects.requireNonNull(transactions);
        this.attempts = Objects.requireNonNull(attempts);
        this.requesters = Objects.requireNonNull(requesters);
        this.authority = Objects.requireNonNull(authority);
        this.workers = Objects.requireNonNull(workers);
        this.phase = Objects.requireNonNull(phase);
        this.consumption = Objects.requireNonNull(consumption);
    }

    void run(VerifiedWorker worker, UUID job, UUID attemptId) {
        if (worker == null || !id(worker.tenant()) || !id(worker.service()) || !id(worker.authenticationRevision())
                || !id(job) || !id(attemptId)) throw denied();
        try {
            transactions.run(worker.tenant(), c -> {
                var attempt = attempts.lock(c, worker, job, attemptId);
                if (attempt == null || !worker.equals(attempt.worker()) || !attemptId.equals(attempt.id())
                        || attempt.receipt() == null || !job.equals(attempt.receipt().jobId())) throw denied();
                var command = attempt.receipt().command();
                var export = command == null ? null : command.target();
                var original = export == null ? null : export.context();
                if (original == null || !worker.tenant().equals(original.tenant()) || export.action() != Action.EXPORT
                        || !PROJECTION.equals(export.fields()) || !validCriteria(export.criteria())
                        || !id(original.session()) || !id(original.account()) || !id(original.person())
                        || !id(original.appointment()) || !id(original.company()) || original.contextVersion() <= 0
                        || original.accountEpoch() < 0 || original.tenantEpoch() < 0) throw denied();

                // A persisted session UUID is a lookup reference, not a verified bearer.
                var requester = requesters.readLiveLocked(c, original);
                if (requester == null || !original.equals(requester.current())) throw denied();
                var at = requester.at();
                if (!active(attempt.from(), attempt.until(), at) || !active(at, requester.until(), at)) throw denied();

                var permission = workers.findLocked(c, worker, job, attemptId, export, at);
                if (permission == null || !worker.equals(permission.worker()) || !job.equals(permission.job())
                        || !attemptId.equals(permission.attempt()) || !export.equals(permission.target())
                        || permission.purpose() != Purpose.GENERATE_FIXED_METADATA || permission.decision() != Decision.ALLOW
                        || !id(permission.authorityRevision()) || !active(permission.from(), permission.until(), at)) throw denied();

                var read = new Target(original, Action.READ, export.criteria(), PROJECTION);
                var readGrant = requireExactGrant(authority.find(c, read, at), read, at);
                var exportGrant = requireExactGrant(authority.find(c, export, at), export, at);
                var ref = command.approvalRef();
                if (!id(ref) || !readGrant.version().equals(command.readVersion())
                        || !exportGrant.version().equals(command.exportVersion())
                        || exportGrant.policyRevision() != command.exportPolicyRevision()) throw denied();
                var approval = AuditExportEvidence.requireApproval(authority.approval(c, ref, export, at), ref, export, at);
                if (!approval.version().equals(command.approvalVersion()) || !approval.approverPerson().equals(command.approverPerson())) {
                    throw denied();
                }
                var visibility = authority.visibility(c, export, job, at);
                AuditExportEvidence.requireVisibility(visibility, export, job, at);
                var deadline = earliest(attempt.until(), requester.until(), permission.until(), readGrant.until(),
                        exportGrant.until(), approval.until(), approval.eligibility().until(), visibility.until());
                if (phase.stage(c, job, attemptId, export, deadline) != 1
                        || consumption.consume(c, worker, job, attemptId, deadline) != 1) {
                    throw new Failure(DEPENDENCY_UNAVAILABLE);
                }
                return null;
            });
        } catch (SQLException ignored) {
            throw new Failure(DEPENDENCY_UNAVAILABLE);
        }
    }

    private static Instant earliest(Instant first, Instant... others) {
        for (var time : others) if (time.isBefore(first)) first = time;
        return first;
    }

    private static Failure denied() { return new Failure(ACCESS_DENIED); }

    enum Purpose { GENERATE_FIXED_METADATA }
    /** Construct only from independently authenticated service credentials, never a human or a job field. */
    record VerifiedWorker(UUID tenant, UUID service, UUID authenticationRevision) {}
    record Attempt(UUID id, VerifiedWorker worker, Receipt receipt, Instant from, Instant until) {}
    record LiveRequester(Current current, Instant at, Instant until) {}
    record WorkerPermission(VerifiedWorker worker, UUID job, UUID attempt, Target target, Purpose purpose,
                            UUID authorityRevision, Decision decision, Instant from, Instant until) {}

    /** Must lock an authoritative exclusive attempt and confirm committed queue + exact queue audit; a receipt alone is insufficient. */
    interface Attempts { Attempt lock(Connection c, VerifiedWorker worker, UUID job, UUID attempt) throws SQLException; }
    /** Look up the original human session against live identity, revocation, context and both epochs; return fresh DB time and the effective deadline. */
    interface Requesters { LiveRequester readLiveLocked(Connection c, Current savedReference) throws SQLException; }
    /** Verify the independent service identity/revocation and exact scoped permission; hold all revocable facts stable until commit. */
    interface Workers {
        WorkerPermission findLocked(Connection c, VerifiedWorker worker, UUID job, UUID attempt, Target export, Instant at) throws SQLException;
    }
    /** Stage one bounded, rollbackable DB effect. Enforce the exclusive deadline using fresh DB time
     * before touching data, even for empty results. No external I/O, delivery or lease updates. */
    interface ProtectedPhase {
        int stage(Connection c, UUID job, UUID attempt, Target fixedProjection, Instant deadline) throws SQLException;
    }
    /** Final CAS on the same connection; expiry or a spent attempt must roll back the staged effect. */
    interface Consumption {
        int consume(Connection c, VerifiedWorker worker, UUID job, UUID attempt, Instant deadline) throws SQLException;
    }
}
