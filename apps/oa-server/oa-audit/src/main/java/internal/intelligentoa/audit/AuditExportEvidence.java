package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;

import internal.intelligentoa.common.ApiProtocol.Failure;
import java.time.Instant;
import java.util.UUID;

/** Exact applicability checks for governed evidence; neither the request nor the queue is an authority. */
final class AuditExportEvidence {
    private AuditExportEvidence() {}

    static Approval requireApproval(Approval approval, UUID ref, Target target, Instant at) {
        if (approval == null || !id(ref) || !ref.equals(approval.ref()) || !target.equals(approval.target())
                || approval.state() != ApprovalState.APPROVED || !id(approval.version()) || !id(approval.approverPerson())
                || approval.approverPerson().equals(target.context().person()) || !active(approval.from(), approval.until(), at)) {
            throw denied();
        }
        var eligibility = approval.eligibility();
        if (eligibility == null || !approval.approverPerson().equals(eligibility.person()) || !target.equals(eligibility.target())
                || !ref.equals(eligibility.approvalRef()) || !approval.version().equals(eligibility.approvalVersion())
                || !id(eligibility.authorityRevision()) || eligibility.decision() != Decision.ALLOW
                || !active(eligibility.from(), eligibility.until(), at)) throw denied();
        return approval;
    }

    static Target replayVisibilityTarget(Target target, Receipt receipt) {
        if (receipt == null || !id(receipt.jobId()) || receipt.command() == null || receipt.command().target() == null) throw denied();
        var original = receipt.command().target();
        var owner = original.context();
        var current = target.context();
        // Across persons or companies, do not expose the existence of an old receipt as a conflict.
        // Session, epoch, criteria and approval mismatches remain conflicts only after independent visibility.
        if (owner == null || original.action() != Action.EXPORT || !PROJECTION.equals(original.fields()) || !validCriteria(original.criteria())
                || !current.tenant().equals(owner.tenant()) || !current.company().equals(owner.company())
                || !current.person().equals(owner.person()) || !current.account().equals(owner.account())
                || !current.appointment().equals(owner.appointment())) throw denied();
        // Check visibility of the saved job's criteria under today's verified subject,
        // not the new request's criteria (which may be harmless but different).
        return new Target(current, Action.EXPORT, original.criteria(), PROJECTION);
    }

    static void requireVisibility(JobVisibility evidence, Target target, UUID job, Instant at) {
        if (evidence == null || !id(job) || !job.equals(evidence.jobId()) || !target.equals(evidence.target())
                || evidence.decision() != Decision.ALLOW || !id(evidence.authorityRevision())
                || !active(evidence.from(), evidence.until(), at)) throw denied();
    }

    private static Failure denied() { return new Failure(ACCESS_DENIED); }
}
