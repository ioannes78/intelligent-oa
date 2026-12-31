package internal.intelligentoa.authorization;

import internal.intelligentoa.authorization.AuthorizationPolicy.Context;
import internal.intelligentoa.authorization.AuthorizationPolicy.Operation;
import internal.intelligentoa.authorization.AuthorizationPolicy.Request;
import internal.intelligentoa.authorization.AuthorizationPolicy.Resource;
import internal.intelligentoa.authorization.AuthorizationPolicy.Rule;
import internal.intelligentoa.authorization.AuthorizationPolicy.Scope;
import internal.intelligentoa.authorization.AuthorizationPolicy.SubjectKind;
import internal.intelligentoa.authorization.AuthorizationPolicy.Window;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** PM-06 draft validation only. No production evidence adapter, publication, grant, or policy evaluation of draft content. */
final class GrantPolicyDraft {
    private GrantPolicyDraft() {}

    private static final String PURPOSE = "PM-06";
    private static final UUID NIL = new UUID(0L, 0L);
    private static final Pattern CODE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{0,63}");
    private static final Pattern PURPOSE_CODE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}");
    private static final Set<String> DRAFT_FIELDS = Set.of("code", "actions", "scope", "conditions");
    private static final int MAX_DENIALS = 4_096;

    // Exact PM-04/05 organization writes from DEL-11/13; oa-organization already depends on this module.
    // No read, grant-management, service, formal, or other action is supported in this slice.
    private static final Set<String> ORGANIZATION_WRITES = Set.of("org.create", "org.update", "org.deactivate",
            "person.create", "account.update", "appointment.create", "appointment.end");

    enum Result { VALID_DRAFT, INVALID_DRAFT, UNSUPPORTED_DRAFT, UNVERIFIED_CAPABILITY, UNVERIFIED_DELEGATION }

    enum DraftAction {
        ROLE_DRAFT("role.draft"), POLICY_DRAFT("policy.draft");

        private final String code;
        DraftAction(String code) { this.code = code; }
    }

    enum Kind {
        ROLE(DraftAction.ROLE_DRAFT, "role_version"),
        DENY_POLICY(DraftAction.POLICY_DRAFT, "deny_policy"),
        SCOPE_POLICY(DraftAction.POLICY_DRAFT, "scope_rule");

        private final DraftAction action;
        private final String resourceKind;
        Kind(DraftAction action, String resourceKind) { this.action = action; this.resourceKind = resourceKind; }
    }

    enum Candidate { R02, R03, R04 }

    record DraftRef(UUID tenantId, UUID draftId, int version) {}
    record DraftScope(UUID tenantId, UUID companyId, Scope kind) {}

    /** This slice represents only an exact purpose and a finite proposed validity interval, never a condition expression. */
    record Conditions(String purpose, Window window) {}

    record Draft(DraftRef ref, Kind kind, String code, List<String> actions, DraftScope scope, Conditions conditions) {
        Draft { actions = boundedCopy(actions, ORGANIZATION_WRITES.size()); }
    }

    /** Verified receipt for the current R02/R03 draft capability, not approval of a proposed draft or grant. */
    record CandidateApproval(UUID receiptId, UUID capabilityId, UUID tenantId, UUID appointmentId,
                             DraftAction action, Candidate candidate, UUID requesterPersonId, UUID approverPersonId,
                             Window window) {}

    /**
     * From one current, authoritative snapshot: resolved draft identity/version and scope projection, one complete
     * published capability chain for the candidate, and all applicable explicit denials. The adapter must verify
     * the approval and its binding to that chain, and never mark a partial or failed read complete. Neither
     * a draft, a client/IdP role label, nor an organization's ordinary write permission is such evidence.
     */
    record VerifiedCapability(Context actor, DraftRef ref, Resource resource, UUID capabilityId, Candidate candidate,
                              CandidateApproval candidateApproval, Rule allow, List<Rule> denials, boolean complete) {
        VerifiedCapability { denials = boundedCopy(denials, MAX_DENIALS); }
    }

    /** Independently verified current drafting delegation bound to the exact proposal, not synthesized from the
     * capability rule or copied from the request. This is not PM-07 approval or permission to activate anything. */
    record VerifiedDelegation(Context actor, UUID evidenceId, Draft authorizedProposal, Window window) {}

    /** The action and human context come from the server operation and verified identity, not the proposal. */
    static Result validate(DraftAction action, Context actor, Draft draft, VerifiedCapability capability,
                           VerifiedDelegation delegation, Instant now) {
        if (now == null || action == null || draft == null || !validRef(draft.ref()) || draft.kind() == null
                || draft.kind().action != action || !token(draft.code(), CODE) || draft.actions() == null
                || draft.actions().isEmpty() || draft.scope() == null || !id(draft.scope().tenantId())
                || !id(draft.scope().companyId()) || draft.scope().kind() == null
                || !draft.ref().tenantId().equals(draft.scope().tenantId()) || draft.conditions() == null
                || !token(draft.conditions().purpose(), PURPOSE_CODE) || !bounded(draft.conditions().window())
                || !now.isBefore(draft.conditions().window().to())) return Result.INVALID_DRAFT;
        if (draft.scope().kind() != Scope.COMPANY) return Result.UNSUPPORTED_DRAFT; // No shared/default/platform roots.
        var seen = new HashSet<String>();
        for (String proposed : draft.actions()) {
            if (proposed == null || !seen.add(proposed)) return Result.INVALID_DRAFT;
            if (!ORGANIZATION_WRITES.contains(proposed)) return Result.UNSUPPORTED_DRAFT;
        }
        if (!capable(action, actor, draft, capability, now)) return Result.UNVERIFIED_CAPABILITY;
        if (delegation == null || !actor.equals(delegation.actor()) || !id(delegation.evidenceId())
                || !draft.equals(delegation.authorizedProposal()) || !bounded(delegation.window())
                || !delegation.window().includes(now) || !within(draft.conditions().window(), delegation.window())) {
            return Result.UNVERIFIED_DELEGATION;
        }
        return Result.VALID_DRAFT;
    }

    private static boolean capable(DraftAction action, Context actor, Draft draft, VerifiedCapability evidence, Instant now) {
        if (actor == null || !actor.current() || actor.kind() != SubjectKind.HUMAN || !id(actor.principalId())
                || !id(actor.personId()) || !id(actor.departmentId()) || !actor.tenantId().equals(draft.ref().tenantId())
                || !actor.companyId().equals(draft.scope().companyId()) || evidence == null || !evidence.complete()
                || !actor.equals(evidence.actor()) || !draft.ref().equals(evidence.ref()) || !id(evidence.capabilityId())
                || !candidate(action, actor, evidence, now) || evidence.denials() == null) return false;
        var target = evidence.resource();
        if (target == null || !target.current() || target.platformMetadata() || target.attachment()
                || !actor.tenantId().equals(target.tenantId()) || !actor.companyId().equals(target.companyId())
                || !draft.ref().draftId().equals(target.id()) || !draft.kind().resourceKind.equals(target.kind())) return false;
        var allow = evidence.allow();
        if (!boundRule(allow, action, actor, false) || allow.scope() != Scope.COMPANY || allow.scopeId() != null
                || !actor.companyId().equals(allow.companyId()) || !target.kind().equals(allow.resourceKind())
                || !PURPOSE.equals(allow.purpose()) || !DRAFT_FIELDS.equals(allow.fields()) || !bounded(allow.window())) {
            return false;
        }
        var rules = new ArrayList<Rule>();
        rules.add(allow);
        for (Rule deny : evidence.denials()) {
            if (!boundRule(deny, action, actor, true)) return false;
            rules.add(deny);
        }
        var request = new Request(target, action.code, Operation.WRITE, PURPOSE, DRAFT_FIELDS, false);
        return AuthorizationPolicy.evaluate(actor, request, rules, List.of(), List.of(), now)
                == AuthorizationPolicy.Decision.ALLOW;
    }

    private static boolean candidate(DraftAction action, Context actor, VerifiedCapability evidence, Instant now) {
        var approval = evidence.candidateApproval();
        if (evidence.candidate() == Candidate.R04) return approval == null;
        return (evidence.candidate() == Candidate.R02 || evidence.candidate() == Candidate.R03)
                && approval != null && id(approval.receiptId()) && evidence.capabilityId().equals(approval.capabilityId())
                && actor.tenantId().equals(approval.tenantId()) && actor.principalId().equals(approval.appointmentId())
                && action == approval.action() && evidence.candidate() == approval.candidate()
                && id(approval.requesterPersonId()) && id(approval.approverPersonId())
                && !approval.requesterPersonId().equals(approval.approverPersonId())
                && !actor.personId().equals(approval.approverPersonId())
                && bounded(approval.window()) && approval.window().includes(now);
    }

    private static boolean boundRule(Rule rule, DraftAction action, Context actor, boolean deny) {
        return rule != null && rule.deny() == deny && rule.kind() == SubjectKind.HUMAN
                && actor.tenantId().equals(rule.tenantId()) && actor.principalId().equals(rule.principalId())
                && action.code.equals(rule.action()) && rule.operation() == Operation.WRITE;
    }

    private static boolean validRef(DraftRef ref) { return ref != null && id(ref.tenantId()) && id(ref.draftId()) && ref.version() > 0; }
    private static boolean id(UUID value) { return value != null && !NIL.equals(value); }
    private static boolean token(String value, Pattern pattern) {
        return value != null && value.length() <= 64 && pattern.matcher(value).matches();
    }
    private static boolean bounded(Window window) { return window != null && window.to() != null; }
    private static boolean within(Window inner, Window outer) {
        return !inner.from().isBefore(outer.from()) && !inner.to().isAfter(outer.to());
    }

    private static <T> List<T> boundedCopy(List<T> items, int max) {
        if (items == null || items.size() > max) return null;
        var copy = new ArrayList<T>();
        for (T item : items) {
            if (copy.size() == max) return null;
            copy.add(item); // Keep malformed elements so validation rejects rather than silently dropping them.
        }
        return Collections.unmodifiableList(copy);
    }
}
