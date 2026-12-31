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
    private static final Instant MIN_TIME = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant MAX_TIME = Instant.parse("9999-12-31T23:59:59.999999Z");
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
        Draft { actions = copyProposedActions(actions); }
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
        VerifiedCapability { denials = boundedCopy(denials, MAX_DENIALS, Rule.class); }
    }

    /** Independently verified current drafting delegation bound to the exact proposal, not synthesized from the
     * capability rule or copied from the request. This is not PM-07 approval or permission to activate anything. */
    record VerifiedDelegation(Context actor, UUID evidenceId, Draft authorizedProposal, Window window) {}

    /** The action and human context come from the server operation and verified identity, not the proposal. */
    static Result validate(DraftAction action, Context actor, Draft draft, VerifiedCapability capability,
                           VerifiedDelegation delegation, Instant now) {
        if (now == null || action == null || draft == null || !validRef(draft.ref()) || draft.kind() == null
                || draft.kind().action != action || draft.scope() == null || !id(draft.scope().tenantId())
                || !id(draft.scope().companyId()) || draft.scope().kind() == null
                || !draft.ref().tenantId().equals(draft.scope().tenantId())
                || !validShape(draft.code(), draft.actions(), draft.conditions(), action)
                || !now.isBefore(draft.conditions().window().to())) return Result.INVALID_DRAFT;
        if (draft.scope().kind() != Scope.COMPANY) return Result.UNSUPPORTED_DRAFT; // No shared/default/platform roots.
        var actionResult = validateActions(draft.actions());
        if (actionResult != Result.VALID_DRAFT) return actionResult;
        if (!capable(action, actor, draft, capability, now)) return Result.UNVERIFIED_CAPABILITY;
        if (delegation == null || !actor.equals(delegation.actor()) || !id(delegation.evidenceId())
                || !draft.equals(delegation.authorizedProposal()) || !bounded(delegation.window(), action)
                || !delegation.window().includes(now) || !within(draft.conditions().window(), delegation.window())) {
            return Result.UNVERIFIED_DELEGATION;
        }
        return Result.VALID_DRAFT;
    }

    static boolean validRoleProposalShape(String code, List<String> actions, Conditions conditions) {
        return validShape(code, actions, conditions, DraftAction.ROLE_DRAFT) && validateActions(actions) == Result.VALID_DRAFT;
    }

    private static boolean validShape(String code, List<String> actions, Conditions conditions, DraftAction action) {
        return token(code, CODE) && actions != null && !actions.isEmpty() && conditions != null
                && token(conditions.purpose(), PURPOSE_CODE) && bounded(conditions.window(), action);
    }

    private static Result validateActions(List<String> actions) {
        var seen = new HashSet<String>();
        for (String proposed : actions) {
            if (proposed == null || !seen.add(proposed)) return Result.INVALID_DRAFT;
            if (!ORGANIZATION_WRITES.contains(proposed)) return Result.UNSUPPORTED_DRAFT;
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
                || !draft.ref().draftId().equals(target.id()) || !draft.kind().resourceKind.equals(target.kind())
                || action == DraftAction.ROLE_DRAFT && (target.departmentId() != null && !id(target.departmentId())
                    || target.ownerPersonId() != null && !id(target.ownerPersonId())
                    || target.selfEligible() && target.ownerPersonId() == null)) return false;
        var allow = evidence.allow();
        if (!boundRule(allow, action, actor, false) || allow.scope() != Scope.COMPANY || allow.scopeId() != null
                || !actor.companyId().equals(allow.companyId()) || !target.kind().equals(allow.resourceKind())
                || !PURPOSE.equals(allow.purpose()) || !DRAFT_FIELDS.equals(allow.fields()) || !bounded(allow.window(), action)) {
            return false;
        }
        var rules = new ArrayList<Rule>();
        rules.add(allow);
        for (Rule deny : evidence.denials()) {
            if (!boundRule(deny, action, actor, true)
                    || action == DraftAction.ROLE_DRAFT && !validRoleDenial(deny, target)) return false;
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
                && bounded(approval.window(), action) && approval.window().includes(now);
    }

    /** Reject malformed evidence before the evaluator can treat it as a harmless nonmatch. */
    private static boolean validRoleDenial(Rule deny, Resource target) {
        if (!target.kind().equals(deny.resourceKind()) || !DRAFT_FIELDS.containsAll(deny.fields())
                || !deny.purpose().isEmpty() && !token(deny.purpose(), PURPOSE_CODE)
                || !portableTime(deny.window().from()) || deny.window().to() != null && !portableTime(deny.window().to())) {
            return false;
        }
        return switch (deny.scope()) {
            case COMPANY, SELF -> id(deny.companyId()) && deny.scopeId() == null;
            case DEPARTMENT, EXACT_RESOURCE -> id(deny.companyId()) && id(deny.scopeId());
            case PLATFORM_METADATA -> deny.companyId() == null && deny.scopeId() == null;
        };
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
    private static boolean bounded(Window window, DraftAction action) {
        return window != null && window.to() != null && (action != DraftAction.ROLE_DRAFT
                || portableTime(window.from()) && portableTime(window.to()));
    }
    static boolean portableTime(Instant time) {
        return time != null && !time.isBefore(MIN_TIME) && !time.isAfter(MAX_TIME) && time.getNano() % 1_000 == 0;
    }
    private static boolean within(Window inner, Window outer) {
        return !inner.from().isBefore(outer.from()) && !inner.to().isAfter(outer.to());
    }

    static List<String> copyProposedActions(List<String> actions) {
        return boundedCopy(actions, ORGANIZATION_WRITES.size(), String.class);
    }

    private static <T> List<T> boundedCopy(List<?> items, int max, Class<T> type) {
        if (items == null || items.size() > max) return null;
        var copy = new ArrayList<T>();
        for (Object item : items) {
            if (copy.size() == max || !type.isInstance(item)) return null;
            copy.add(type.cast(item));
        }
        return Collections.unmodifiableList(copy);
    }
}
