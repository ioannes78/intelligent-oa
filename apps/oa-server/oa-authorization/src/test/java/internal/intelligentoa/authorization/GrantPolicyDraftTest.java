package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantPolicyDraft.DraftAction.POLICY_DRAFT;
import static internal.intelligentoa.authorization.GrantPolicyDraft.DraftAction.ROLE_DRAFT;
import static internal.intelligentoa.authorization.GrantPolicyDraft.Result.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import internal.intelligentoa.authorization.AuthorizationPolicy.*;
import internal.intelligentoa.authorization.GrantPolicyDraft.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class GrantPolicyDraftTest {
    private static final UUID TENANT = id(1), COMPANY = id(2), DEPARTMENT = id(3), PERSON = id(4),
            APPOINTMENT = id(5), DRAFT = id(6), CAPABILITY = id(7), APPROVER = id(8), OTHER = id(9);
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");
    private static final Window ACTIVE = new Window(NOW, NOW.plusSeconds(60));
    private static final Context HUMAN = new Context(TENANT, APPOINTMENT, SubjectKind.HUMAN, PERSON, COMPANY, DEPARTMENT, true);
    private static final DraftRef REF = new DraftRef(TENANT, DRAFT, 1);
    private static final DraftScope S2 = new DraftScope(TENANT, COMPANY, Scope.COMPANY);
    private static final Set<String> FIELDS = Set.of("code", "actions", "scope", "conditions");
    private static final List<String> WRITES = List.of("org.create", "org.update", "org.deactivate", "person.create",
            "account.update", "appointment.create", "appointment.end");
    private static final Draft ROLE = draft(Kind.ROLE, List.of("org.update"));

    @Test
    void recognizesOnlyTheExactLimitedOrganizationWrites() {
        for (String write : WRITES) assertEquals(VALID_DRAFT, decide(draft(Kind.ROLE, List.of(write))), write);
        assertEquals(VALID_DRAFT, decide(draft(Kind.ROLE, WRITES)));
        for (String action : List.of("org.*", "org.update ", "ORG.UPDATE", "org.read", "person.read", "org.archive",
                "role.draft", "policy.draft", "grant.approve", "grant.activate", "grant.revoke", "share.approve",
                "task.final_decide", "payment.record", "seal.execute_record", "signature.execute", "model.call", "tool.call",
                "agent.run", "candidate.write", "evidence.read")) {
            assertEquals(UNSUPPORTED_DRAFT, decide(draft(Kind.ROLE, List.of(action))), action);
        }
        assertEquals(INVALID_DRAFT, decide(draft(Kind.ROLE, List.of())));
        assertEquals(INVALID_DRAFT, decide(draft(Kind.ROLE, List.of("org.create", "org.create"))));
        assertEquals(INVALID_DRAFT, decide(draft(Kind.ROLE, Arrays.asList("org.create", null))));
        assertEquals(INVALID_DRAFT, decide(draft(Kind.ROLE, Arrays.asList(new String[8]))));
    }

    @Test
    void separatesRegisteredDraftActionsAndPolicyKinds() {
        for (Kind kind : List.of(Kind.DENY_POLICY, Kind.SCOPE_POLICY)) {
            Draft policy = draft(kind, List.of("appointment.end"));
            assertEquals(VALID_DRAFT, decide(policy));
            assertEquals(INVALID_DRAFT, validate(ROLE_DRAFT, HUMAN, policy, capability(policy), delegation(policy), NOW));
            assertEquals(UNVERIFIED_CAPABILITY,
                    validate(POLICY_DRAFT, HUMAN, policy, capability(ROLE), delegation(policy), NOW));
        }
        assertEquals(INVALID_DRAFT, validate(POLICY_DRAFT, HUMAN, ROLE, capability(ROLE), delegation(ROLE), NOW));
        var policy = draft(Kind.DENY_POLICY, List.of("org.update"));
        var scopePolicy = draft(Kind.SCOPE_POLICY, policy.actions());
        assertEquals(UNVERIFIED_CAPABILITY,
                validate(POLICY_DRAFT, HUMAN, policy, capability(scopePolicy), delegation(policy), NOW));
    }

    @Test
    void rejectsMissingStaleServiceOrUnderspecifiedCapability() {
        assertEquals(UNVERIFIED_CAPABILITY, validate(ROLE_DRAFT, HUMAN, ROLE, null, delegation(ROLE), NOW));
        Context service = new Context(TENANT, APPOINTMENT, SubjectKind.SERVICE, null, COMPANY, null, true);
        Context stale = new Context(TENANT, APPOINTMENT, SubjectKind.HUMAN, PERSON, COMPANY, DEPARTMENT, false);
        for (Context actor : List.of(service, stale, new Context(TENANT, OTHER, SubjectKind.HUMAN, PERSON, COMPANY, DEPARTMENT, true))) {
            assertEquals(UNVERIFIED_CAPABILITY, validate(ROLE_DRAFT, actor, ROLE, capability(ROLE), delegation(ROLE), NOW));
        }
        assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE,
                capability(ROLE, resource(ROLE), Candidate.R04, null, rule(ROLE, false, FIELDS, ACTIVE), List.of(), false)));
        assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE,
                capability(ROLE, resource(ROLE), Candidate.R04, null, null, List.of(), true)));
        assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE,
                capability(ROLE, resource(ROLE), null, null, rule(ROLE, false, FIELDS, ACTIVE), List.of(), true)));
        for (Set<String> fields : List.of(Set.of("code", "actions", "scope"),
                Set.of("code", "actions", "scope", "conditions", "approvedBy"), Set.<String>of())) {
            assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE,
                    capability(ROLE, resource(ROLE), Candidate.R04, null, rule(ROLE, false, fields, ACTIVE), List.of(), true)));
        }
    }

    @Test
    void requiresAnIndependentR02OrR03ApprovalBoundToTheActionAndCapability() {
        for (Candidate candidate : List.of(Candidate.R02, Candidate.R03)) {
            var allow = rule(ROLE, false, FIELDS, ACTIVE);
            assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE, capability(ROLE, resource(ROLE), candidate, null, allow, List.of(), true)));
            assertEquals(VALID_DRAFT, decide(ROLE, capability(ROLE, resource(ROLE), candidate,
                    approval(candidate, ROLE_DRAFT, CAPABILITY, PERSON, APPROVER, ACTIVE), allow, List.of(), true)));
            for (CandidateApproval approval : List.of(
                    approval(candidate, POLICY_DRAFT, CAPABILITY, PERSON, APPROVER, ACTIVE),
                    approval(candidate, ROLE_DRAFT, OTHER, PERSON, APPROVER, ACTIVE),
                    approval(candidate, ROLE_DRAFT, CAPABILITY, PERSON, PERSON, ACTIVE),
                    approval(candidate, ROLE_DRAFT, CAPABILITY, OTHER, PERSON, ACTIVE),
                    approval(candidate, ROLE_DRAFT, CAPABILITY, APPROVER, APPROVER, ACTIVE),
                    approval(candidate, ROLE_DRAFT, CAPABILITY, PERSON, APPROVER, new Window(NOW.minusSeconds(1), NOW)))) {
                assertEquals(UNVERIFIED_CAPABILITY,
                        decide(ROLE, capability(ROLE, resource(ROLE), candidate, approval, allow, List.of(), true)));
            }
        }
    }

    @Test
    void respectsExplicitDenialsEvenWhenAnExactCapabilityExists() {
        var allow = rule(ROLE, false, FIELDS, ACTIVE);
        for (Set<String> fields : List.of(Set.of("conditions"), Set.<String>of())) {
            var deny = rule(ROLE, true, fields, ACTIVE);
            assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE,
                    capability(ROLE, resource(ROLE), Candidate.R04, null, allow, List.of(deny), true)));
        }
        var expired = rule(ROLE, true, Set.of(), new Window(NOW.minusSeconds(1), NOW));
        assertEquals(VALID_DRAFT, decide(ROLE,
                capability(ROLE, resource(ROLE), Candidate.R04, null, allow, List.of(expired), true)));
        assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE,
                capability(ROLE, resource(ROLE), Candidate.R04, null, allow, List.of(allow), true)));
    }

    @Test
    void checksDraftIdentityVersionAndSameCompanyWithoutDefaultRoots() {
        assertEquals(INVALID_DRAFT, decide(changed(ROLE, new DraftRef(TENANT, DRAFT, 0), S2)));
        assertEquals(INVALID_DRAFT, decide(changed(ROLE, new DraftRef(TENANT, id(0), 1), S2)));
        assertEquals(INVALID_DRAFT, decide(changed(ROLE, new DraftRef(OTHER, DRAFT, 1), S2)));
        assertEquals(UNVERIFIED_CAPABILITY, decide(changed(ROLE, new DraftRef(TENANT, DRAFT, 2), S2), capability(ROLE)));
        assertEquals(UNVERIFIED_CAPABILITY, decide(changed(ROLE, new DraftRef(TENANT, OTHER, 1), S2), capability(ROLE)));
        assertEquals(UNVERIFIED_CAPABILITY, decide(changed(ROLE, new DraftRef(OTHER, DRAFT, 1),
                new DraftScope(OTHER, COMPANY, Scope.COMPANY))));
        assertEquals(UNVERIFIED_CAPABILITY, decide(changed(ROLE, REF, new DraftScope(TENANT, OTHER, Scope.COMPANY))));
        assertEquals(INVALID_DRAFT, decide(changed(ROLE, REF, new DraftScope(TENANT, null, Scope.COMPANY))));
        for (Scope unsupported : List.of(Scope.SELF, Scope.DEPARTMENT, Scope.EXACT_RESOURCE, Scope.PLATFORM_METADATA)) {
            assertEquals(UNSUPPORTED_DRAFT, decide(changed(ROLE, REF, new DraftScope(TENANT, COMPANY, unsupported))));
        }
        for (Resource invalid : List.of(
                new Resource(TENANT, DRAFT, "role_version", null, null, null, Level.L1, true, true, false, false),
                new Resource(OTHER, DRAFT, "role_version", COMPANY, null, null, Level.L1, true, false, false, false),
                new Resource(TENANT, DRAFT, "role_version", OTHER, null, null, Level.L1, true, false, false, false),
                new Resource(TENANT, DRAFT, "role_version", COMPANY, null, null, Level.L1, false, false, false, false))) {
            assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE,
                    capability(ROLE, invalid, Candidate.R04, null, rule(ROLE, false, FIELDS, ACTIVE), List.of(), true)));
        }
    }

    @Test
    void requiresSeparateDelegationForTheExactImmutableProposal() {
        assertEquals(UNVERIFIED_DELEGATION, validate(ROLE_DRAFT, HUMAN, ROLE, capability(ROLE), null, NOW));
        for (Draft changed : List.of(draft(Kind.ROLE, List.of("org.deactivate")),
                new Draft(REF, Kind.ROLE, "another-code", ROLE.actions(), S2, ROLE.conditions()),
                conditions(ROLE, "OTHER_USE", ACTIVE), conditions(ROLE, "ORG_MAINTENANCE", new Window(NOW, NOW.plusSeconds(5))))) {
            assertEquals(UNVERIFIED_DELEGATION, validate(ROLE_DRAFT, HUMAN, changed, capability(ROLE), delegation(ROLE), NOW));
        }
        var mutable = new ArrayList<>(ROLE.actions());
        var immutable = draft(Kind.ROLE, mutable);
        mutable.add("grant.activate");
        assertEquals(VALID_DRAFT, decide(immutable));
        for (String invalid : List.of(" ", "bad code", "x".repeat(65))) {
            assertEquals(INVALID_DRAFT, decide(new Draft(REF, Kind.ROLE, invalid, ROLE.actions(), S2, ROLE.conditions())));
            assertEquals(INVALID_DRAFT, decide(conditions(ROLE, invalid, ACTIVE)));
        }
    }

    @Test
    void enforcesFiniteHalfOpenEvidenceAndProposalWindows() {
        assertEquals(VALID_DRAFT, validate(ROLE_DRAFT, HUMAN, ROLE, capability(ROLE), delegation(ROLE), NOW));
        assertEquals(VALID_DRAFT, validate(ROLE_DRAFT, HUMAN, ROLE, capability(ROLE), delegation(ROLE), ACTIVE.to().minusNanos(1)));
        assertEquals(INVALID_DRAFT, validate(ROLE_DRAFT, HUMAN, ROLE, capability(ROLE), delegation(ROLE), ACTIVE.to()));
        assertEquals(UNVERIFIED_CAPABILITY, validate(ROLE_DRAFT, HUMAN, ROLE, capability(ROLE), delegation(ROLE), NOW.minusNanos(1)));
        assertEquals(INVALID_DRAFT, decide(conditions(ROLE, "ORG_MAINTENANCE", new Window(NOW, null))));
        for (Window rejected : List.of(new Window(NOW.plusNanos(1), ACTIVE.to()), new Window(NOW, ACTIVE.to().minusNanos(1)),
                new Window(NOW.minusSeconds(1), NOW), new Window(NOW, null))) {
            assertEquals(UNVERIFIED_DELEGATION, validate(ROLE_DRAFT, HUMAN, ROLE, capability(ROLE),
                    new VerifiedDelegation(HUMAN, id(10), ROLE, rejected), NOW));
        }
        var future = conditions(ROLE, "ORG_MAINTENANCE", new Window(NOW.plusSeconds(1), ACTIVE.to()));
        assertEquals(VALID_DRAFT, decide(future)); // A future proposal is not an active permission.
        var expiredAllow = rule(ROLE, false, FIELDS, new Window(NOW.minusSeconds(1), NOW));
        assertEquals(UNVERIFIED_CAPABILITY, decide(ROLE,
                capability(ROLE, resource(ROLE), Candidate.R04, null, expiredAllow, List.of(), true)));
    }

    private static Result decide(Draft draft) { return decide(draft, capability(draft)); }
    private static Result decide(Draft draft, VerifiedCapability capability) {
        return validate(action(draft), HUMAN, draft, capability, delegation(draft), NOW);
    }
    private static Result validate(DraftAction action, Context actor, Draft draft, VerifiedCapability capability,
                                   VerifiedDelegation delegation, Instant now) {
        return GrantPolicyDraft.validate(action, actor, draft, capability, delegation, now);
    }
    private static Draft draft(Kind kind, List<String> actions) {
        return new Draft(REF, kind, "org-maintainer", actions, S2, new Conditions("ORG_MAINTENANCE", ACTIVE));
    }
    private static Draft conditions(Draft draft, String purpose, Window window) {
        return new Draft(draft.ref(), draft.kind(), draft.code(), draft.actions(), draft.scope(), new Conditions(purpose, window));
    }
    private static Draft changed(Draft draft, DraftRef ref, DraftScope scope) {
        return new Draft(ref, draft.kind(), draft.code(), draft.actions(), scope, draft.conditions());
    }
    private static VerifiedCapability capability(Draft draft) {
        return capability(draft, resource(draft), Candidate.R04, null, rule(draft, false, FIELDS, ACTIVE), List.of(), true);
    }
    private static VerifiedCapability capability(Draft draft, Resource resource, Candidate candidate,
                                                 CandidateApproval approval, Rule allow, List<Rule> denials, boolean complete) {
        return new VerifiedCapability(HUMAN, draft.ref(), resource, CAPABILITY, candidate, approval, allow, denials, complete);
    }
    private static CandidateApproval approval(Candidate candidate, DraftAction action, UUID capability, UUID requester,
                                               UUID approver, Window window) {
        return new CandidateApproval(id(11), capability, TENANT, APPOINTMENT, action, candidate, requester, approver, window);
    }
    private static VerifiedDelegation delegation(Draft draft) { return new VerifiedDelegation(HUMAN, id(10), draft, ACTIVE); }
    private static Resource resource(Draft draft) {
        return new Resource(TENANT, draft.ref().draftId(), resourceKind(draft), COMPANY, null, null, Level.L2,
                true, false, false, false);
    }
    private static Rule rule(Draft draft, boolean deny, Set<String> fields, Window window) {
        return new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, deny, draft.kind() == Kind.ROLE ? "role.draft" : "policy.draft",
                Operation.WRITE, resourceKind(draft), Scope.COMPANY, null, COMPANY, Level.L2, deny ? "" : "PM-06",
                fields, window, true);
    }
    private static DraftAction action(Draft draft) { return draft.kind() == Kind.ROLE ? ROLE_DRAFT : POLICY_DRAFT; }
    private static String resourceKind(Draft draft) {
        return switch (draft.kind()) {
            case ROLE -> "role_version";
            case DENY_POLICY -> "deny_policy";
            case SCOPE_POLICY -> "scope_rule";
        };
    }
    private static UUID id(long value) { return new UUID(0L, value); }
}
