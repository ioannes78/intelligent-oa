package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationCommandAuthority.Action.*;
import static internal.intelligentoa.organization.OrganizationCommandAuthority.Decision.*;
import static internal.intelligentoa.organization.OrganizationRuleSnapshot.Publication.ACTIVE_IMMUTABLE_PUBLISHED;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.authorization.AuthorizationPolicy.Operation;
import internal.intelligentoa.authorization.AuthorizationPolicy.Rule;
import internal.intelligentoa.authorization.AuthorizationPolicy.Scope;
import internal.intelligentoa.authorization.AuthorizationPolicy.SubjectKind;
import internal.intelligentoa.authorization.AuthorizationPolicy.Window;
import internal.intelligentoa.organization.OrganizationCommandAuthority.*;
import internal.intelligentoa.organization.OrganizationRuleSnapshot.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class OrganizationRuleSnapshotTest {
    private static final UUID TENANT = id(1), ACCOUNT = id(2), PERSON = id(3), APPOINTMENT = id(4),
            COMPANY = id(5), DEPARTMENT = id(6), TARGET = id(7), FOREIGN = id(8);
    private static final VerifiedActor ACTOR = new VerifiedActor(TENANT, ACCOUNT, PERSON, APPOINTMENT, COMPANY,
            DEPARTMENT, new Epochs(1, 2, 3, 4, 5));
    private static final long REVISION = 72;
    private static final Instant NOW = Instant.parse("2026-12-30T11:00:00Z");
    private static final Window WINDOW = new Window(NOW.minusSeconds(1), NOW.plusSeconds(1));
    private static final Versioned ROLE = new Versioned(id(10), 0L), ACTION_VERSION = new Versioned(id(11), 1L),
            CONFIG = new Versioned(id(12), 2L), GRANT = new Versioned(id(13), 3L);
    private static final NaturalPerson REQUESTER = new NaturalPerson(TENANT, PERSON),
            APPROVER = new NaturalPerson(TENANT, id(14)), PUBLISHER = new NaturalPerson(TENANT, id(15));
    private static final String PURPOSE = "SYNTHETIC_MAINTENANCE", KIND = "SYNTHETIC_ORG";
    private static final Set<String> FIELDS = Set.of("name");

    @Test
    void eachCandidateNeedsACompleteExactGrantForEveryAction() {
        for (Action action : Action.values()) {
            Rule allow = rule(action, false, Scope.COMPANY);
            for (String candidate : List.of("R02", "R03", "R04")) {
                var grant = grant(action, candidate, allow);
                var result = normalize(action, List.of(grant), List.of());
                assertTrue(result.current());
                assertTrue(result.policyComplete());
                assertEquals(List.of(allow), result.rules());
                // Normalizing a grant supplies neither appointment placement nor a person intake scope.
                assertEquals(action == APPOINTMENT_CREATE || action == PERSON_CREATE ? DENY : ALLOW, decide(action, result));
                assertEquals(DENY, decide(action, normalize(action, List.of(), List.of())));
                assertRejected(action, snapshot(action, List.of(withGrantApproval(grant, null)), List.of()));
            }
            for (String notCandidate : List.of("R01", "R11", "R20", "r04", "R04 ")) {
                assertEquals(List.of(), normalize(action, List.of(grant(action, notCandidate, allow)), List.of()).rules());
            }
        }
        var personScope = rule(PERSON_CREATE, false, Scope.DEPARTMENT);
        var intakeRules = normalize(PERSON_CREATE, List.of(grant(PERSON_CREATE, "R04", personScope)), List.of());
        assertEquals(List.of(personScope), intakeRules.rules());
        assertEquals(DENY, decide(PERSON_CREATE, intakeRules));
        assertEquals(List.of(), normalize(ORG_UPDATE,
                List.of(grant(ORG_UPDATE, "R04", rule(ORG_UPDATE, false, Scope.DEPARTMENT))), List.of()).rules());
    }

    @Test
    void explicitDenialIsIndependentOfRoleApprovalsAndPositiveScopeCeiling() {
        var grant = grant(ORG_UPDATE, "R04", rule(ORG_UPDATE, false, Scope.COMPANY));
        var blocked = new DenyEvidence(key(ORG_UPDATE), rule(ORG_UPDATE, true, Scope.EXACT_RESOURCE));
        var staleRoleGrant = new GrantEvidence(grant.key(), grant.grant(), new PublishedRole(grant.key(), ROLE, "R20",
                Publication.INACTIVE), grant.action(), grant.configuration(), grant.grantApproval(), grant.configurationApproval(), WINDOW, GrantState.ACTIVE);
        assertEquals(ALLOW, decide(ORG_UPDATE, normalize(ORG_UPDATE, List.of(grant), List.of())));
        for (List<GrantEvidence> allGrants : List.of(List.<GrantEvidence>of(), List.of(staleRoleGrant), List.of(grant))) {
            var result = normalize(ORG_UPDATE, allGrants, List.of(blocked));
            assertTrue(result.policyComplete());
            assertSame(blocked.rule(), result.rules().get(0));
            assertEquals(DENY, decide(ORG_UPDATE, result));
        }
    }

    @Test
    void inactiveAndUnverifiedEvidenceCannotSupplyGrantsButDenialsRemain() {
        Action action = ACCOUNT_UPDATE;
        var grant = grant(action, "R02", rule(action, false, Scope.COMPANY));
        var deny = new DenyEvidence(grant.key(), rule(action, true, Scope.SELF));
        for (ActorState state : List.of(ActorState.INACTIVE, ActorState.UNVERIFIED)) {
            var result = OrganizationRuleSnapshot.normalize(ACTOR, action, new Snapshot(REVISION, ACTOR, action,
                    Coverage.COMPLETE, state, List.of(grant), List.of(deny)));
            assertFalse(result.current());
            assertTrue(result.policyComplete());
            assertEquals(List.of(deny.rule()), result.rules());
        }
        for (Publication state : Publication.values()) {
            if (state == ACTIVE_IMMUTABLE_PUBLISHED) continue;
            var role = new PublishedRole(grant.key(), ROLE, "R02", state);
            var publishedAction = new PublishedAction(grant.key(), ROLE, ACTION_VERSION, action, Operation.WRITE, state);
            var config = new PublishedConfiguration(grant.key(), CONFIG, ROLE, ACTION_VERSION, grant.configuration().rule(), state);
            for (var entry : List.of(
                    new GrantEvidence(grant.key(), GRANT, role, grant.action(), grant.configuration(), grant.grantApproval(), grant.configurationApproval(), WINDOW, GrantState.ACTIVE),
                    new GrantEvidence(grant.key(), GRANT, grant.role(), publishedAction, grant.configuration(), grant.grantApproval(), grant.configurationApproval(), WINDOW, GrantState.ACTIVE),
                    new GrantEvidence(grant.key(), GRANT, grant.role(), grant.action(), config, grant.grantApproval(), grant.configurationApproval(), WINDOW, GrantState.ACTIVE))) {
                assertNoGrants(action, entry);
            }
        }
        var a = grant.grantApproval();
        assertNoGrants(action, withGrantApproval(grant, new GrantApproval(grant.key(), a.approvalId(), GRANT, CONFIG,
                REQUESTER, APPROVER, ApprovalState.UNVERIFIED)));
        var c = grant.configurationApproval();
        assertNoGrants(action, withConfigApproval(grant, new ConfigurationApproval(grant.key(), c.approvalId(), CONFIG,
                APPROVER, PUBLISHER, ApprovalState.NOT_APPROVED)));
        var inactive = new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, false, action.code(), Operation.WRITE,
                KIND, Scope.COMPANY, null, COMPANY, Level.L2, PURPOSE, FIELDS, WINDOW, false);
        assertNoGrants(action, grant(action, "R02", inactive));
    }

    @Test
    void revokedExpiredAndUnverifiedGrantsDoNotSurviveAnActiveProjection() {
        Action action = ORG_UPDATE;
        var grant = grant(action, "R04", rule(action, false, Scope.COMPANY));
        var denial = new DenyEvidence(grant.key(), rule(action, true, Scope.EXACT_RESOURCE));
        for (GrantState state : List.of(GrantState.REVOKED, GrantState.EXPIRED, GrantState.UNVERIFIED)) {
            var result = normalize(action, List.of(withGrantLifecycle(grant, WINDOW, state)), List.of(denial));
            assertTrue(result.policyComplete());
            assertEquals(List.of(denial.rule()), result.rules());
            assertEquals(DENY, decide(action, result));
        }
        assertRejected(action, snapshot(action, List.of(withGrantLifecycle(grant, WINDOW, null)), List.of(denial)));
    }

    @Test
    void duplicateGrantIdsAndContradictoryPublishedRoleMetadataRejectTheBatch() {
        Action action = ORG_UPDATE;
        var active = grant(action, "R04", rule(action, false, Scope.COMPANY));
        var revoked = withGrantLifecycle(active, WINDOW, GrantState.REVOKED);
        assertRejected(action, snapshot(action, List.of(active, revoked), List.of()));
        var newer = withGrantIdentity(revoked, new Versioned(active.grant().id(), active.grant().version() + 1), revoked.role());
        assertRejected(action, snapshot(action, List.of(active, newer), List.of()));
        var changedRole = new PublishedRole(active.key(), ROLE, "R02", ACTIVE_IMMUTABLE_PUBLISHED);
        var differentGrant = new Versioned(id(30), 0L);
        assertRejected(action, snapshot(action, List.of(active, withGrantIdentity(active, differentGrant, changedRole)), List.of()));
        assertEquals(2, normalize(action, List.of(active, withGrantIdentity(active, differentGrant, active.role())), List.of()).rules().size());
    }

    @Test
    void validityAndPurposeMustBeExplicitAndCannotWidenGrantEvidence() {
        Action action = ORG_UPDATE;
        var grant = grant(action, "R04", rule(action, false, Scope.COMPANY));
        for (Window narrower : List.of(new Window(NOW, WINDOW.to()), new Window(WINDOW.from(), NOW))) {
            assertRejected(action, snapshot(action, List.of(withGrantLifecycle(grant, narrower, GrantState.ACTIVE)), List.of()));
        }
        assertRejected(action, snapshot(action, List.of(withGrantLifecycle(grant, null, GrantState.ACTIVE)), List.of()));
        var unbounded = new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, false, action.code(), Operation.WRITE,
                KIND, Scope.COMPANY, null, COMPANY, Level.L2, PURPOSE, FIELDS, new Window(WINDOW.from(), null), true);
        assertRejected(action, snapshot(action, List.of(grant(action, "R04", unbounded)), List.of()));
        var wider = new Window(WINDOW.from().minusSeconds(1), WINDOW.to().plusSeconds(1));
        assertEquals(ALLOW, decide(action, normalize(action, List.of(withGrantLifecycle(grant, wider, GrantState.ACTIVE)), List.of())));
        for (String purpose : List.of("", " ")) {
            var rule = new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, false, action.code(), Operation.WRITE,
                    KIND, Scope.COMPANY, null, COMPANY, Level.L2, purpose, FIELDS, WINDOW, true);
            assertRejected(action, snapshot(action, List.of(grant(action, "R04", rule)), List.of()));
        }
    }

    @Test
    void missingStaleTruncatedOrMixedSnapshotRejectsTheEntireAssignment() {
        Action action = ORG_CREATE;
        var grant = grant(action, "R03", rule(action, false, Scope.COMPANY));
        var grants = List.of(grant);
        var deny = new DenyEvidence(grant.key(), rule(action, true, Scope.EXACT_RESOURCE));
        var denials = List.of(deny);
        assertRejected(action, null);
        assertRejected(action, new Snapshot(null, ACTOR, action, Coverage.COMPLETE, ActorState.CURRENT, grants, denials));
        assertRejected(action, new Snapshot(-1L, ACTOR, action, Coverage.COMPLETE, ActorState.CURRENT, grants, denials));
        assertRejected(action, new Snapshot(REVISION, ACTOR, action, Coverage.INCOMPLETE, ActorState.CURRENT, grants, denials));
        assertRejected(action, new Snapshot(REVISION, ACTOR, action, null, ActorState.CURRENT, grants, denials));
        assertRejected(action, new Snapshot(REVISION, ACTOR, action, Coverage.COMPLETE, null, grants, denials));
        assertRejected(action, new Snapshot(REVISION, null, action, Coverage.COMPLETE, ActorState.CURRENT, grants, denials));
        var changed = new VerifiedActor(TENANT, ACCOUNT, PERSON, APPOINTMENT, COMPANY, DEPARTMENT, new Epochs(1, 2, 3, 4, 6));
        assertRejected(action, new Snapshot(REVISION, changed, action, Coverage.COMPLETE, ActorState.CURRENT, grants, denials));
        assertRejected(APPOINTMENT_CREATE, snapshot(action, grants, denials));
        assertRejected(action, snapshot(action, grants, null));
        assertRejected(action, snapshot(action, null, denials));
        assertRejected(action, snapshot(action, Arrays.asList(grant, null), denials));
        assertRejected(action, snapshot(action, grants, Arrays.asList(deny, null)));
        assertRejected(action, snapshot(action, grants, List.of(new DenyEvidence(null, deny.rule()))));
        assertRejected(action, snapshot(action, grants, List.of(new DenyEvidence(grant.key(), null))));
        assertRejected(action, snapshot(action, grants, List.of(new DenyEvidence(
                new SnapshotKey(REVISION + 1, TENANT, APPOINTMENT, action), deny.rule()))));
        var wrongRevision = new PublishedRole(new SnapshotKey(REVISION + 1, TENANT, APPOINTMENT, action),
                ROLE, "R03", ACTIVE_IMMUTABLE_PUBLISHED);
        assertRejected(action, snapshot(action, List.of(new GrantEvidence(grant.key(), GRANT, wrongRevision,
                grant.action(), grant.configuration(), grant.grantApproval(), grant.configurationApproval(), WINDOW, GrantState.ACTIVE)), denials));
        assertRejected(action, snapshot(action, grants, Collections.nCopies(OrganizationRuleSnapshot.MAX_RULES, deny)));
        assertEquals(OrganizationRuleSnapshot.MAX_RULES, normalize(action, grants, Collections.nCopies(OrganizationRuleSnapshot.MAX_RULES - 1, deny)).rules().size());
    }

    @Test
    void rejectsWrongRuleBindingsAndEffectsRatherThanDroppingTheRow() {
        Action action = APPOINTMENT_END;
        var grant = grant(action, "R04", rule(action, false, Scope.COMPANY));
        Rule deny = rule(action, true, Scope.COMPANY);
        for (Rule invalid : List.of(
                new Rule(FOREIGN, SubjectKind.HUMAN, APPOINTMENT, true, action.code(), Operation.WRITE, KIND,
                        Scope.COMPANY, null, COMPANY, Level.L2, "", Set.of(), WINDOW, true),
                new Rule(TENANT, SubjectKind.HUMAN, FOREIGN, true, action.code(), Operation.WRITE, KIND,
                        Scope.COMPANY, null, COMPANY, Level.L2, "", Set.of(), WINDOW, true),
                new Rule(TENANT, SubjectKind.SERVICE, APPOINTMENT, true, action.code(), Operation.WRITE, KIND,
                        Scope.COMPANY, null, COMPANY, Level.L2, "", Set.of(), WINDOW, true),
                new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, true, action.code(), Operation.READ, KIND,
                        Scope.COMPANY, null, COMPANY, Level.L2, "", Set.of(), WINDOW, true),
                rule(ACCOUNT_UPDATE, true, Scope.COMPANY), grant.configuration().rule())) {
            assertRejected(action, snapshot(action, List.of(grant), List.of(new DenyEvidence(grant.key(), invalid))));
        }
        assertRejected(action, snapshot(action, List.of(grant(action, "R04", deny)), List.of()));
    }

    @Test
    void approvalsMustBindTheirSeparateSubjectsAndDistinctSameTenantHumans() {
        Action action = PERSON_CREATE;
        var grant = grant(action, "R04", rule(action, false, Scope.COMPANY));
        var a = grant.grantApproval();
        var c = grant.configurationApproval();
        var wrongVersion = new Versioned(CONFIG.id(), CONFIG.version() + 1);
        for (GrantApproval invalid : List.of(
                new GrantApproval(a.key(), a.approvalId(), GRANT, CONFIG, REQUESTER, REQUESTER, ApprovalState.APPROVED),
                new GrantApproval(a.key(), a.approvalId(), GRANT, CONFIG, APPROVER, REQUESTER, ApprovalState.APPROVED),
                new GrantApproval(a.key(), a.approvalId(), GRANT, CONFIG, REQUESTER, new NaturalPerson(FOREIGN, APPROVER.personId()), ApprovalState.APPROVED),
                new GrantApproval(a.key(), a.approvalId(), GRANT, wrongVersion, REQUESTER, APPROVER, ApprovalState.APPROVED),
                new GrantApproval(a.key(), a.approvalId(), CONFIG, CONFIG, REQUESTER, APPROVER, ApprovalState.APPROVED))) {
            assertRejected(action, snapshot(action, List.of(withGrantApproval(grant, invalid)), List.of()));
        }
        for (ConfigurationApproval invalid : List.of(
                new ConfigurationApproval(c.key(), c.approvalId(), wrongVersion, APPROVER, PUBLISHER, ApprovalState.APPROVED),
                new ConfigurationApproval(c.key(), a.approvalId(), CONFIG, APPROVER, PUBLISHER, ApprovalState.APPROVED),
                new ConfigurationApproval(c.key(), c.approvalId(), CONFIG, PUBLISHER, PUBLISHER, ApprovalState.APPROVED),
                new ConfigurationApproval(c.key(), c.approvalId(), CONFIG, new NaturalPerson(FOREIGN, APPROVER.personId()), PUBLISHER, ApprovalState.APPROVED))) {
            assertRejected(action, snapshot(action, List.of(withConfigApproval(grant, invalid)), List.of()));
        }
        assertRejected(action, snapshot(action, List.of(withConfigApproval(grant, null)), List.of()));
    }

    @Test
    void inputsAndNormalizedRulesAreImmutableWithoutChangingEvaluatorConstraints() {
        Action action = ORG_UPDATE;
        var grant = grant(action, "R04", rule(action, false, Scope.COMPANY));
        var deny = new DenyEvidence(grant.key(), rule(action, true, Scope.EXACT_RESOURCE));
        var grants = new ArrayList<>(List.of(grant));
        var denials = new ArrayList<>(List.of(deny));
        var snapshot = snapshot(action, grants, denials);
        grants.clear();
        denials.clear();
        var assignment = OrganizationRuleSnapshot.normalize(ACTOR, action, snapshot);
        assertEquals(List.of(deny.rule(), grant.configuration().rule()), assignment.rules());
        assertThrows(UnsupportedOperationException.class, () -> snapshot.denials().clear());
        assertThrows(UnsupportedOperationException.class, () -> assignment.rules().clear());
        assertEquals(DENY, decide(action, assignment));
        var allowed = normalize(action, List.of(grant), List.of());
        assertEquals(ALLOW, decide(action, allowed));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command(action, PURPOSE, FIELDS), allowed, WINDOW.to()));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command(action, "WRONG_PURPOSE", FIELDS), allowed, NOW));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command(action, PURPOSE, Set.of("extra")), allowed, NOW));
    }

    private static GrantEvidence grant(Action action, String role, Rule rule) {
        var key = key(action);
        return new GrantEvidence(key, GRANT, new PublishedRole(key, ROLE, role, ACTIVE_IMMUTABLE_PUBLISHED),
                new PublishedAction(key, ROLE, ACTION_VERSION, action, Operation.WRITE, ACTIVE_IMMUTABLE_PUBLISHED),
                new PublishedConfiguration(key, CONFIG, ROLE, ACTION_VERSION, rule, ACTIVE_IMMUTABLE_PUBLISHED),
                new GrantApproval(key, id(20), GRANT, CONFIG, REQUESTER, APPROVER, ApprovalState.APPROVED),
                new ConfigurationApproval(key, id(21), CONFIG, APPROVER, PUBLISHER, ApprovalState.APPROVED),
                WINDOW, GrantState.ACTIVE);
    }

    private static GrantEvidence withGrantApproval(GrantEvidence g, GrantApproval approval) {
        return new GrantEvidence(g.key(), g.grant(), g.role(), g.action(), g.configuration(), approval,
                g.configurationApproval(), g.grantWindow(), g.state());
    }

    private static GrantEvidence withConfigApproval(GrantEvidence g, ConfigurationApproval approval) {
        return new GrantEvidence(g.key(), g.grant(), g.role(), g.action(), g.configuration(), g.grantApproval(),
                approval, g.grantWindow(), g.state());
    }

    private static GrantEvidence withGrantLifecycle(GrantEvidence g, Window window, GrantState state) {
        return new GrantEvidence(g.key(), g.grant(), g.role(), g.action(), g.configuration(), g.grantApproval(),
                g.configurationApproval(), window, state);
    }

    private static GrantEvidence withGrantIdentity(GrantEvidence g, Versioned grant, PublishedRole role) {
        var approval = g.grantApproval();
        return new GrantEvidence(g.key(), grant, role, g.action(), g.configuration(),
                new GrantApproval(g.key(), id(31), grant, approval.configuration(), approval.requester(), approval.approver(), approval.state()),
                g.configurationApproval(), g.grantWindow(), g.state());
    }

    private static SnapshotKey key(Action action) { return new SnapshotKey(REVISION, TENANT, APPOINTMENT, action); }

    private static Rule rule(Action action, boolean deny, Scope scope) {
        boolean account = action == ACCOUNT_UPDATE;
        return new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, deny, action.code(), Operation.WRITE, account ? "account" : KIND, scope,
                scope == Scope.EXACT_RESOURCE ? TARGET : scope == Scope.DEPARTMENT ? DEPARTMENT : null,
                COMPANY, Level.L2, deny ? "" : account ? "PM-05" : PURPOSE, deny ? Set.of() : account ? Set.of("state") : FIELDS, WINDOW, true);
    }

    private static Snapshot snapshot(Action action, List<GrantEvidence> grants, List<DenyEvidence> denials) {
        return new Snapshot(REVISION, ACTOR, action, Coverage.COMPLETE, ActorState.CURRENT, grants, denials);
    }

    private static Assignment normalize(Action action, List<GrantEvidence> grants, List<DenyEvidence> denials) {
        return OrganizationRuleSnapshot.normalize(ACTOR, action, snapshot(action, grants, denials));
    }

    private static void assertRejected(Action action, Snapshot snapshot) {
        var assignment = OrganizationRuleSnapshot.normalize(ACTOR, action, snapshot);
        assertFalse(assignment.current());
        assertFalse(assignment.policyComplete());
        assertTrue(assignment.rules().isEmpty());
        assertEquals(DENY, decide(action, assignment));
    }

    private static void assertNoGrants(Action action, GrantEvidence grant) {
        var result = normalize(action, List.of(grant), List.of());
        assertTrue(result.current());
        assertTrue(result.policyComplete());
        assertTrue(result.rules().isEmpty());
        assertEquals(DENY, decide(action, result));
    }

    private static Decision decide(Action action, Assignment assignment) {
        return OrganizationCommandAuthority.authorize(ACTOR, action == ACCOUNT_UPDATE
                ? command(action, "PM-05", Set.of("state")) : command(action, PURPOSE, FIELDS), assignment, NOW);
    }

    private static Command command(Action action, String purpose, Set<String> fields) {
        boolean account = action == ACCOUNT_UPDATE;
        var target = new Target(TENANT, TARGET, account ? "account" : KIND, COMPANY, DEPARTMENT, PERSON,
                Level.L2, true, true, fields);
        return new Command(action, purpose, target, account ? new OrganizationCommandAuthority.AccountImpact(List.of(target)) : NoDestination.INSTANCE);
    }

    private static UUID id(long value) { return new UUID(0, value); }
}
