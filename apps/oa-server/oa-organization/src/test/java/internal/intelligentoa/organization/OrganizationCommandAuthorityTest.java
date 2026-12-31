package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationCommandAuthority.Action.*;
import static internal.intelligentoa.organization.OrganizationCommandAuthority.Decision.ALLOW;
import static internal.intelligentoa.organization.OrganizationCommandAuthority.Decision.DENY;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.authorization.AuthorizationPolicy.Operation;
import internal.intelligentoa.authorization.AuthorizationPolicy.Rule;
import internal.intelligentoa.authorization.AuthorizationPolicy.Scope;
import internal.intelligentoa.authorization.AuthorizationPolicy.SubjectKind;
import internal.intelligentoa.authorization.AuthorizationPolicy.Window;
import internal.intelligentoa.organization.OrganizationCommandAuthority.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class OrganizationCommandAuthorityTest {
    private static final UUID TENANT = id(1), ACCOUNT = id(2), PERSON = id(3), APPOINTMENT = id(4),
            COMPANY = id(5), DEPT = id(6), OTHER_DEPT = id(7), SOURCE = id(8), DESTINATION = id(9), OTHER = id(10);
    private static final Instant NOW = Instant.parse("2026-12-30T10:00:00Z");
    private static final Window VALID = new Window(NOW.minusSeconds(1), NOW.plusSeconds(1));
    private static final Epochs EPOCHS = new Epochs(1, 2, 3, 4, 5);
    private static final VerifiedActor ACTOR = actor(TENANT, ACCOUNT, PERSON, APPOINTMENT, COMPANY, DEPT, EPOCHS);
    private static final String PURPOSE = "SYN_ORG_MAINTENANCE";
    private static final String ORG_KIND = "SYN_ORG";
    private static final Set<String> FIELDS = Set.of("name", "parent");
    private static final Target ORG = target(TENANT, SOURCE, ORG_KIND, COMPANY, DEPT, true, FIELDS);
    private static final Target PARENT = target(TENANT, DESTINATION, ORG_KIND, COMPANY, OTHER_DEPT, true, FIELDS);
    private static final Set<String> ACCOUNT_FIELDS = Set.of("state");
    private static final Target ACCOUNT_TARGET = target(TENANT, ACCOUNT, "account", COMPANY, DEPT, true, ACCOUNT_FIELDS);

    @Test
    void acceptsOnlySevenExactWriteCodesAndRequiresIndependentGrantForEach() {
        assertEquals(Set.of("org.create", "org.update", "org.deactivate", "person.create", "account.update",
                "appointment.create", "appointment.end"), Arrays.stream(Action.values()).map(Action::code)
                .collect(Collectors.toSet()));
        for (Action action : Action.values()) {
            assertEquals(action, Action.fromCode(action.code()).orElseThrow());
            Target target = switch (action) {
                case ORG_CREATE, ORG_UPDATE, ORG_DEACTIVATE -> ORG;
                case PERSON_CREATE -> target(TENANT, PERSON, "SYN_PERSON", COMPANY, DEPT, true, FIELDS);
                case ACCOUNT_UPDATE -> ACCOUNT_TARGET;
                case APPOINTMENT_CREATE, APPOINTMENT_END ->
                        target(TENANT, APPOINTMENT, "SYN_APPOINTMENT", COMPANY, DEPT, true, FIELDS);
            };
            Command command = single(action, target);
            assertEquals(action == APPOINTMENT_CREATE || action == PERSON_CREATE ? DENY : ALLOW, decide(command, grant(action, target)), action.code());
            Action other = action == ORG_UPDATE ? ORG_CREATE : ORG_UPDATE;
            assertEquals(DENY, decide(command, grant(other, target)), action.code());
        }
        for (String rejected : Arrays.asList(null, "", "ORG.UPDATE", " org.update", "org.update\n", "org.move",
                "org.read", "person.read", "grant.activate", "tenant.configure")) {
            assertTrue(Action.fromCode(rejected).isEmpty());
        }
    }

    @Test
    void requiresCurrentIdentityAssignmentAndEveryEpoch() {
        Command command = single(ORG_UPDATE, ORG);
        List<Rule> rules = List.of(grant(ORG_UPDATE, ORG));
        for (VerifiedActor mismatch : List.of(
                actor(OTHER, ACCOUNT, PERSON, APPOINTMENT, COMPANY, DEPT, EPOCHS),
                actor(TENANT, OTHER, PERSON, APPOINTMENT, COMPANY, DEPT, EPOCHS),
                actor(TENANT, ACCOUNT, OTHER, APPOINTMENT, COMPANY, DEPT, EPOCHS),
                actor(TENANT, ACCOUNT, PERSON, OTHER, COMPANY, DEPT, EPOCHS),
                actor(TENANT, ACCOUNT, PERSON, APPOINTMENT, OTHER, DEPT, EPOCHS),
                actor(TENANT, ACCOUNT, PERSON, APPOINTMENT, COMPANY, OTHER, EPOCHS))) {
            assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command,
                    new Assignment(mismatch, true, true, rules), NOW));
        }
        for (Epochs changed : List.of(new Epochs(9, 2, 3, 4, 5), new Epochs(1, 9, 3, 4, 5),
                new Epochs(1, 2, 9, 4, 5), new Epochs(1, 2, 3, 9, 5), new Epochs(1, 2, 3, 4, 9))) {
            var stale = actor(TENANT, ACCOUNT, PERSON, APPOINTMENT, COMPANY, DEPT, changed);
            assertEquals(DENY, OrganizationCommandAuthority.authorize(stale, command, current(rules), NOW));
        }
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command,
                new Assignment(ACTOR, false, true, rules), NOW));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command,
                new Assignment(null, true, true, rules), NOW));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(null, command, current(rules), NOW));
        assertThrows(NullPointerException.class, () -> actor(TENANT, ACCOUNT, PERSON, null, COMPANY, DEPT, EPOCHS));
    }

    @Test
    void missingUntrustedAndIncompleteFactsDenyInsteadOfWideningScope() {
        Command command = single(ORG_UPDATE, ORG);
        Rule grant = grant(ORG_UPDATE, ORG);
        var rules = List.of(grant);
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command, null, NOW));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command, current(rules), null));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, null, current(rules), NOW));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command,
                new Assignment(ACTOR, true, false, rules), NOW));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, command, current(null), NOW));
        assertEquals(DENY, decide(command));
        assertEquals(DENY, decide(command, grant, null));
        assertEquals(DENY, decide(command, grant, rule(TENANT, SubjectKind.SERVICE, APPOINTMENT, false,
                ORG_UPDATE, Operation.WRITE, ORG, Scope.COMPANY, null, FIELDS, VALID)));
        assertEquals(DENY, decide(command, grant, rule(OTHER, SubjectKind.HUMAN, APPOINTMENT, false,
                ORG_UPDATE, Operation.WRITE, ORG, Scope.COMPANY, null, FIELDS, VALID)));
        assertEquals(DENY, decide(command, grant, rule(TENANT, SubjectKind.HUMAN, OTHER, false,
                ORG_UPDATE, Operation.WRITE, ORG, Scope.COMPANY, null, FIELDS, VALID)));
        assertEquals(DENY, decide(single(ORG_UPDATE, null), grant));
        assertEquals(DENY, decide(single(null, ORG), grant));
        assertEquals(DENY, decide(new Command(ORG_UPDATE, null, ORG, NoDestination.INSTANCE), grant));
        assertEquals(DENY, decide(new Command(ORG_UPDATE, PURPOSE, ORG, null), grant));
        assertEquals(DENY, decide(single(ORG_UPDATE, target(TENANT, SOURCE, ORG_KIND, COMPANY, DEPT, true, null)), grant));
        assertEquals(DENY, decide(single(ORG_UPDATE, target(TENANT, SOURCE, ORG_KIND, COMPANY, DEPT, false, FIELDS)), grant));
        assertEquals(DENY, decide(single(ORG_CREATE, target(TENANT, SOURCE, ORG_KIND, null, null, true, FIELDS)),
                grant(ORG_CREATE, ORG)));
    }

    @Test
    void moveNeedsCompleteAuthorizationOnBothSourceAndResolvedDestination() {
        Command move = move(ORG, PARENT);
        Rule grant = grant(ORG_UPDATE, ORG);
        Rule sourceDeny = scoped(true, ORG_UPDATE, ORG, Scope.EXACT_RESOURCE, SOURCE, Set.of());
        Rule destinationDeny = scoped(true, ORG_UPDATE, PARENT, Scope.EXACT_RESOURCE, DESTINATION, Set.of());
        assertEquals(ALLOW, decide(move, grant));
        assertEquals(DENY, decide(move, grant, sourceDeny));
        assertEquals(DENY, decide(move, grant, destinationDeny));
        assertEquals(ALLOW, decide(single(ORG_UPDATE, ORG), grant, destinationDeny));
        assertEquals(DENY, decide(move(ORG, null), grant));
        assertEquals(DENY, decide(move(null, PARENT), grant));
        Target foreignTenant = target(OTHER, DESTINATION, ORG_KIND, COMPANY, OTHER_DEPT, true, FIELDS);
        Target foreignCompany = target(TENANT, DESTINATION, ORG_KIND, OTHER, OTHER_DEPT, true, FIELDS);
        Target staleParent = target(TENANT, DESTINATION, ORG_KIND, COMPANY, OTHER_DEPT, false, FIELDS);
        assertEquals(DENY, decide(move(ORG, foreignTenant), grant));
        assertEquals(DENY, decide(move(ORG, foreignCompany), grant, grant(ORG_UPDATE, foreignCompany)));
        assertEquals(DENY, decide(move(ORG, staleParent), grant));
        Target differentKind = target(TENANT, DESTINATION, "SYN_PARENT_SCOPE", COMPANY, OTHER_DEPT, true, FIELDS);
        assertEquals(DENY, decide(move(ORG, differentKind), grant));
        assertEquals(DENY, decide(move(ORG, differentKind), grant(ORG_UPDATE, differentKind)));
        assertEquals(ALLOW, decide(move(ORG, differentKind), grant, grant(ORG_UPDATE, differentKind)));
    }

    @Test
    void policyKeepsActionScopePurposeFieldsAndValidityTogether() {
        Command command = single(ACCOUNT_UPDATE, ACCOUNT_TARGET);
        Rule wrongDepartment = scoped(false, ACCOUNT_UPDATE, ACCOUNT_TARGET, Scope.DEPARTMENT, OTHER_DEPT, ACCOUNT_FIELDS);
        Rule wrongAction = scoped(false, PERSON_CREATE, ACCOUNT_TARGET, Scope.DEPARTMENT, DEPT, ACCOUNT_FIELDS);
        Rule fieldA = scoped(false, ACCOUNT_UPDATE, ACCOUNT_TARGET, Scope.DEPARTMENT, DEPT, Set.of("name"));
        Rule fieldB = scoped(false, ACCOUNT_UPDATE, ACCOUNT_TARGET, Scope.DEPARTMENT, DEPT, Set.of("parent"));
        Rule allow = scoped(false, ACCOUNT_UPDATE, ACCOUNT_TARGET, Scope.DEPARTMENT, DEPT, ACCOUNT_FIELDS);
        assertEquals(DENY, decide(command, wrongDepartment, wrongAction));
        assertEquals(DENY, decide(command, fieldA, fieldB));
        assertEquals(ALLOW, decide(command, allow));
        assertEquals(DENY, decide(new Command(ACCOUNT_UPDATE, "SYN_UNRELATED", ACCOUNT_TARGET, command.destination()), allow));
        Decision expired = OrganizationCommandAuthority.authorize(ACTOR, command, current(List.of(allow)), VALID.to());
        assertEquals(DENY, expired);
        assertEquals(DENY, decide(command, rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, false,
                ACCOUNT_UPDATE, Operation.READ, ACCOUNT_TARGET, Scope.COMPANY, null, ACCOUNT_FIELDS, VALID)));
        var restricted = new Target(TENANT, ACCOUNT, ACCOUNT_TARGET.kind(), COMPANY, DEPT,
                PERSON, Level.L4, true, true, ACCOUNT_FIELDS);
        assertEquals(DENY, decide(single(ACCOUNT_UPDATE, restricted), allow));
        assertEquals(DENY, decide(command, allow,
                scoped(true, ACCOUNT_UPDATE, ACCOUNT_TARGET, Scope.COMPANY, null, ACCOUNT_FIELDS)));
    }

    @Test
    void pm04AndPm05CannotUseOutOfMatrixPositiveScopes() {
        assertEquals(DENY, decide(single(ORG_UPDATE, ORG), scoped(false, ORG_UPDATE, ORG, Scope.DEPARTMENT, DEPT, FIELDS)));
        for (Scope scope : List.of(Scope.SELF, Scope.EXACT_RESOURCE, Scope.PLATFORM_METADATA)) {
            assertEquals(DENY, decide(single(ACCOUNT_UPDATE, ACCOUNT_TARGET),
                    scoped(false, ACCOUNT_UPDATE, ACCOUNT_TARGET, scope, ACCOUNT, ACCOUNT_FIELDS)));
        }
        var explicitSelfDeny = scoped(true, ACCOUNT_UPDATE, ACCOUNT_TARGET, Scope.SELF, null, ACCOUNT_FIELDS);
        assertEquals(DENY, decide(single(ACCOUNT_UPDATE, ACCOUNT_TARGET), grant(ACCOUNT_UPDATE, ACCOUNT_TARGET), explicitSelfDeny));
    }

    @Test
    void authoritativeCollectionsCannotBeChangedAfterConstruction() {
        var fields = new HashSet<>(FIELDS);
        var target = target(TENANT, SOURCE, ORG_KIND, COMPANY, DEPT, true, fields);
        var rules = new ArrayList<>(List.of(scoped(false, ORG_UPDATE, ORG, Scope.COMPANY, null, Set.of("name"))));
        var assignment = current(rules);
        fields.clear();
        rules.add(grant(ORG_UPDATE, ORG));
        assertEquals(DENY, OrganizationCommandAuthority.authorize(ACTOR, single(ORG_UPDATE, target), assignment, NOW));
        assertEquals(FIELDS, target.fields());
        assertEquals(1, assignment.rules().size());
        assertThrows(UnsupportedOperationException.class, () -> target.fields().clear());
        assertThrows(UnsupportedOperationException.class, () -> assignment.rules().clear());
    }

    private static VerifiedActor actor(UUID tenant, UUID account, UUID person, UUID appointment, UUID company,
                                       UUID department, Epochs epochs) {
        return new VerifiedActor(tenant, account, person, appointment, company, department, epochs);
    }

    private static Target target(UUID tenant, UUID id, String kind, UUID company, UUID department, boolean current,
                                 Set<String> fields) {
        return new Target(tenant, id, kind, company, department, PERSON, Level.L2, current, true, fields);
    }

    private static Command single(Action action, Target target) {
        return action == ACCOUNT_UPDATE ? new Command(action, "PM-05", target, new AccountImpact(List.of(target)))
                : new Command(action, PURPOSE, target, NoDestination.INSTANCE);
    }

    private static Command move(Target source, Target destination) {
        return new Command(ORG_UPDATE, PURPOSE, source, new RequiredDestination(destination));
    }

    private static Assignment current(List<Rule> rules) { return new Assignment(ACTOR, true, true, rules); }

    private static Decision decide(Command command, Rule... rules) {
        return OrganizationCommandAuthority.authorize(ACTOR, command, current(Arrays.asList(rules)), NOW);
    }

    private static Rule grant(Action action, Target target) {
        return scoped(false, action, target, Scope.COMPANY, null, target.fields());
    }

    private static Rule scoped(boolean deny, Action action, Target target, Scope scope, UUID scopeId, Set<String> fields) {
        return rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, deny, action, Operation.WRITE, target, scope, scopeId, fields, VALID);
    }

    private static Rule rule(UUID tenant, SubjectKind subject, UUID principal, boolean deny, Action action,
                             Operation operation, Target target, Scope scope, UUID scopeId, Set<String> fields, Window window) {
        return new Rule(tenant, subject, principal, deny, action.code(), operation, target.kind(), scope, scopeId,
                target.companyId(), Level.L2, action == ACCOUNT_UPDATE ? "PM-05" : PURPOSE, fields, window, true);
    }

    private static UUID id(long value) { return new UUID(0, value); }
}
