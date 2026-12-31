package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationCommandAuthority.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.authorization.AuthorizationPolicy.Operation;
import internal.intelligentoa.authorization.AuthorizationPolicy.Rule;
import internal.intelligentoa.authorization.AuthorizationPolicy.Scope;
import internal.intelligentoa.authorization.AuthorizationPolicy.SubjectKind;
import internal.intelligentoa.authorization.AuthorizationPolicy.Window;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class OrganizationAccountImpactTest {
    private static final UUID TENANT = id(1), ACCOUNT = id(2), OWNER = id(3), APPOINTMENT = id(4), COMPANY = id(5);
    private static final UUID A = id(6), B = id(7), C = id(8), OTHER = id(9);
    private static final Instant NOW = Instant.parse("2026-12-30T12:00:00Z");
    private static final VerifiedActor ACTOR = new VerifiedActor(TENANT, id(10), id(11), APPOINTMENT, COMPANY, A,
            new Epochs(0, 0, 0, 0, 0));
    private static final Target FIRST = scoped(COMPANY, A), SECOND = scoped(COMPANY, B);

    @Test void everyAffectedDepartmentRequiresACompleteGrantWhileCompanyGrantCoversAll() {
        var command = account(FIRST, FIRST, SECOND);
        assertEquals(Decision.DENY, decide(command, dept(A, false, Set.of("state"))));
        assertEquals(Decision.DENY, decide(command, dept(B, false, Set.of("state"))));
        assertEquals(Decision.ALLOW, decide(command, dept(A, false, Set.of("state")), dept(B, false, Set.of("state"))));
        assertEquals(Decision.ALLOW, decide(command, company(COMPANY)));
        assertEquals(Decision.DENY, decide(command, dept(A, false, Set.of("state")), dept(B, false, Set.of("otherField"))));
    }

    @Test void aDenyInAnyAffectedDepartmentOverridesBroadGrantButUnrelatedDenialDoesNot() {
        var command = account(FIRST, FIRST, SECOND);
        assertEquals(Decision.DENY, decide(command, company(COMPANY), dept(B, true, Set.of("state"))));
        assertEquals(Decision.DENY, decide(command, company(COMPANY), dept(B, true, Set.of())));
        assertEquals(Decision.ALLOW, decide(command, company(COMPANY), dept(C, true, Set.of("state"))));
    }

    @Test void accountSpanningCompaniesCannotBeAuthorizedEvenWithTwoCompanyGrants() {
        var outside = scoped(OTHER, B);
        assertEquals(Decision.DENY, decide(account(FIRST, FIRST, outside), company(COMPANY), company(OTHER)));
        assertEquals(Decision.DENY, decide(account(outside, outside), company(OTHER)));
    }

    @Test void missingOrMalformedImpactCannotDowngradeToPrimaryOnly() {
        for (Placement placement : List.of(NoDestination.INSTANCE, new RequiredDestination(FIRST), new AccountImpact(List.of()),
                new AccountImpact(List.of(SECOND)), new AccountImpact(List.of(FIRST, FIRST)))) {
            assertEquals(Decision.DENY, decide(new Command(Action.ACCOUNT_UPDATE, "PM-05", FIRST, placement), company(COMPANY)));
        }
        var oversized = new ArrayList<Target>(); oversized.add(FIRST);
        for (int i = 0; i < MAX_ACCOUNT_SCOPES; i++) oversized.add(scoped(COMPANY, id(300L+i)));
        assertEquals(Decision.DENY, decide(new Command(Action.ACCOUNT_UPDATE, "PM-05", FIRST, new AccountImpact(oversized)), company(COMPANY)));
    }

    @Test void targetMustBeSameTenantAccountOwnerAndClassifiedStateOnly() {
        for (var bad : List.of(new Target(OTHER, ACCOUNT, "account", COMPANY, B, OWNER, Level.L3, true, true, Set.of("state")),
                new Target(TENANT, OTHER, "account", COMPANY, B, OWNER, Level.L3, true, true, Set.of("state")),
                new Target(TENANT, ACCOUNT, "account", COMPANY, B, OTHER, Level.L3, true, true, Set.of("state")),
                new Target(TENANT, ACCOUNT, "account", COMPANY, B, OWNER, null, true, false, Set.of("state")),
                new Target(TENANT, ACCOUNT, "account", COMPANY, B, OWNER, Level.L3, true, true, Set.of()),
                new Target(TENANT, ACCOUNT, "account", COMPANY, B, OWNER, Level.L3, false, false, Set.of("state")))) {
            assertEquals(Decision.DENY, decide(account(FIRST, FIRST, bad), company(COMPANY)));
        }
        assertEquals(Decision.DENY, authorize(ACTOR, account(FIRST, FIRST), new Assignment(ACTOR, true, false, List.of(company(COMPANY))), NOW));
    }

    private static Target scoped(UUID company, UUID department) {
        return new Target(TENANT, ACCOUNT, "account", company, department, OWNER, Level.L3, true, true, Set.of("state"));
    }
    private static Command account(Target primary, Target... scopes) {
        return new Command(Action.ACCOUNT_UPDATE, "PM-05", primary, new AccountImpact(List.of(scopes)));
    }
    private static Rule dept(UUID department, boolean deny, Set<String> fields) {
        return rule(COMPANY, Scope.DEPARTMENT, department, deny, fields);
    }
    private static Rule company(UUID company) { return rule(company, Scope.COMPANY, company, false, Set.of("state")); }
    private static Rule rule(UUID co, Scope scope, UUID scopeId, boolean deny, Set<String> fields) {
        return new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, deny, "account.update", Operation.WRITE, "account", scope,
                scopeId, co, Level.L3, "PM-05", fields, new Window(NOW.minusSeconds(1), NOW.plusSeconds(1)), true);
    }
    private static Decision decide(Command cmd, Rule... rules) {
        return authorize(ACTOR, cmd, new Assignment(ACTOR, true, true, List.of(rules)), NOW);
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
