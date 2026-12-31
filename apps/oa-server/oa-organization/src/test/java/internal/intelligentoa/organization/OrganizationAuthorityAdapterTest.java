package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationCommandAuthority.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.*;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class OrganizationAuthorityAdapterTest {
    private static final Actor ACTOR = new Actor(id(1), id(2), id(3), id(4), 2, 1, id(99));
    private static final UUID COMPANY = id(10), DEPT = id(11), OBJECT = id(20), PARENT = id(21);
    private static final VerifiedActor VERIFIED = new VerifiedActor(ACTOR.tenant(), ACTOR.account(), ACTOR.person(),
            ACTOR.appointment(), COMPANY, DEPT, new Epochs(1, 2, 3, 4, 5));
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final Rule RULE = new Rule(ACTOR.tenant(), SubjectKind.HUMAN, ACTOR.appointment(), false, "org.update",
            Operation.WRITE, "org", Scope.COMPANY, COMPANY, COMPANY, Level.L2, "org-maintenance", Set.of("parent"), new Window(NOW, null), true);
    private static final OrganizationCommands.UpdateOrg REQUEST = new OrganizationCommands.UpdateOrg(OBJECT, 2L,
            OrganizationTree.Kind.DEPARTMENT, PARENT, "SYN", "Synthetic");

    @Test
    void resolvedSourceAndRequestedParentAllowWithOneCompleteScopedGrant() throws SQLException {
        var source = new Source();
        var decision = new OrganizationAuthorityAdapter(source).decide(null, ACTOR, REQUEST, null);
        assertTrue(decision.allowed());
        assertEquals(52L, decision.policyVersion());
        assertEquals(0, source.visibilityChecks);
    }

    @Test
    void missingWrongSourceWrongParentOrWrongActionNeverAuthorizes() throws SQLException {
        var source = new Source(); var adapter = new OrganizationAuthorityAdapter(source);
        for (var command : List.of(new Command(Action.ORG_UPDATE, "org-maintenance", target(id(90)), source.command.destination()),
                new Command(Action.ORG_UPDATE, "org-maintenance", target(OBJECT), NoDestination.INSTANCE),
                new Command(Action.ORG_UPDATE, "org-maintenance", target(OBJECT), new RequiredDestination(target(id(90)))),
                new Command(Action.ORG_DEACTIVATE, "org-maintenance", target(OBJECT), source.command.destination()))) {
            source.command = command;
            assertFalse(adapter.decide(null, ACTOR, REQUEST, OBJECT).allowed());
        }
        assertEquals(0, source.visibilityChecks);
    }

    @Test
    void acceptsReplayOnlyIfExactEffectIsIndependentlyVisible() throws SQLException {
        var source = new Source(); var adapter = new OrganizationAuthorityAdapter(source);
        assertFalse(adapter.decide(null, ACTOR, REQUEST, OBJECT).allowed());
        assertEquals(1, source.visibilityChecks);
        source.visible = true;
        assertTrue(adapter.decide(null, ACTOR, REQUEST, OBJECT).allowed());
        var stale = new Actor(ACTOR.tenant(), ACTOR.account(), ACTOR.person(), ACTOR.appointment(), 1, 1, ACTOR.sessionId());
        assertFalse(adapter.decide(null, stale, REQUEST, OBJECT).allowed());
        assertEquals(2, source.visibilityChecks);
    }

    @Test void creationRequiresExactSameCompanyPlacementAndCompleteIndependentAuthority() throws SQLException {
        var req = new OrganizationCommands.CreateOrg(OrganizationTree.Kind.DEPARTMENT, COMPANY, PARENT, "SYN", "Synthetic");
        var fields = JdbcOrganizationPolicyTargets.DEPARTMENT_CREATE_FIELDS;
        var scope = new Target(ACTOR.tenant(), id(42), "org", COMPANY, PARENT, null, Level.L1, true, false, fields);
        var parent = new Target(ACTOR.tenant(), PARENT, "org", COMPANY, PARENT, null, Level.L2, true, false, Set.of("parent"));
        var exact = new Command(Action.ORG_CREATE, "PM-04", scope, new RequiredDestination(parent));
        var allow = new Rule(ACTOR.tenant(), SubjectKind.HUMAN, ACTOR.appointment(), false, "org.create", Operation.WRITE,
                "org", Scope.COMPANY, COMPANY, COMPANY, Level.L2, "PM-04", fields, new Window(NOW, null), true);
        var deny = new Rule(ACTOR.tenant(), SubjectKind.HUMAN, ACTOR.appointment(), true, "org.create", Operation.WRITE,
                "org", Scope.EXACT_RESOURCE, PARENT, COMPANY, Level.L2, "PM-04", Set.of("parent"), new Window(NOW, null), true);
        var source = new Source(); var adapter = new OrganizationAuthorityAdapter(source);
        source.command = exact; source.rules = List.of(allow);
        assertTrue(adapter.decide(null, ACTOR, req, null).allowed());
        assertFalse(adapter.decide(null, ACTOR, new OrganizationCommands.CreateOrg(OrganizationTree.Kind.DEPARTMENT,
                id(99), PARENT, "SYN", "Synthetic"), null).allowed());
        assertFalse(adapter.decide(null, ACTOR, new OrganizationCommands.CreateOrg(OrganizationTree.Kind.COMPANY,
                null, PARENT, "SYN", "Synthetic"), null).allowed());
        source.rules = List.of(allow, deny);
        assertFalse(adapter.decide(null, ACTOR, req, null).allowed());
        source.rules = List.of(allow);
        for (var proposed : List.of(new Command(Action.ORG_CREATE, "PM-04", scope, NoDestination.INSTANCE),
                new Command(Action.ORG_CREATE, "PM-04", scope, new RequiredDestination(target(id(91)))),
                new Command(Action.ORG_CREATE, "PM-04", parent, new RequiredDestination(parent)))) {
            source.command = proposed;
            assertFalse(adapter.decide(null, ACTOR, req, null).allowed());
        }
        assertEquals(0, source.visibilityChecks);
    }

    private static Target target(UUID id) {
        return new Target(ACTOR.tenant(), id, "org", COMPANY, DEPT, null, Level.L1, true, false, Set.of("parent"));
    }
    private static UUID id(long n) { return new UUID(0, n); }

    private static final class Source implements OrganizationAuthorityAdapter.Source {
        int visibilityChecks; boolean visible;
        List<Rule> rules = List.of(RULE);
        Command command = new Command(Action.ORG_UPDATE, "org-maintenance", target(OBJECT), new RequiredDestination(target(PARENT)));
        public OrganizationAuthorityAdapter.Evaluation load(Connection c, Actor actor, OrganizationCommands.Command input, UUID replayResource) {
            return new OrganizationAuthorityAdapter.Evaluation(VERIFIED, command,
                    new Assignment(VERIFIED, true, true, rules), NOW, 52L);
        }
        public boolean canSeeEffect(Connection c, Actor actor, OrganizationCommands.Command input, UUID replayResource,
                                    OrganizationAuthorityAdapter.Evaluation evaluation) {
            assertEquals(52L, evaluation.policyVersion());
            assertEquals(OBJECT, replayResource); visibilityChecks++; return visible;
        }
    }
}
