package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.organization.OrganizationAuthorityAdapter.Evaluation;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Action;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Epochs;
import internal.intelligentoa.organization.OrganizationCommandAuthority.NoDestination;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommandAuthority.VerifiedActor;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.DeactivateOrg;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class LockedOrganizationAuthoritySourceTest {
    private static final Actor ACTOR = new Actor(id(1), id(2), id(3), id(4), 5, 6, id(7));
    private static final VerifiedActor VERIFIED = new VerifiedActor(id(1), id(2), id(3), id(4), id(8), id(9), new Epochs(6, 5, 4, 3, 2));
    private static final DeactivateOrg REQUEST = new DeactivateOrg(id(8), 0L, OrganizationTree.Kind.COMPANY);
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private final Connection db = connection(false);

    @Test void actorMismatchAndUnboundTransactionNeverReachPolicyStore() {
        var source = source((c, actor) -> new LockedOrganizationAuthoritySource.ActorEvidence(null, ACTOR.sessionId(), NOW),
                (c, actor, action) -> { throw new AssertionError("unverified actor"); });
        assertThrows(SQLException.class, () -> source.load(db, ACTOR, REQUEST, null));
        assertThrows(SQLException.class, () -> source.load(connection(true), ACTOR, REQUEST, null));
    }

    @Test void missingVersionOrWrongActionCannotSupplyAuditDecisionRevision() {
        var noRevision = source((c, a) -> identity(), (c, a, action) -> snapshot(null, action,
                OrganizationRuleSnapshot.Coverage.COMPLETE));
        var wrongAction = source((c, a) -> identity(), (c, a, action) -> snapshot(40L, Action.ORG_UPDATE,
                OrganizationRuleSnapshot.Coverage.COMPLETE));
        assertThrows(SQLException.class, () -> noRevision.load(db, ACTOR, REQUEST, null));
        assertThrows(SQLException.class, () -> wrongAction.load(db, ACTOR, REQUEST, null));
    }

    @Test void incompleteAndEmptyPolicySnapshotsDenyWithoutLookingUpRequestedObject() throws SQLException {
        for (var coverage : OrganizationRuleSnapshot.Coverage.values()) {
            var source = source((c, a) -> { assertSame(db, c); assertSame(ACTOR, a); return identity(); },
                    (c, a, action) -> {
                        assertSame(db, c); assertEquals(identity(), a); assertEquals(Action.ORG_DEACTIVATE, action);
                        return snapshot(77L, action, coverage);
                    });
            var decision = new OrganizationAuthorityAdapter(source).decide(db, ACTOR, REQUEST, null);
            assertFalse(decision.allowed()); assertEquals(77L, decision.policyVersion());
        }
    }

    @Test void visibilityRejectsOtherObjectBeforeIndependentReadPolicy() throws SQLException {
        var checks = new AtomicInteger();
        var source = new LockedOrganizationAuthoritySource(targets(), (c, a) -> identity(), (c, a, x) -> null,
                (c, a, cmd, resource, eval) -> { checks.incrementAndGet(); assertSame(db, c); return true; });
        var primary = new Target(id(1), id(8), "org", id(8), null, null, Level.L1, true, false, Set.of("state"));
        var command = new OrganizationCommandAuthority.Command(Action.ORG_DEACTIVATE, "PM-04", primary, NoDestination.INSTANCE);
        var eval = new Evaluation(VERIFIED, command, null, NOW, 77);
        assertFalse(source.canSeeEffect(db, ACTOR, REQUEST, id(99), eval));
        assertEquals(0, checks.get());
        assertTrue(source.canSeeEffect(db, ACTOR, REQUEST, id(8), eval));
        assertEquals(1, checks.get());
    }

    private static LockedOrganizationAuthoritySource source(LockedOrganizationAuthoritySource.CurrentActor actors,
            LockedOrganizationAuthoritySource.Policies policies) {
        return new LockedOrganizationAuthoritySource(targets(), actors, policies,
                (c, a, cmd, resource, evaluation) -> { throw new AssertionError("unexpected read check"); });
    }
    private static JdbcOrganizationPolicyTargets targets() {
        return new JdbcOrganizationPolicyTargets((c, a, kind, id) -> { throw new AssertionError("unexpected classification"); });
    }
    private static LockedOrganizationAuthoritySource.ActorEvidence identity() {
        return new LockedOrganizationAuthoritySource.ActorEvidence(VERIFIED, ACTOR.sessionId(), NOW);
    }
    private static OrganizationRuleSnapshot.Snapshot snapshot(Long revision, Action action, OrganizationRuleSnapshot.Coverage coverage) {
        return new OrganizationRuleSnapshot.Snapshot(revision, VERIFIED, action, coverage,
                OrganizationRuleSnapshot.ActorState.CURRENT, List.of(), List.of());
    }
    private static UUID id(long n) { return new UUID(0, n); }
    private static Connection connection(boolean autoCommit) {
        return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(), new Class<?>[]{Connection.class},
                (p, method, args) -> switch (method.getName()) {
                    case "getAutoCommit" -> autoCommit;
                    case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                    default -> throw new AssertionError(method.getName());
                });
    }
}
