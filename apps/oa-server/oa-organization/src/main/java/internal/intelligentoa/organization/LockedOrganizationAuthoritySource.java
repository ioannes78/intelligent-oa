package internal.intelligentoa.organization;

import internal.intelligentoa.organization.OrganizationAuthorityAdapter.Evaluation;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Action;
import internal.intelligentoa.organization.OrganizationCommandAuthority.VerifiedActor;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.Command;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Assembles independently sourced evidence under the existing tenant fence. No production repository is registered. */
public final class LockedOrganizationAuthoritySource implements OrganizationAuthorityAdapter.Source {
    private final JdbcOrganizationPolicyTargets targets;
    private final CurrentActor currentActor;
    private final Policies policies;
    private final EffectVisibility visibility;

    public LockedOrganizationAuthoritySource(JdbcOrganizationPolicyTargets targets, CurrentActor currentActor,
            Policies policies, OrganizationReplayVisibility visibility) {
        this(targets, currentActor, policies, (EffectVisibility) visibility);
    }

    // Package-local seam for tests. Production callers must use the structured, fail-closed read gate.
    LockedOrganizationAuthoritySource(JdbcOrganizationPolicyTargets targets, CurrentActor currentActor,
            Policies policies, EffectVisibility visibility) {
        this.targets = Objects.requireNonNull(targets);
        this.currentActor = Objects.requireNonNull(currentActor);
        this.policies = Objects.requireNonNull(policies);
        this.visibility = Objects.requireNonNull(visibility);
    }

    @Override public Evaluation load(Connection c, Actor actor, Command request, UUID replayResource) throws SQLException {
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Organization authority requires a READ COMMITTED transaction");
        }
        Action action = Action.fromCode(request.action().code()).orElseThrow();
        var identity = currentActor.load(c, actor);
        if (identity == null || !matches(actor, identity.actor()) || !actor.sessionId().equals(identity.sessionId())
                || identity.now() == null) throw unavailable();
        var snapshot = policies.load(c, identity, action);
        // A null, unversioned or foreign snapshot is not a policy decision and must not supply audit metadata.
        if (snapshot == null || snapshot.revision() == null || snapshot.revision() < 0
                || !identity.actor().equals(snapshot.actor()) || action != snapshot.action()) throw unavailable();
        var assignment = OrganizationRuleSnapshot.normalize(identity.actor(), action, snapshot);
        boolean sameCompany = !(request instanceof OrganizationCommands.CreateAppointment create)
                || identity.actor().companyId().equals(create.request().companyId());
        OrganizationCommandAuthority.Command target = null;
        boolean receiptOnly = false;
        if (sameCompany && assignment.current() && assignment.policyComplete() && !assignment.rules().isEmpty()) {
            if (request instanceof OrganizationCommands.DeactivateOrg deactivate) {
                var resolved = targets.resolveDeactivation(c, actor, deactivate, identity.actor().companyId());
                receiptOnly = resolved.receiptOnly();
                // A replay of this transition must still refer to its exact disabled row/version.
                if (replayResource == null || receiptOnly) target = resolved.command();
            } else {
                target = targets.resolve(c, actor, request, snapshot.revision(), identity.now(), identity.actor().companyId());
            }
        }
        return new Evaluation(identity.actor(), target, assignment, identity.now(), snapshot.revision(), receiptOnly);
    }

    @Override public boolean canSeeEffect(Connection c, Actor actor, Command request, UUID replayResource,
                                          Evaluation evaluation) throws SQLException {
        if (replayResource == null || evaluation == null || !matches(actor, evaluation.actor())
                || evaluation.command() == null || evaluation.command().primary() == null) return false;
        if (request instanceof OrganizationCommands.CreateOrg create) {
            if (replayResource.equals(evaluation.command().primary().id())
                    || !targets.matchesCreatedDepartment(c, actor, create, replayResource)) return false;
        } else if (request instanceof OrganizationCommands.CreateAppointment create) {
            if (replayResource.equals(evaluation.command().primary().id())
                    || !targets.matchesCreatedAppointment(c, actor, create, replayResource)) return false;
        } else if (request instanceof OrganizationCommands.CreatePerson create) {
            var scope = evaluation.command().primary();
            if (replayResource.equals(scope.id()) || replayResource.equals(scope.companyId()) || replayResource.equals(scope.departmentId())
                    || !targets.matchesCreatedPerson(c, actor, create, replayResource)) return false;
        } else if (!replayResource.equals(request.target()) || !replayResource.equals(evaluation.command().primary().id())) {
            return false;
        }
        return visibility.allowed(c, actor, request, replayResource, evaluation);
    }

    private static boolean matches(Actor requested, VerifiedActor found) {
        return found != null && requested.tenant().equals(found.tenantId()) && requested.account().equals(found.accountId())
                && requested.person().equals(found.personId()) && requested.appointment().equals(found.appointmentId())
                && requested.accountEpoch() == found.epochs().account() && requested.tenantEpoch() == found.epochs().tenant();
    }

    private static SQLException unavailable() { return new SQLException("Organization decision evidence is unavailable"); }

    public record ActorEvidence(VerifiedActor actor, UUID sessionId, Instant now) {}

    @FunctionalInterface public interface CurrentActor {
        /** Independently verify selected human credentials and current assignment, using DB time and actual epochs. */
        ActorEvidence load(Connection c, Actor requested) throws SQLException;
    }
    @FunctionalInterface public interface Policies {
        /** Supply both complete positive chains and explicit denials from the same trusted locked policy snapshot. */
        OrganizationRuleSnapshot.Snapshot load(Connection c, ActorEvidence identity, Action action) throws SQLException;
    }
    @FunctionalInterface public interface EffectVisibility {
        /** Verify a separate current read action over the exact persisted object and kind, not merely write permission. */
        boolean allowed(Connection c, Actor actor, Command request, UUID resource, Evaluation decision) throws SQLException;
    }
}
