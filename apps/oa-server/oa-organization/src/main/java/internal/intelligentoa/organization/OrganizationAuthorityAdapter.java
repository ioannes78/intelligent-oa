package internal.intelligentoa.organization;

import internal.intelligentoa.organization.OrganizationCommandAuthority.Assignment;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Decision;
import internal.intelligentoa.organization.OrganizationCommandAuthority.VerifiedActor;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.AuthorityDecision;
import internal.intelligentoa.organization.OrganizationCommands.Command;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;

/** Bridges the transactional command coordinator to the trusted, complete-chain evaluator. */
public final class OrganizationAuthorityAdapter implements OrganizationCommands.Authority {
    private final Source source;

    public OrganizationAuthorityAdapter(Source source) { this.source = java.util.Objects.requireNonNull(source); }

    @Override public AuthorityDecision decide(Connection c, Actor actor, Command request, UUID replayResource) throws SQLException {
        Evaluation evaluation = source.load(c, actor, request, replayResource);
        if (evaluation == null || evaluation.policyVersion() < 0) throw new SQLException("Missing organization policy snapshot version");
        boolean allowed = allows(c, actor, request, replayResource, evaluation);
        boolean receiptOnly = allowed && evaluation.receiptOnly() && replayResource == null;
        return new AuthorityDecision(allowed && !receiptOnly, evaluation.policyVersion(), receiptOnly);
    }

    private boolean allows(Connection c, Actor actor, Command request, UUID replayResource, Evaluation evaluation) throws SQLException {
        if (evaluation.actor() == null || evaluation.command() == null
                || (evaluation.receiptOnly() && !(request instanceof OrganizationCommands.DeactivateOrg))) return false;
        var verified = evaluation.actor();
        if (!actor.tenant().equals(verified.tenantId()) || !actor.account().equals(verified.accountId())
                || !actor.person().equals(verified.personId()) || !actor.appointment().equals(verified.appointmentId())
                || actor.accountEpoch() != verified.epochs().account() || actor.tenantEpoch() != verified.epochs().tenant()
                || evaluation.command().action() == null || !request.action().code().equals(evaluation.command().action().code())) {
            return false;
        }
        // Existing-object operations must be anchored to the exact requested ID, including replay.
        if (request.target() != null && (evaluation.command().primary() == null
                || !request.target().equals(evaluation.command().primary().id()))) return false;
        // A supplied parent is an untrusted lookup key, not authority. Require its exact independent
        // authorization even when the update would retain that parent. A move to root still needs
        // an explicit root placement determined by the authoritative loader.
        if (request instanceof OrganizationCommands.UpdateOrg update && update.parent() != null
                && (!(evaluation.command().destination() instanceof OrganizationCommandAuthority.RequiredDestination dest)
                    || dest.target() == null || !update.parent().equals(dest.target().id()))) return false;
        if (request instanceof OrganizationCommands.CreateOrg create && !matchesDepartmentPlacement(verified, create, evaluation.command())) {
            return false;
        }
        if (request instanceof OrganizationCommands.CreatePerson create
                && !matchesPersonIntake(verified, create, evaluation.command())) return false;
        if (request instanceof OrganizationCommands.CreateAppointment create
                && !matchesAppointmentPlacement(verified, create.request(), evaluation.command())) return false;
        if (OrganizationCommandAuthority.authorize(verified, evaluation.command(), evaluation.assignment(), evaluation.now()) != Decision.ALLOW) {
            return false;
        }
        // Checking the command does not grant read permission to a persisted effect.
        return replayResource == null || source.canSeeEffect(c, actor, request, replayResource, evaluation);
    }

    private static boolean matchesDepartmentPlacement(VerifiedActor actor, OrganizationCommands.CreateOrg request,
                                                     OrganizationCommandAuthority.Command command) {
        if (request.kind() != OrganizationTree.Kind.DEPARTMENT || !actor.companyId().equals(request.company())
                || !OrganizationDirectory.id(request.parent()) || !"PM-04".equals(command.purpose())
                || !(command.destination() instanceof OrganizationCommandAuthority.RequiredDestination dest)
                || dest.target() == null || command.primary() == null) return false;
        var parent = dest.target();
        var scope = command.primary();
        return request.parent().equals(parent.id()) && request.parent().equals(parent.departmentId())
                && request.parent().equals(scope.departmentId()) && request.company().equals(parent.companyId())
                && request.company().equals(scope.companyId()) && "org".equals(parent.kind()) && "org".equals(scope.kind())
                && OrganizationDirectory.id(scope.id()) && !parent.id().equals(scope.id()) && !request.company().equals(scope.id())
                && !scope.selfEligible() && scope.ownerPersonId() == null && !parent.selfEligible() && parent.ownerPersonId() == null
                && JdbcOrganizationPolicyTargets.DEPARTMENT_CREATE_FIELDS.equals(scope.fields())
                && java.util.Set.of("parent").equals(parent.fields());
    }

    static boolean matchesPersonIntake(VerifiedActor actor, OrganizationCommands.CreatePerson request,
                                       OrganizationCommandAuthority.Command command) {
        if (!JdbcPersonCreationTargets.valid(request) || !JdbcPersonCreationTargets.PURPOSE.equals(command.purpose())
                || !(command.destination() instanceof OrganizationCommandAuthority.PersonIntake intake)
                || !request.equals(intake.approved()) || command.primary() == null) return false;
        var scope = command.primary();
        return actor.tenantId().equals(scope.tenantId()) && actor.companyId().equals(scope.companyId())
                && OrganizationDirectory.id(scope.departmentId()) && OrganizationDirectory.id(scope.id())
                && !scope.id().equals(scope.companyId()) && !scope.id().equals(scope.departmentId())
                && !scope.id().equals(actor.personId()) && "person".equals(scope.kind()) && !scope.selfEligible()
                && scope.ownerPersonId() == null && JdbcPersonCreationTargets.FIELDS.equals(scope.fields());
    }

    static boolean matchesAppointmentPlacement(VerifiedActor actor, AppointmentLifecycle.CreateRequest refs,
                                                       OrganizationCommandAuthority.Command command) {
        if (!JdbcAppointmentCreationTargets.valid(refs) || !actor.companyId().equals(refs.companyId())
                || !JdbcAppointmentCreationTargets.PURPOSE.equals(command.purpose()) || command.primary() == null
                || !(command.destination() instanceof OrganizationCommandAuthority.AppointmentPlacement placement)
                || !refs.equals(placement.approved())) return false;
        var primary = command.primary();
        return OrganizationDirectory.id(primary.id()) && !JdbcAppointmentCreationTargets.reference(refs, primary.id())
                && anchorMatches(primary, actor, refs, primary.id(), "appointment", refs.personId(), JdbcAppointmentCreationTargets.FIELDS)
                && anchorMatches(placement.person(), actor, refs, refs.personId(), "person", refs.personId(), java.util.Set.of("person"))
                && anchorMatches(placement.company(), actor, refs, refs.companyId(), "company", null, java.util.Set.of("company"))
                && anchorMatches(placement.department(), actor, refs, refs.departmentId(), "department", null, java.util.Set.of("department"))
                && anchorMatches(placement.position(), actor, refs, refs.positionId(), "position", null, java.util.Set.of("position"));
    }

    private static boolean anchorMatches(OrganizationCommandAuthority.Target target, VerifiedActor actor,
                                         AppointmentLifecycle.CreateRequest refs, UUID id, String kind, UUID owner,
                                         java.util.Set<String> fields) {
        return target != null && actor.tenantId().equals(target.tenantId()) && id.equals(target.id()) && kind.equals(target.kind())
                && refs.companyId().equals(target.companyId()) && refs.departmentId().equals(target.departmentId())
                && java.util.Objects.equals(owner, target.ownerPersonId()) && target.selfEligible() == (owner != null)
                && fields.equals(target.fields());
    }

    public interface Source {
        /** Load independently verified actor/assignment and complete policy, plus all required scopes in the locked snapshot.
         * Set RequiredDestination for moves even when a parent cannot be resolved. Creation must project an explicit
         * approved scope. Never use request references as authority or copy current epoch values to mint a valid session.
         */
        Evaluation load(Connection c, Actor actor, Command request, UUID replayResource) throws SQLException;
        /** Authorize the exact stored result ID and resource kind under current visibility policy. */
        boolean canSeeEffect(Connection c, Actor actor, Command request, UUID replayResource, Evaluation evaluation) throws SQLException;
    }

    /** policyVersion is the authoritative decision snapshot revision, not the caller's epoch. */
    public record Evaluation(VerifiedActor actor, OrganizationCommandAuthority.Command command, Assignment assignment,
                             Instant now, long policyVersion, boolean receiptOnly) {
        public Evaluation(VerifiedActor actor, OrganizationCommandAuthority.Command command, Assignment assignment,
                          Instant now, long policyVersion) {
            this(actor, command, assignment, now, policyVersion, false);
        }
    }
}
