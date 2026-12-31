package internal.intelligentoa.organization;

import internal.intelligentoa.authorization.AuthorizationPolicy;
import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.authorization.AuthorizationPolicy.Operation;
import internal.intelligentoa.authorization.AuthorizationPolicy.Rule;
import internal.intelligentoa.authorization.AuthorizationPolicy.Scope;
import internal.intelligentoa.authorization.AuthorizationPolicy.SubjectKind;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Trusted, unregistered PM-04/05 write authorization adapter. No authentication or resource lookup. */
public final class OrganizationCommandAuthority {
    private OrganizationCommandAuthority() {}

    public enum Decision { ALLOW, DENY }

    public enum Action {
        ORG_CREATE("org.create", false), ORG_UPDATE("org.update", false), ORG_DEACTIVATE("org.deactivate", false),
        PERSON_CREATE("person.create", true), ACCOUNT_UPDATE("account.update", true),
        APPOINTMENT_CREATE("appointment.create", true), APPOINTMENT_END("appointment.end", true);

        private final String code;
        private final boolean departmentScope;

        Action(String code, boolean departmentScope) {
            this.code = code;
            this.departmentScope = departmentScope;
        }

        public String code() { return code; }

        public static Optional<Action> fromCode(String code) {
            for (Action action : values()) if (action.code.equals(code)) return Optional.of(action);
            return Optional.empty();
        }

        private boolean accepts(Rule rule) {
            // The PM-04/05 scope ceiling applies to positive chains, never to safety restrictions.
            return rule.deny() || rule.scope() == Scope.COMPANY || (departmentScope && rule.scope() == Scope.DEPARTMENT);
        }
    }

    /** The application must supply real epochs, not defaults or a copy of one side of the comparison. */
    public record Epochs(long tenant, long account, long company, long department, long policy) {
        public Epochs {
            if (tenant < 0 || account < 0 || company < 0 || department < 0 || policy < 0) {
                throw new IllegalArgumentException("Invalid authorization epoch");
            }
        }
    }

    /** The selected HUMAN assignment, built only from verified server identity, not from the command payload. */
    public record VerifiedActor(UUID tenantId, UUID accountId, UUID personId, UUID appointmentId,
                                UUID companyId, UUID departmentId, Epochs epochs) {
        public VerifiedActor {
            Objects.requireNonNull(tenantId);
            Objects.requireNonNull(accountId);
            Objects.requireNonNull(personId);
            Objects.requireNonNull(appointmentId);
            Objects.requireNonNull(companyId);
            Objects.requireNonNull(departmentId);
            Objects.requireNonNull(epochs);
        }
    }

    /** Independently reloaded assignment for the same locked snapshot as the targets. The loader must
     * verify active tenant, account, person, appointment, company and department, and supply all
     * applicable allow and deny rules after resolving published roles and complete grant chains.
     * The loader must verify candidate-role eligibility under DEL-13 without treating role membership
     * alone as a grant. Client/IdP labels are not authority. Partial reads must not set policyComplete.
     */
    public record Assignment(VerifiedActor actor, boolean current, boolean policyComplete, List<Rule> rules) {
        public Assignment {
            rules = rules == null ? List.of() : Collections.unmodifiableList(new ArrayList<>(rules));
        }
    }

    /** Server-resolved policy resource and exact field IDs needed at this target. A creation target
     * must have a real, approved scope projection. Never infer it from the actor, requested parent ID,
     * or tenant-wide defaults. Root/tenant operations without an authoritative company-bearing policy
     * resource are not representable and must deny; they are not platform metadata.
     */
    public record Target(UUID tenantId, UUID id, String kind, UUID companyId, UUID departmentId,
                         UUID ownerPersonId, Level level, boolean current, boolean selfEligible, Set<String> fields) {
        public Target {
            if (fields != null) fields = Collections.unmodifiableSet(new HashSet<>(fields));
        }

        private boolean resolved() {
            return tenantId != null && id != null && kind != null && !kind.isBlank() && companyId != null
                    && level != null && (!selfEligible || ownerPersonId != null)
                    && fields != null && fields.stream().noneMatch(field -> field == null || field.isBlank());
        }
    }

    static final int MAX_ACCOUNT_SCOPES = 256;
    public sealed interface Placement permits NoDestination, RequiredDestination, AccountImpact, AppointmentPlacement, PersonIntake {}
    /** Administrative policy projection, not an organizational assignment of the new person. */
    public record PersonIntake(OrganizationCommands.CreatePerson approved) implements Placement {}
    /** Independently classified anchors, presented to policy under the appointment.create action. */
    public record AppointmentPlacement(AppointmentLifecycle.CreateRequest approved, Target person, Target company,
                                       Target department, Target position) implements Placement {}
    /** Use only when server resolution establishes there is no independent destination (e.g. rename). */
    public enum NoDestination implements Placement { INSTANCE }
    /** A move requires this even when the destination is missing, unresolved or outside scope. */
    public record RequiredDestination(Target target) implements Placement {}
    /** All affected projections of the same account, including the primary. Produced only by trusted lookup. */
    public record AccountImpact(List<Target> scopes) implements Placement {
        public AccountImpact {
            scopes = scopes == null || scopes.size() > MAX_ACCOUNT_SCOPES ? List.of()
                    : Collections.unmodifiableList(new ArrayList<>(scopes));
        }
    }

    /** Action, purpose, targets and placement are derived by the server from the operation and the locked
     * authoritative facts. In particular, failure to resolve a requested destination is not NoDestination.
     */
    public record Command(Action action, String purpose, Target primary, Placement destination) {}

    /** No S4 cross-company write adapter is enabled here. All decisions use the unchanged policy
     * evaluator with a HUMAN subject, WRITE operation, and no shares, service grants, or egress.
     */
    public static Decision authorize(VerifiedActor actor, Command command, Assignment assignment, Instant now) {
        if (actor == null || command == null || command.action() == null || command.purpose() == null
                || command.purpose().isBlank() || command.destination() == null || assignment == null || now == null
                || !assignment.current() || !assignment.policyComplete() || !actor.equals(assignment.actor())
                || assignment.rules().isEmpty() || assignment.rules().stream().anyMatch(rule -> rule == null
                  || !actor.tenantId().equals(rule.tenantId()) || rule.kind() != SubjectKind.HUMAN
                  || !actor.appointmentId().equals(rule.principalId()))) {
            return Decision.DENY;
        }
        var context = new AuthorizationPolicy.Context(actor.tenantId(), actor.appointmentId(), SubjectKind.HUMAN,
                actor.personId(), actor.companyId(), actor.departmentId(), true);
        List<Rule> rules = assignment.rules().stream().filter(command.action()::accepts).toList();
        if (command.action() == Action.ACCOUNT_UPDATE) {
            return accountImpactAllows(context, command, rules, now) ? Decision.ALLOW : Decision.DENY;
        }
        if (command.action() == Action.PERSON_CREATE && command.destination() instanceof PersonIntake intake) {
            return OrganizationAuthorityAdapter.matchesPersonIntake(actor, intake.approved(), command)
                    && allows(context, command, command.primary(), rules, now) ? Decision.ALLOW : Decision.DENY;
        }
        if (command.action() == Action.PERSON_CREATE || command.destination() instanceof PersonIntake) return Decision.DENY;
        if (command.destination() instanceof AccountImpact || !allows(context, command, command.primary(), rules, now)) {
            return Decision.DENY;
        }
        if (command.action() == Action.APPOINTMENT_CREATE && command.destination() instanceof AppointmentPlacement placement) {
            return OrganizationAuthorityAdapter.matchesAppointmentPlacement(actor, placement.approved(), command)
                    && allows(context, command, placement.person(), rules, now)
                    && allows(context, command, placement.company(), rules, now)
                    && allows(context, command, placement.department(), rules, now)
                    && allows(context, command, placement.position(), rules, now) ? Decision.ALLOW : Decision.DENY;
        }
        if (command.action() == Action.APPOINTMENT_CREATE || command.destination() instanceof AppointmentPlacement) return Decision.DENY;
        if (command.destination() instanceof RequiredDestination destination
                && !allows(context, command, destination.target(), rules, now)) return Decision.DENY;
        return Decision.ALLOW;
    }

    private static boolean accountImpactAllows(AuthorizationPolicy.Context context, Command command, List<Rule> rules, Instant now) {
        if (!(command.destination() instanceof AccountImpact impact) || impact.scopes().isEmpty()
                || impact.scopes().size() > MAX_ACCOUNT_SCOPES || command.primary() == null
                || !OrganizationDirectory.id(command.primary().id()) || !OrganizationDirectory.id(command.primary().ownerPersonId())
                || !impact.scopes().contains(command.primary()) || !"PM-05".equals(command.purpose())) return false;
        var departments = new HashSet<UUID>();
        for (var target : impact.scopes()) {
            if (target == null || !context.tenantId().equals(target.tenantId()) || !context.companyId().equals(target.companyId())
                    || !command.primary().id().equals(target.id()) || !command.primary().ownerPersonId().equals(target.ownerPersonId())
                    || !OrganizationDirectory.id(target.departmentId()) || !departments.add(target.departmentId())
                    || !"account".equals(target.kind()) || !target.selfEligible() || target.level() != command.primary().level()
                    || !Set.of("state").equals(target.fields()) || !allows(context, command, target, rules, now)) return false;
        }
        return true;
    }

    private static boolean allows(AuthorizationPolicy.Context context, Command command, Target target,
                                  List<Rule> rules, Instant now) {
        if (target == null || !target.resolved()) return false;
        var resource = new AuthorizationPolicy.Resource(target.tenantId(), target.id(), target.kind(),
                target.companyId(), target.departmentId(), target.ownerPersonId(), target.level(), target.current(),
                false, false, target.selfEligible());
        var request = new AuthorizationPolicy.Request(resource, command.action().code(), Operation.WRITE,
                command.purpose(), target.fields(), false);
        return AuthorizationPolicy.evaluate(context, request, rules, List.of(), List.of(), now)
                == AuthorizationPolicy.Decision.ALLOW;
    }
}
