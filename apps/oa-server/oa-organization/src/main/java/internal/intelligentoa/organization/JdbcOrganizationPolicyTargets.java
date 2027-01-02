package internal.intelligentoa.organization;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.organization.OrganizationCommandAuthority.AccountImpact;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Action;
import internal.intelligentoa.organization.OrganizationCommandAuthority.NoDestination;
import internal.intelligentoa.organization.OrganizationCommandAuthority.RequiredDestination;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommands.*;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Resolves existing organization, account impact and appointment records, not provisional or inferred ownership. */
public final class JdbcOrganizationPolicyTargets {
    private static final String ORG_PURPOSE = "PM-04";
    private static final String PERSONNEL_PURPOSE = "PM-05";
    private static final String COMPANY = """
            select c.tenant_id, c.id, c.id as company_id, null::uuid as department_id,
                   null::uuid as person_id, c.parent_id, c.state, c.row_version
            from iam.company c where c.tenant_id = ? and c.tenant_id = iam.current_tenant() and c.id = ? limit 2
            """;
    private static final String DEPARTMENT = """
            select d.tenant_id, d.id, d.company_id, d.id as department_id,
                   null::uuid as person_id, d.parent_id, d.state, d.row_version
            from iam.department d join iam.company c on (c.tenant_id, c.id) = (d.tenant_id, d.company_id)
            where d.tenant_id = ? and d.tenant_id = iam.current_tenant() and d.id = ? and c.state = 'ACTIVE' limit 2
            """;
    private static final String APPOINTMENT = """
            select ap.tenant_id, ap.id, ap.company_id, ap.department_id,
                   ap.person_id, null::uuid as parent_id, ap.state
            from iam.appointment ap
            join iam.person p on (p.tenant_id, p.id) = (ap.tenant_id, ap.person_id)
            join iam.company c on (c.tenant_id, c.id) = (ap.tenant_id, ap.company_id)
            join iam.department d on (d.tenant_id, d.company_id, d.id) = (ap.tenant_id, ap.company_id, ap.department_id)
            where ap.tenant_id = ? and ap.tenant_id = iam.current_tenant() and ap.id = ?
              and p.state = 'ACTIVE' and c.state = 'ACTIVE' and d.state = 'ACTIVE' limit 2
            """;
    static final Set<String> DEPARTMENT_CREATE_FIELDS = Set.of("kind", "company", "parent", "code", "name");
    private final ResourceClassification classification;
    private final CreationScopes creations;
    private final JdbcAppointmentCreationTargets appointments;
    private final JdbcPersonCreationTargets people;

    public JdbcOrganizationPolicyTargets(ResourceClassification classification) {
        this(classification, (c, actor, company, parent, version, now) -> null);
    }

    public JdbcOrganizationPolicyTargets(ResourceClassification classification, CreationScopes creations) {
        this(classification, creations, (c, actor, request, version, now) -> null);
    }

    public JdbcOrganizationPolicyTargets(ResourceClassification classification, CreationScopes creations,
                                         AppointmentCreationScopes appointmentScopes) {
        this(classification, creations, appointmentScopes, (c, actor, request, version, now) -> null);
    }

    public JdbcOrganizationPolicyTargets(ResourceClassification classification, CreationScopes creations,
                                         AppointmentCreationScopes appointmentScopes, PersonCreationScopes personScopes) {
        this.classification = Objects.requireNonNull(classification);
        this.creations = Objects.requireNonNull(creations);
        this.appointments = new JdbcAppointmentCreationTargets(classification, appointmentScopes);
        this.people = new JdbcPersonCreationTargets(personScopes);
    }

    /** Caller must hold the organization fence. Without a policy revision and DB time, creation cannot resolve. */
    public OrganizationCommandAuthority.Command resolve(Connection c, Actor actor, Command request) throws SQLException {
        return resolve(c, actor, request, -1, null);
    }

    OrganizationCommandAuthority.Command resolve(Connection c, Actor actor, Command request, long revision, Instant now)
            throws SQLException {
        return resolve(c, actor, request, revision, now, null);
    }

    OrganizationCommandAuthority.Command resolve(Connection c, Actor actor, Command request, long revision, Instant now,
                                                 UUID selectedCompany) throws SQLException {
        return switch (request) {
            case UpdateOrg update -> update(c, actor, update);
            case DeactivateOrg deactivate -> new OrganizationCommandAuthority.Command(Action.ORG_DEACTIVATE, ORG_PURPOSE,
                    target(c, actor, "org", org(c, actor, deactivate.kind(), deactivate.target()), Set.of("state")), NoDestination.INSTANCE);
            case EndAppointment end -> new OrganizationCommandAuthority.Command(Action.APPOINTMENT_END, PERSONNEL_PURPOSE,
                    target(c, actor, "appointment", read(c, actor, APPOINTMENT, end.target(), Shape.APPOINTMENT),
                            Set.of("state", "validTo")), NoDestination.INSTANCE);
            case UpdateAccount update -> {
                var scopes = JdbcAccountImpact.read(c, actor, update.target(), classification);
                yield scopes == null || scopes.isEmpty() ? null : new OrganizationCommandAuthority.Command(
                        Action.ACCOUNT_UPDATE, PERSONNEL_PURPOSE, scopes.getFirst(), new AccountImpact(scopes));
            }
            case CreateOrg create -> createDepartment(c, actor, create, revision, now);
            case CreatePerson create -> people.resolve(c, actor, selectedCompany, create, revision, now);
            case CreateAppointment create -> appointments.resolve(c, actor, create.request(), revision, now);
        };
    }

    /** Candidate for policy evaluation only. A disabled row can never authorize a fresh write. */
    Deactivation resolveDeactivation(Connection c, Actor actor, DeactivateOrg request, UUID selectedCompany)
            throws SQLException {
        Row row = org(c, actor, request.kind(), request.target());
        if (row == null || !row.company().equals(selectedCompany)) return new Deactivation(null, false);
        // DeactivateOrg already bounds the expected version to MAX_VERSION - 1.
        boolean receiptOnly = !row.active() && row.version() == request.version() + 1;
        if (!row.active() && !receiptOnly) return new Deactivation(null, false);
        return new Deactivation(new OrganizationCommandAuthority.Command(Action.ORG_DEACTIVATE, ORG_PURPOSE,
                classifiedTarget(c, actor, "org", row, Set.of("state")), NoDestination.INSTANCE), receiptOnly);
    }

    record Deactivation(OrganizationCommandAuthority.Command command, boolean receiptOnly) {}

    private OrganizationCommandAuthority.Command createDepartment(Connection c, Actor actor, CreateOrg cmd,
                                                                   long revision, Instant now) throws SQLException {
        if (cmd.kind() != OrganizationTree.Kind.DEPARTMENT || !OrganizationDirectory.id(cmd.company())
                || !OrganizationDirectory.id(cmd.parent()) || revision < 0 || now == null) return null;
        Row parent = org(c, actor, OrganizationTree.Kind.DEPARTMENT, cmd.parent());
        if (parent == null || !parent.active() || !cmd.company().equals(parent.company())) return null;
        var scope = creations.findLocked(c, actor, parent.company(), parent.id(), revision, now);
        if (scope == null || !actor.equals(scope.actor()) || !parent.company().equals(scope.company())
                || !parent.id().equals(scope.parent()) || scope.policyRevision() != revision || !scope.approved()
                || !OrganizationDirectory.id(scope.id()) || scope.id().equals(parent.id()) || scope.id().equals(parent.company())
                || scope.level() == null || scope.from() == null || scope.until() == null
                || now.isBefore(scope.from()) || !now.isBefore(scope.until())) return null;
        var destination = target(c, actor, "org", parent, Set.of("parent"));
        if (destination == null) return null;
        var primary = new Target(actor.tenant(), scope.id(), "org", parent.company(), parent.id(), null,
                scope.level(), true, false, DEPARTMENT_CREATE_FIELDS);
        return new OrganizationCommandAuthority.Command(Action.ORG_CREATE, ORG_PURPOSE, primary,
                new RequiredDestination(destination));
    }

    /** A created effect is distinct from the policy scope and must still be at the approved placement. */
    boolean matchesCreatedDepartment(Connection c, Actor actor, CreateOrg request, UUID resource) throws SQLException {
        if (request.kind() != OrganizationTree.Kind.DEPARTMENT || !OrganizationDirectory.id(request.company())
                || !OrganizationDirectory.id(request.parent()) || !OrganizationDirectory.id(resource)
                || resource.equals(request.parent()) || resource.equals(request.company())) return false;
        var row = org(c, actor, OrganizationTree.Kind.DEPARTMENT, resource);
        return row != null && row.active() && request.company().equals(row.company()) && request.parent().equals(row.parent());
    }

    boolean matchesCreatedAppointment(Connection c, Actor actor, CreateAppointment request, UUID resource) throws SQLException {
        return appointments.matchesEffect(c, actor, request.request(), resource);
    }

    private OrganizationCommandAuthority.Command update(Connection c, Actor actor, UpdateOrg command) throws SQLException {
        Row before = org(c, actor, command.kind(), command.target());
        if (before == null || !before.active()) return null;
        var primary = target(c, actor, "org", before, Set.of("parent", "code", "name"));
        if (command.parent() == null) {
            if (before.parent() != null) return null; // no approved target for a move to root
            return new OrganizationCommandAuthority.Command(Action.ORG_UPDATE, ORG_PURPOSE, primary, NoDestination.INSTANCE);
        }
        if (command.target().equals(command.parent()) || command.kind() == OrganizationTree.Kind.COMPANY) return null;
        Row parent = org(c, actor, command.kind(), command.parent());
        Target destination = parent == null || !before.company().equals(parent.company())
                ? null : target(c, actor, "org", parent, Set.of("parent"));
        return new OrganizationCommandAuthority.Command(Action.ORG_UPDATE, ORG_PURPOSE, primary, new RequiredDestination(destination));
    }

    private Target target(Connection c, Actor actor, String kind, Row row, Set<String> fields) throws SQLException {
        return row == null || !row.active() ? null : classifiedTarget(c, actor, kind, row, fields);
    }

    private Target classifiedTarget(Connection c, Actor actor, String kind, Row row, Set<String> fields) throws SQLException {
        String directoryKind = "appointment".equals(kind) ? kind : row.department() == null ? "company" : "department";
        Level level = classification.level(c, actor, directoryKind, row.id());
        return level == null ? null : new Target(actor.tenant(), row.id(), kind, row.company(), row.department(),
                row.person(), level, true, false, fields);
    }

    private static Row org(Connection c, Actor actor, OrganizationTree.Kind kind, UUID id) throws SQLException {
        return kind == OrganizationTree.Kind.COMPANY ? read(c, actor, COMPANY, id, Shape.COMPANY)
                : read(c, actor, DEPARTMENT, id, Shape.DEPARTMENT);
    }

    private static Row read(Connection c, Actor actor, String sql, UUID id, Shape shape) throws SQLException {
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Organization policy targets require a READ COMMITTED transaction");
        }
        try (var query = c.prepareStatement(sql)) {
            query.setObject(1, actor.tenant());
            query.setObject(2, id);
            try (var rows = query.executeQuery()) {
                if (!rows.next()) return null;
                var row = parse(rows, actor.tenant(), id, shape);
                if (rows.next()) throw malformed();
                return row;
            }
        }
    }

    private static Row parse(ResultSet rows, UUID tenant, UUID id, Shape shape) throws SQLException {
        if (!tenant.equals(rows.getObject("tenant_id", UUID.class)) || !id.equals(rows.getObject("id", UUID.class))) {
            throw malformed();
        }
        var company = rows.getObject("company_id", UUID.class);
        var department = rows.getObject("department_id", UUID.class);
        var person = rows.getObject("person_id", UUID.class);
        var parent = rows.getObject("parent_id", UUID.class);
        String state = rows.getString("state");
        boolean shapeMatches = switch (shape) {
            case COMPANY -> id.equals(company) && department == null && person == null;
            case DEPARTMENT -> company != null && id.equals(department) && person == null;
            case APPOINTMENT -> company != null && department != null && person != null && parent == null;
        };
        if (!shapeMatches || id.equals(parent) || !("ACTIVE".equals(state)
                || (shape == Shape.APPOINTMENT ? "ENDED".equals(state) : "DISABLED".equals(state)))) throw malformed();
        long version = 0;
        if (shape != Shape.APPOINTMENT) {
            version = rows.getLong("row_version");
            if (rows.wasNull() || version < 0) throw malformed();
        }
        return new Row(id, company, department, person, parent, "ACTIVE".equals(state), version);
    }

    private static SQLException malformed() { return new SQLException("Invalid organization policy target result"); }
    private enum Shape { COMPANY, DEPARTMENT, APPOINTMENT }
    private record Row(UUID id, UUID company, UUID department, UUID person, UUID parent, boolean active, long version) {}

    /** Evidence for a policy scope, not an ID allocated for the future department. */
    public record CreationScope(Actor actor, UUID id, UUID company, UUID parent, long policyRevision,
                                Level level, boolean approved, Instant from, Instant until) {}

    @FunctionalInterface public interface CreationScopes {
        /** Resolve the exact current PM-04 department-create scope and classification from an independently
         * approved policy release, on this connection under locks; return null if unavailable or revoked.
         * Neither the existing parent nor the actor's assignment alone is proof of a scope. */
        CreationScope findLocked(Connection c, Actor actor, UUID company, UUID parent, long policyRevision, Instant now)
                throws SQLException;
    }

    /** Independent approved appointment scope, including the exact proposed primary flag and validity window. */
    public record AppointmentCreationScope(Actor actor, UUID id, AppointmentLifecycle.CreateRequest request,
                                           long policyRevision, Level level, boolean approved, Instant from, Instant until) {}

    @FunctionalInterface public interface AppointmentCreationScopes {
        /** Resolve a current and independently approved scope on this connection; matching request references cannot
         * establish approval or classification. Stabilize each revocable fact, or return null. */
        AppointmentCreationScope findLocked(Connection c, Actor actor, AppointmentLifecycle.CreateRequest proposed,
                                            long policyRevision, Instant now) throws SQLException;
    }

    /** Company and department describe an administrative intake scope, not the new person's ownership. */
    public record PersonCreationScope(Actor actor, UUID id, UUID company, UUID department, CreatePerson approvedRequest,
                                      long policyRevision, Level level, boolean approved, Instant from, Instant until) {}

    @FunctionalInterface public interface PersonCreationScopes {
        /** Return independently approved intake evidence bound to this exact request and policy release;
         * stabilize revocable policy facts under the same locks. Never infer a scope from the actor or payload. */
        PersonCreationScope findLocked(Connection c, Actor actor, CreatePerson request, long policyRevision, Instant now)
                throws SQLException;
    }

    boolean matchesCreatedPerson(Connection c, Actor actor, CreatePerson request, UUID resource) throws SQLException {
        return people.matchesEffect(c, actor, request, resource);
    }

    @FunctionalInterface public interface ResourceClassification {
        /** Use authoritative policy on the same connection, or return null. Never assume a default level. */
        Level level(Connection c, Actor actor, String kind, UUID objectId) throws SQLException;
    }
}
