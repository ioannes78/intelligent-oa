package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationDirectory.id;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.organization.AppointmentLifecycle.CreateRequest;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Action;
import internal.intelligentoa.organization.OrganizationCommandAuthority.AppointmentPlacement;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Command;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Owner-side evidence reader used only under the V005 fence and current-session lock. No policy store or runtime ACL. */
final class JdbcAppointmentCreationTargets {
    static final Set<String> FIELDS = Set.of("person", "company", "department", "position", "primary", "validFrom", "validTo");
    static final String PURPOSE = "PM-05";
    private static final String REFERENCES = """
            select t.id as tenant_id, p.id as person_id, c.id as company_id, d.id as department_id, pos.id as position_id
            from iam.tenant t
            join iam.person p on p.tenant_id = t.id and p.id = ?::uuid
            join iam.company c on c.tenant_id = t.id and c.id = ?::uuid
            join iam.department d on d.tenant_id = t.id and d.company_id = c.id and d.id = ?::uuid
            join iam.position pos on pos.tenant_id = t.id and pos.company_id = c.id and pos.id = ?::uuid
            where t.id = ?::uuid and t.id = iam.current_tenant()
              and t.state = 'ACTIVE' and p.state = 'ACTIVE' and c.state = 'ACTIVE' and d.state = 'ACTIVE' and pos.state = 'ACTIVE'
              and t.effective_from <= ?::timestamptz and (t.effective_to is null or t.effective_to > ?::timestamptz)
            for share of t, p, pos nowait
            """;
    private final JdbcOrganizationFacts facts = new JdbcOrganizationFacts();
    private final JdbcOrganizationPolicyTargets.ResourceClassification classification;
    private final JdbcOrganizationPolicyTargets.AppointmentCreationScopes scopes;

    JdbcAppointmentCreationTargets(JdbcOrganizationPolicyTargets.ResourceClassification classification,
                                   JdbcOrganizationPolicyTargets.AppointmentCreationScopes scopes) {
        this.classification = Objects.requireNonNull(classification);
        this.scopes = Objects.requireNonNull(scopes);
    }

    Command resolve(Connection c, Actor actor, CreateRequest request, long revision, Instant now) throws SQLException {
        if (revision < 0 || !time(now) || !valid(request) || !lockedReferences(c, actor, request, now)) return null;
        var scope = scopes.findLocked(c, actor, request, revision, now);
        if (scope == null || !actor.equals(scope.actor()) || !request.equals(scope.request())
                || scope.policyRevision() != revision || !scope.approved() || !id(scope.id()) || scope.level() == null
                || reference(request, scope.id()) || !time(scope.from()) || !time(scope.until())
                || now.isBefore(scope.from()) || !now.isBefore(scope.until())) return null;
        var person = anchor(c, actor, request, "person", request.personId(), request.personId());
        var company = anchor(c, actor, request, "company", request.companyId(), null);
        var department = anchor(c, actor, request, "department", request.departmentId(), null);
        var position = anchor(c, actor, request, "position", request.positionId(), null);
        if (person == null || company == null || department == null || position == null) return null;
        // Scope identity is a policy resource, never the generated appointment ID. Self may deny but never grant this action.
        var primary = new Target(actor.tenant(), scope.id(), "appointment", request.companyId(), request.departmentId(),
                request.personId(), scope.level(), true, true, FIELDS);
        return new Command(Action.APPOINTMENT_CREATE, PURPOSE, primary, new AppointmentPlacement(scope.request(), person, company, department, position));
    }

    boolean matchesEffect(Connection c, Actor actor, CreateRequest request, UUID result) throws SQLException {
        if (!valid(request) || !id(result) || reference(request, result)) return false;
        var row = facts.appointment(c, actor, result);
        return row != null && row.state() == AppointmentLifecycle.AppointmentState.ACTIVE && row.version() == 0
                && actor.tenant().equals(row.tenantId()) && result.equals(row.id())
                && request.equals(new CreateRequest(row.personId(), row.companyId(), row.departmentId(), row.positionId(),
                        row.primary(), row.validFrom(), row.validTo()));
    }

    private Target anchor(Connection c, Actor actor, CreateRequest req, String kind, UUID object, UUID owner) throws SQLException {
        Level level = classification.level(c, actor, kind, object);
        return level == null ? null : new Target(actor.tenant(), object, kind, req.companyId(), req.departmentId(),
                owner, level, true, owner != null, Set.of(kind));
    }

    static boolean valid(CreateRequest r) {
        return r != null && id(r.personId()) && id(r.companyId()) && id(r.departmentId()) && id(r.positionId())
                && time(r.validFrom()) && (r.validTo() == null || (time(r.validTo()) && r.validFrom().isBefore(r.validTo())));
    }

    static boolean reference(CreateRequest r, UUID value) {
        return value.equals(r.personId()) || value.equals(r.companyId()) || value.equals(r.departmentId()) || value.equals(r.positionId());
    }

    private static boolean time(Instant value) {
        return value != null && value.getNano() % 1_000 == 0 && !value.isBefore(EARLIEST) && !value.isAfter(LATEST);
    }
    private static final Instant EARLIEST = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant LATEST = Instant.parse("9999-12-31T23:59:59.999999Z");

    private static boolean lockedReferences(Connection c, Actor a, CreateRequest r, Instant now) throws SQLException {
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) throw invalid();
        try (var q = c.prepareStatement(REFERENCES)) {
            q.setObject(1, r.personId()); q.setObject(2, r.companyId()); q.setObject(3, r.departmentId());
            q.setObject(4, r.positionId()); q.setObject(5, a.tenant());
            q.setObject(6, now.atOffset(ZoneOffset.UTC)); q.setObject(7, now.atOffset(ZoneOffset.UTC));
            try (var rows = q.executeQuery()) {
                if (!rows.next()) return false;
                if (!a.tenant().equals(rows.getObject("tenant_id", UUID.class))
                        || !r.personId().equals(rows.getObject("person_id", UUID.class))
                        || !r.companyId().equals(rows.getObject("company_id", UUID.class))
                        || !r.departmentId().equals(rows.getObject("department_id", UUID.class))
                        || !r.positionId().equals(rows.getObject("position_id", UUID.class)) || rows.next()) throw invalid();
                return true;
            }
        }
    }

    private static SQLException invalid() { return new SQLException("Unconfirmed appointment creation references"); }
}
