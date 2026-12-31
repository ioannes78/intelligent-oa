package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationDirectory.id;

import internal.intelligentoa.organization.OrganizationCommandAuthority.Action;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Command;
import internal.intelligentoa.organization.OrganizationCommandAuthority.PersonIntake;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.CreatePerson;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Verifies a governed administrative intake scope. The new person remains tenant-owned and unassigned. */
final class JdbcPersonCreationTargets {
    static final String PURPOSE = "PM-05";
    static final Set<String> FIELDS = Set.of("personNo", "name");
    private static final Instant EARLIEST = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant LATEST = Instant.parse("9999-12-31T23:59:59.999999Z");
    private static final String SCOPE = """
            select t.id as tenant_id, c.id as company_id, d.id as department_id
              from iam.tenant t
              join iam.company c on c.tenant_id = t.id and c.id = ?::uuid
              join iam.department d on d.tenant_id = t.id and d.company_id = c.id and d.id = ?::uuid
             where t.id = ?::uuid and t.id = iam.current_tenant()
               and t.state = 'ACTIVE' and c.state = 'ACTIVE' and d.state = 'ACTIVE'
               and t.effective_from <= ?::timestamptz and (t.effective_to is null or t.effective_to > ?::timestamptz)
             for share of t nowait
            """;
    private static final String EFFECT = """
            select p.tenant_id, p.id
              from iam.person p
             where p.tenant_id = ?::uuid and p.tenant_id = iam.current_tenant() and p.id = ?::uuid
               and p.state = 'ACTIVE' and p.row_version = 0
               and p.person_no collate pg_catalog."C" = ?::text and p.name collate pg_catalog."C" = ?::text
             for share of p nowait
            """;
    private final JdbcOrganizationPolicyTargets.PersonCreationScopes scopes;

    JdbcPersonCreationTargets(JdbcOrganizationPolicyTargets.PersonCreationScopes scopes) {
        this.scopes = Objects.requireNonNull(scopes);
    }

    Command resolve(Connection c, Actor actor, UUID selectedCompany, CreatePerson request, long revision, Instant now) throws SQLException {
        if (!id(selectedCompany) || revision < 0 || !time(now) || !valid(request)) return null;
        transaction(c);
        var scope = scopes.findLocked(c, actor, request, revision, now);
        if (scope == null || !actor.equals(scope.actor()) || !request.equals(scope.approvedRequest())
                || revision != scope.policyRevision() || !scope.approved() || scope.level() == null
                || !selectedCompany.equals(scope.company()) || !id(scope.department()) || !id(scope.id())
                || scope.id().equals(scope.company()) || scope.id().equals(scope.department()) || scope.id().equals(actor.person())
                || !time(scope.from()) || !time(scope.until()) || now.isBefore(scope.from()) || !now.isBefore(scope.until())) return null;
        try (var q = c.prepareStatement(SCOPE)) {
            q.setObject(1, scope.company()); q.setObject(2, scope.department()); q.setObject(3, actor.tenant());
            q.setObject(4, now.atOffset(ZoneOffset.UTC)); q.setObject(5, now.atOffset(ZoneOffset.UTC));
            try (var rows = q.executeQuery()) {
                if (!rows.next()) return null;
                if (!actor.tenant().equals(rows.getObject("tenant_id", UUID.class))
                        || !scope.company().equals(rows.getObject("company_id", UUID.class))
                        || !scope.department().equals(rows.getObject("department_id", UUID.class)) || rows.next()) throw invalid();
            }
        }
        var primary = new Target(actor.tenant(), scope.id(), "person", scope.company(), scope.department(), null,
                scope.level(), true, false, FIELDS);
        return new Command(Action.PERSON_CREATE, PURPOSE, primary, new PersonIntake(scope.approvedRequest()));
    }

    boolean matchesEffect(Connection c, Actor actor, CreatePerson request, UUID result) throws SQLException {
        if (!valid(request) || !id(result) || actor.person().equals(result)) return false;
        transaction(c);
        try (var q = c.prepareStatement(EFFECT)) {
            q.setObject(1, actor.tenant()); q.setObject(2, result); q.setString(3, request.number()); q.setString(4, request.name());
            try (var rows = q.executeQuery()) {
                if (!rows.next()) return false;
                if (!actor.tenant().equals(rows.getObject("tenant_id", UUID.class))
                        || !result.equals(rows.getObject("id", UUID.class)) || rows.next()) throw invalid();
                return true;
            }
        }
    }

    static boolean valid(CreatePerson r) { return r != null && PersonRegistration.validInput(r.number(), r.name()); }

    private static boolean time(Instant at) {
        return at != null && at.getNano() % 1_000 == 0 && !at.isBefore(EARLIEST) && !at.isAfter(LATEST);
    }

    private static void transaction(Connection c) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) throw invalid();
    }

    private static SQLException invalid() { return new SQLException("Unconfirmed person registration facts"); }
}
