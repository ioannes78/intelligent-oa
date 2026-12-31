package internal.intelligentoa.organization;

import internal.intelligentoa.organization.JdbcOrganizationPolicyTargets.ResourceClassification;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/** Resolves the complete account write footprint; never grants any of the returned scopes. */
final class JdbcAccountImpact {
    private static final int MAX_APPOINTMENTS = 256;
    private static final UUID ZERO = new UUID(0, 0);
    private static final String ACCOUNT = """
            select a.tenant_id, a.id, a.person_id, a.state
            from iam.account a
            where a.tenant_id = ? and a.tenant_id = iam.current_tenant() and a.id = ?
            limit 2 for share of a nowait
            """;
    // V001 binds the company/department pair by FK. Do not join on the lifecycle state
    // of either, or truncate by dates: all appointments still marked ACTIVE are affected.
    private static final String APPOINTMENTS = String.format(Locale.ROOT, """
            select ap.tenant_id, ap.id, ap.person_id, ap.company_id, ap.department_id, ap.state
            from iam.appointment ap
            where ap.tenant_id = ? and ap.tenant_id = iam.current_tenant() and ap.person_id = ?
              and ap.state = 'ACTIVE'
            limit %d
            """, MAX_APPOINTMENTS + 1);

    private JdbcAccountImpact() {}

    /** Caller holds the V005 tenant fence. An empty result cannot authorize the write. */
    static List<Target> read(Connection c, Actor actor, UUID accountId, ResourceClassification classification)
            throws SQLException {
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Account impact requires a READ COMMITTED transaction");
        }
        UUID tenant = actor.tenant();
        if (!valid(tenant) || !valid(accountId)) throw malformed();
        UUID person = lockPerson(c, tenant, accountId);
        if (person == null) return List.of();
        List<Scope> scopes = readScopes(c, tenant, person);
        if (scopes.isEmpty()) return List.of();
        var level = classification.level(c, actor, "account", accountId);
        if (level == null) return List.of();
        // The exact owner is known, so SELF restrictions can match; the authority rejects SELF grants.
        return scopes.stream().distinct().map(scope -> new Target(tenant, accountId, "account", scope.company(),
                scope.department(), person, level, true, true, Set.of("state"))).toList();
    }

    private static UUID lockPerson(Connection c, UUID tenant, UUID accountId) throws SQLException {
        try (var query = c.prepareStatement(ACCOUNT)) {
            query.setObject(1, tenant);
            query.setObject(2, accountId);
            try (var rows = query.executeQuery()) {
                if (!rows.next()) return null;
                UUID person = rows.getObject("person_id", UUID.class);
                String state = rows.getString("state");
                if (!tenant.equals(rows.getObject("tenant_id", UUID.class))
                        || !accountId.equals(rows.getObject("id", UUID.class)) || !valid(person)
                        || !("ACTIVE".equals(state) || "DISABLED".equals(state)) || rows.next()) {
                    throw malformed();
                }
                return person;
            }
        }
    }

    private static List<Scope> readScopes(Connection c, UUID tenant, UUID person) throws SQLException {
        var scopes = new ArrayList<Scope>();
        var appointments = new HashSet<UUID>();
        try (var query = c.prepareStatement(APPOINTMENTS)) {
            query.setObject(1, tenant);
            query.setObject(2, person);
            try (var rows = query.executeQuery()) {
                while (rows.next()) {
                    if (scopes.size() == MAX_APPOINTMENTS) throw new SQLException("Account impact exceeds appointment bound");
                    UUID appointment = rows.getObject("id", UUID.class);
                    UUID company = rows.getObject("company_id", UUID.class);
                    UUID department = rows.getObject("department_id", UUID.class);
                    if (!tenant.equals(rows.getObject("tenant_id", UUID.class))
                            || !person.equals(rows.getObject("person_id", UUID.class))
                            || !"ACTIVE".equals(rows.getString("state")) || !valid(appointment)
                            || !valid(company) || !valid(department) || !appointments.add(appointment)) {
                        throw malformed();
                    }
                    scopes.add(new Scope(company, department));
                }
            }
        }
        return scopes;
    }

    private static boolean valid(UUID id) { return id != null && !ZERO.equals(id); }
    private static SQLException malformed() { return new SQLException("Invalid account impact result"); }
    private record Scope(UUID company, UUID department) {}
}
