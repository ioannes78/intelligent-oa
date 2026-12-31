package internal.intelligentoa.identity;

import internal.intelligentoa.common.SelectedSessionLock;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Server-side selected human context for sensitive writes, not an IdP verifier or policy engine. */
public final class JdbcCurrentHumanSession {
    private static final String CURRENT = """
            select s.tenant_id, s.id as session_id, a.id as account_id, p.id as person_id,
                   ap.id as appointment_id, ap.company_id, ap.department_id, ap.position_id,
                   s.account_epoch, s.tenant_epoch, s.row_version
              from iam.context_session s
              join iam.tenant t on t.id = s.tenant_id
              join iam.account a on (a.tenant_id, a.id) = (s.tenant_id, s.account_id)
              join iam.person p on (p.tenant_id, p.id) = (a.tenant_id, a.person_id)
              join iam.appointment ap on (ap.tenant_id, ap.id, ap.person_id) = (s.tenant_id, s.appointment_id, p.id)
              join iam.company co on (co.tenant_id, co.id) = (ap.tenant_id, ap.company_id)
              join iam.department d on (d.tenant_id, d.company_id, d.id) = (ap.tenant_id, ap.company_id, ap.department_id)
              join iam.position pos on (pos.tenant_id, pos.company_id, pos.id) = (ap.tenant_id, ap.company_id, ap.position_id)
             where s.tenant_id = ? and s.tenant_id = iam.current_tenant() and s.id = ?
               and a.issuer collate pg_catalog."C" = ? and a.subject collate pg_catalog."C" = ?
               and t.authz_epoch = ? and t.authz_epoch = s.tenant_epoch and a.authz_epoch = s.account_epoch
               and t.state = 'ACTIVE' and a.state = 'ACTIVE' and p.state = 'ACTIVE' and ap.state = 'ACTIVE'
               and co.state = 'ACTIVE' and d.state = 'ACTIVE' and pos.state = 'ACTIVE'
               and t.effective_from <= pg_catalog.statement_timestamp()
               and (t.effective_to is null or pg_catalog.statement_timestamp() < t.effective_to)
               and ap.valid_from <= pg_catalog.statement_timestamp()
               and (ap.valid_to is null or pg_catalog.statement_timestamp() < ap.valid_to)
             limit 2 for share of a, p, pos nowait
            """;
    private final IdentityDirectory directory;

    public JdbcCurrentHumanSession(IdentityDirectory directory) { this.directory = Objects.requireNonNull(directory); }

    /** AuthenticatedSession must come from a fixed, currently active human client verifier. */
    public UUID tenantFor(AuthenticatedSession session) { return directory.tenantFor(session.human()); }

    /** Caller holds the organization tenant fence and tenant row before taking the shared PM-01 lock.
     * Those locks stabilize tenant, company, department and appointment; the remaining mutable identity rows
     * are locked by the query. Keep the borrowed transaction open through the write and decision.
     */
    public Context read(Connection c, AuthenticatedSession session, UUID expectedTenant, long expectedEpoch) throws SQLException {
        var tenant = tenantFor(session);
        if (!valid(tenant) || !tenant.equals(expectedTenant) || !valid(session.key()) || expectedEpoch < 0) return null;
        if (!SelectedSessionLock.tryAcquire(c, tenant, session.key())) {
            throw new SQLException("Current human session is busy", "55P03");
        }
        try (var q = c.prepareStatement(CURRENT)) {
            q.setObject(1, tenant);
            q.setObject(2, session.key());
            q.setString(3, session.human().issuer());
            q.setString(4, session.human().subject());
            q.setLong(5, expectedEpoch);
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                var result = new Context(id(r, "tenant_id"), id(r, "session_id"), id(r, "account_id"), id(r, "person_id"),
                        id(r, "appointment_id"), id(r, "company_id"), id(r, "department_id"), id(r, "position_id"),
                        counter(r, "account_epoch"), counter(r, "tenant_epoch"), counter(r, "row_version"));
                if (!tenant.equals(result.tenant()) || !session.key().equals(result.session())
                        || expectedEpoch != result.tenantEpoch() || result.rowVersion() < 1
                        || result.rowVersion() > 9_007_199_254_740_991L || r.next()) throw invalid();
                return result;
            }
        }
    }

    public record Context(UUID tenant, UUID session, UUID account, UUID person, UUID appointment, UUID company,
                          UUID department, UUID position, long accountEpoch, long tenantEpoch, long rowVersion) {}

    private static boolean valid(UUID id) { return id != null && (id.getMostSignificantBits() != 0 || id.getLeastSignificantBits() != 0); }
    private static UUID id(ResultSet rows, String field) throws SQLException {
        var value = rows.getObject(field, UUID.class);
        if (!valid(value)) throw invalid();
        return value;
    }
    private static long counter(ResultSet rows, String field) throws SQLException {
        long value = rows.getLong(field);
        if (rows.wasNull() || value < 0) throw invalid();
        return value;
    }
    private static SQLException invalid() { return new SQLException("Invalid current human session result"); }
}
