package internal.intelligentoa.organization;

import internal.intelligentoa.common.SelectedSessionLock;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.sql.Connection;
import java.sql.SQLException;

/** Verifies the exact OA-selected assignment on the caller's transaction. Does not authenticate a bearer token. */
public final class JdbcSelectedOrganizationSession implements OrganizationCommands.SessionCheck {
    private static final String CURRENT = """
            select 1 from iam.context_session s
            join iam.account a on (a.tenant_id, a.id) = (s.tenant_id, s.account_id)
            join iam.tenant t on t.id = s.tenant_id
            join iam.person p on (p.tenant_id, p.id) = (a.tenant_id, a.person_id)
            join iam.appointment ap on (ap.tenant_id, ap.id, ap.person_id) = (s.tenant_id, s.appointment_id, a.person_id)
            join iam.company c on (c.tenant_id, c.id) = (ap.tenant_id, ap.company_id)
            join iam.department d on (d.tenant_id, d.company_id, d.id) = (ap.tenant_id, ap.company_id, ap.department_id)
            join iam.position pos on (pos.tenant_id, pos.company_id, pos.id) = (ap.tenant_id, ap.company_id, ap.position_id)
            where s.tenant_id = ? and s.tenant_id = iam.current_tenant()
              and s.id = ? and a.id = ? and p.id = ? and ap.id = ?
              and s.account_epoch = ? and s.tenant_epoch = ?
              and a.authz_epoch = s.account_epoch and t.authz_epoch = s.tenant_epoch
              and t.state = 'ACTIVE' and a.state = 'ACTIVE' and p.state = 'ACTIVE' and ap.state = 'ACTIVE'
              and c.state = 'ACTIVE' and d.state = 'ACTIVE' and pos.state = 'ACTIVE'
              and t.effective_from <= pg_catalog.statement_timestamp()
              and (t.effective_to is null or pg_catalog.statement_timestamp() < t.effective_to)
              and ap.valid_from <= pg_catalog.statement_timestamp()
              and (ap.valid_to is null or pg_catalog.statement_timestamp() < ap.valid_to)
            limit 2
            """;

    @Override public boolean current(Connection c, Actor actor) throws SQLException {
        // Run while holding the organization/authorization fence. PM-01 only takes the selected-session
        // lock. Any future path needing both must keep this order: tenant fence, then session lock.
        if (!SelectedSessionLock.tryAcquire(c, actor.tenant(), actor.sessionId())) {
            throw new SQLException("Organization selected session lock is busy", "55P03");
        }
        try (var query = c.prepareStatement(CURRENT)) {
            query.setObject(1, actor.tenant());
            query.setObject(2, actor.sessionId());
            query.setObject(3, actor.account());
            query.setObject(4, actor.person());
            query.setObject(5, actor.appointment());
            query.setLong(6, actor.accountEpoch());
            query.setLong(7, actor.tenantEpoch());
            try (var rows = query.executeQuery()) {
                if (!rows.next()) return false;
                if (rows.getInt(1) != 1 || rows.wasNull() || rows.next()) throw new SQLException("Invalid selected organization session result");
                return true;
            }
        }
    }
}
