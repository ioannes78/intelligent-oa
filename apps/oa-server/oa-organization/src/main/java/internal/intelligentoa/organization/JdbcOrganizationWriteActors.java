package internal.intelligentoa.organization;

import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.AuthenticatedActors;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Owner-side candidate; never use with the PM-01 runtime pool or as a source of action permission. */
public final class JdbcOrganizationWriteActors implements AuthenticatedActors {
    private final JdbcCurrentHumanSession human;

    public JdbcOrganizationWriteActors(JdbcCurrentHumanSession human) { this.human = Objects.requireNonNull(human); }

    @Override public UUID tenantFor(AuthenticatedSession session) { return session == null ? null : human.tenantFor(session); }

    /** The store already holds the organization write fence. Take the tenant write lock before the session lock. */
    @Override public Actor current(Connection c, UUID tenant, AuthenticatedSession session) throws SQLException {
        if (tenant == null || !tenant.equals(tenantFor(session))) return null;
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Organization write context requires the bound transaction");
        }
        long epoch;
        try (var q = c.prepareStatement("""
                select id, authz_epoch from iam.tenant
                where id = ? and id = iam.current_tenant() for no key update nowait
                """)) {
            q.setObject(1, tenant);
            try (var rows = q.executeQuery()) {
                if (!rows.next()) return null;
                if (!tenant.equals(rows.getObject(1, UUID.class))) throw invalid();
                epoch = rows.getLong(2);
                if (rows.wasNull() || epoch < 0 || rows.next()) throw invalid();
            }
        }
        var context = human.read(c, session, tenant, epoch);
        return context == null ? null : new Actor(context.tenant(), context.account(), context.person(), context.appointment(),
                context.accountEpoch(), context.tenantEpoch(), context.session());
    }

    private static SQLException invalid() { return new SQLException("Invalid organization write context tenant row"); }
}
