package internal.intelligentoa.identity;

import internal.intelligentoa.common.OrganizationPolicyFence;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.UUID;

/** Owner-side read qualification only; does not authenticate or authorize a business action. */
public final class JdbcFencedHumanSession {
    private static final Instant EARLIEST = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant LATEST = Instant.parse("9999-12-31T23:59:59.999999Z");
    private final JdbcCurrentHumanSession human;

    public JdbcFencedHumanSession(JdbcCurrentHumanSession human) {
        this.human = Objects.requireNonNull(human);
    }

    public UUID tenantFor(AuthenticatedSession session) { return human.tenantFor(session); }

    /** Caller owns a bound READ COMMITTED transaction. Locks survive through its commit or rollback. */
    public Frame read(Connection c, AuthenticatedSession session, UUID tenant) throws SQLException {
        if (tenant == null || tenant.equals(new UUID(0, 0)) || session == null || !tenant.equals(tenantFor(session))) return null;
        // Same order as PM-08: organization fence, tenant row, then the PM-01 selected-session lock.
        OrganizationPolicyFence.read(c, tenant);
        long epoch;
        try (var q = c.prepareStatement("""
                select authz_epoch from iam.tenant where id = ? and id = iam.current_tenant() for share nowait
                """)) {
            q.setObject(1, tenant);
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                epoch = r.getLong(1);
                if (r.wasNull() || epoch < 0 || r.next()) throw unavailable();
            }
        }
        var context = human.read(c, session, tenant, epoch);
        if (context == null) return null;
        // After all locks, recheck the same temporal facts at the decision clock used by callers.
        try (var q = c.prepareStatement("""
                with decision_clock as materialized (select pg_catalog.statement_timestamp() as checked_at)
                select dc.checked_at from decision_clock dc, iam.tenant t, iam.appointment a
                 where t.id = ? and t.id = iam.current_tenant() and a.tenant_id = t.id and a.id = ?
                   and dc.checked_at >= t.effective_from and (t.effective_to is null or dc.checked_at < t.effective_to)
                   and dc.checked_at >= a.valid_from and (a.valid_to is null or dc.checked_at < a.valid_to)
                """)) {
            q.setObject(1, tenant);
            q.setObject(2, context.appointment());
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                var at = r.getObject(1, OffsetDateTime.class);
                if (at == null || r.next()) throw unavailable();
                var stamp = at.toInstant();
                if (stamp.isBefore(EARLIEST) || stamp.isAfter(LATEST) || stamp.getNano() % 1000 != 0) throw unavailable();
                return new Frame(context, stamp);
            }
        }
    }

    public record Frame(JdbcCurrentHumanSession.Context context, Instant at) {}

    private static SQLException unavailable() { return new SQLException("Current human context not confirmed"); }
}
