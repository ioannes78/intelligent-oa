package internal.intelligentoa.identity;

import internal.intelligentoa.audit.AuditHumanSessions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Owner-side PM-55 human qualification only. Not a Worker requester verifier or runtime registration. */
public final class JdbcAuditSessions implements AuditHumanSessions<AuthenticatedSession> {
    private final JdbcFencedHumanSession humans;

    public JdbcAuditSessions(JdbcFencedHumanSession humans) { this.humans = Objects.requireNonNull(humans); }

    @Override public UUID key(AuthenticatedSession verified) { return verified.key(); }
    @Override public UUID tenantFor(AuthenticatedSession verified) { return humans.tenantFor(verified); }

    @Override public Selected readLocked(Connection c, AuthenticatedSession verified, UUID boundTenant) throws SQLException {
        var frame = humans.read(c, verified, boundTenant);
        if (frame == null) return null;
        var actor = frame.context();
        return new Selected(actor.tenant(), actor.session(), actor.account(), actor.person(), actor.appointment(),
                actor.company(), actor.rowVersion(), actor.accountEpoch(), actor.tenantEpoch(), frame.at());
    }
}
