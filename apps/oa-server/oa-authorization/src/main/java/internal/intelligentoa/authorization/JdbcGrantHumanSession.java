package internal.intelligentoa.authorization;

import internal.intelligentoa.authorization.GrantExecution.Boundary;
import internal.intelligentoa.authorization.GrantReviewWorkflow.Performer;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Selected human principal only; cannot supply action policy, delegation, or approval. */
final class JdbcGrantHumanSession implements GrantExecution.HumanSessionSource {
    private final JdbcCurrentHumanSession sessions;

    JdbcGrantHumanSession(JdbcCurrentHumanSession sessions) { this.sessions = Objects.requireNonNull(sessions); }

    @Override public UUID tenantFor(AuthenticatedSession session) { return sessions.tenantFor(session); }

    @Override public Performer current(Connection c, AuthenticatedSession session, Boundary locked) throws SQLException {
        if (locked == null) return null;
        var row = sessions.read(c, session, locked.tenant(), locked.epoch());
        return row == null ? null : new Performer(row.tenant(), row.account(), row.person(), row.appointment());
    }
}
