package internal.intelligentoa.organization;

import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import internal.intelligentoa.identity.JdbcFencedHumanSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/** Owner-side qualification only. Never bind the existing PM-01 runtime pool to these locking reads. */
final class JdbcDirectorySessions implements OrganizationDirectory.Sessions {
    private final JdbcFencedHumanSession human;

    JdbcDirectorySessions(JdbcCurrentHumanSession human) { this.human = new JdbcFencedHumanSession(human); }

    @Override public UUID tenantFor(AuthenticatedSession session) { return human.tenantFor(session); }

    @Override public OrganizationDirectory.Frame read(Connection c, AuthenticatedSession session, UUID tenant) throws SQLException {
        var frame = human.read(c, session, tenant);
        return frame == null ? null : new OrganizationDirectory.Frame(frame.context(), frame.at());
    }
}
