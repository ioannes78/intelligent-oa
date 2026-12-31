package internal.intelligentoa.identity;

import internal.intelligentoa.audit.IdentityAudit.Action;
import internal.intelligentoa.identity.IdentityContextService.SelfServicePolicy;
import internal.intelligentoa.identity.IdentityDirectory.Profile;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/** Reads the narrow PM-01 authority from PostgreSQL in the same tenant transaction as the operation. */
public final class JdbcPm01Authority implements SelfServicePolicy {
    private static final int MAX_APPOINTMENTS = 100;
    private static final String QUERY = """
            select appointment_id from iam.pm01_allowed_appointments(?, ?, ?, ?, ?, ?) limit 101
            """;

    @Override
    public Set<UUID> allowedAppointments(Connection transaction, Profile profile, Action action) throws SQLException {
        // Keep the action independent of request payloads, upstream roles and selection state.
        String code = switch (action) {
            case PROFILE_READ -> "profile.read";
            case CONTEXT_SWITCH -> "context.switch";
        };
        try (var query = transaction.prepareStatement(QUERY)) {
            query.setObject(1, profile.tenantId());
            query.setObject(2, profile.accountId());
            query.setObject(3, profile.personId());
            query.setLong(4, profile.accountEpoch());
            query.setLong(5, profile.tenantEpoch());
            query.setString(6, code);
            try (var rows = query.executeQuery()) {
                Set<UUID> allowed = new HashSet<>();
                while (rows.next()) {
                    UUID id = rows.getObject(1, UUID.class);
                    if (id == null || !allowed.add(id) || allowed.size() > MAX_APPOINTMENTS) {
                        throw new SQLException("Unexpected PM-01 authority result");
                    }
                }
                return Set.copyOf(allowed);
            }
        }
    }
}
