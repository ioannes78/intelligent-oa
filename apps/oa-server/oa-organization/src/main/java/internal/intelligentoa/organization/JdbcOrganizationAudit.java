package internal.intelligentoa.organization;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.organization.OrganizationCommands.Action;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.Effect;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Types;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/** V007 append adapter only. The caller owns the transaction; no independent connection or runtime grant. */
public final class JdbcOrganizationAudit implements OrganizationCommands.Audit {
    private static final Pattern TRACE = Pattern.compile("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    private static final String APPEND = "select ops.append_org_audit(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    private final Supplier<UUID> recordId;

    public JdbcOrganizationAudit() { this(UUID::randomUUID); }
    JdbcOrganizationAudit(Supplier<UUID> recordId) { this.recordId = Objects.requireNonNull(recordId); }

    @Override public void success(Connection c, Actor actor, Action action, Effect effect,
                                  long policyVersion, RequestIds ids) throws SQLException {
        append(c, actor, action, Objects.requireNonNull(effect), policyVersion, "ALLOW", "AUTHORIZED", ids);
    }

    @Override public void denial(Connection c, Actor actor, Action action, ErrorCode code,
                                 long policyVersion, RequestIds ids) throws SQLException {
        String reason = switch (code) {
            case ACCESS_DENIED, IDEMPOTENCY_CONFLICT, INVALID_REQUEST, POLICY_CONFLICT, VALIDATION_FAILED, VERSION_CONFLICT -> code.name();
            default -> throw new SQLException("Unsupported organization audit denial");
        };
        append(c, actor, action, null, policyVersion, "DENY", reason, ids);
    }

    private void append(Connection c, Actor actor, Action action, Effect effect,
                        long version, String outcome, String reason, RequestIds ids) throws SQLException {
        if (ids == null || !TRACE.matcher(ids.traceId()).matches()) throw new SQLException("Invalid server trace identifier");
        UUID id = recordId.get();
        if (version < 0 || id == null) throw new SQLException("Missing audit metadata");
        try (var stmt = c.prepareStatement(APPEND)) {
            stmt.setObject(1, id);
            stmt.setObject(2, actor.account());
            stmt.setObject(3, actor.appointment());
            stmt.setString(4, action.code());
            if (effect == null) {
                stmt.setNull(5, Types.OTHER);
                stmt.setNull(6, Types.BIGINT);
            } else {
                stmt.setObject(5, effect.resource());
                stmt.setLong(6, effect.version());
            }
            stmt.setLong(7, version);
            stmt.setString(8, outcome);
            stmt.setString(9, reason);
            stmt.setString(10, ids.traceId());
            try (var rows = stmt.executeQuery()) {
                if (!rows.next() || rows.next()) throw new SQLException("Unexpected organization audit result");
            }
        }
    }
}
