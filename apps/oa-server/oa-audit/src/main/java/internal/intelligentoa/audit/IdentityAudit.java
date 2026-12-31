package internal.intelligentoa.audit;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUDIT_UNAVAILABLE;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Append-only writer; the trusted tenant transaction also owns any associated durable command. */
public final class IdentityAudit {
    public void append(Connection connection, UUID actorId, UUID currentAppointment, Action action,
                       UUID approvedTarget, long policyVersion, Result result, RequestIds requestIds) {
        Objects.requireNonNull(actorId);
        Objects.requireNonNull(action);
        Objects.requireNonNull(result);
        Objects.requireNonNull(requestIds);
        try (var statement = connection.prepareStatement("select ops.append_identity_audit(?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            statement.setObject(1, UUID.randomUUID());
            statement.setObject(2, actorId);
            statement.setObject(3, currentAppointment);
            statement.setString(4, action.code);
            statement.setObject(5, approvedTarget);
            statement.setLong(6, policyVersion);
            statement.setString(7, result == Result.AUTHORIZED ? "ALLOW" : "DENY");
            statement.setString(8, result.name());
            statement.setString(9, requestIds.traceId());
            statement.execute();
        } catch (SQLException ex) {
            // Do not expose SQL, payloads, IdP details or DB credentials in the API error.
            Failure failure = new Failure(AUDIT_UNAVAILABLE);
            failure.initCause(ex);
            throw failure;
        }
    }

    public enum Action {
        PROFILE_READ("profile.read"), CONTEXT_SWITCH("context.switch");
        private final String code;
        Action(String code) { this.code = code; }
    }

    public enum Result { AUTHORIZED, ACCESS_DENIED, CONTEXT_INVALID, REPLAY_CONFLICT }
}
