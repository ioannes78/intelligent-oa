package internal.intelligentoa.identity;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.CONTEXT_INVALID;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.IDEMPOTENCY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;

import internal.intelligentoa.audit.IdentityAudit;
import internal.intelligentoa.audit.IdentityAudit.Action;
import internal.intelligentoa.audit.IdentityAudit.Result;
import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.common.SelectedSessionLock;
import internal.intelligentoa.identity.AppointmentSelection.Binding;
import internal.intelligentoa.identity.IdentityDirectory.Appointment;
import internal.intelligentoa.identity.IdentityDirectory.Profile;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** OA-side PM-01 application service; HTTP callers must supply a trusted, current human session. */
public final class IdentityContextService {
    // PM-01 uses numeric versions that are exact in JavaScript as well as Java.
    private static final long MAX_ROW_VERSION = 9_007_199_254_740_991L;
    private final TenantTransactions transactions;
    private final IdentityDirectory directory;
    private final IdentityAudit audit;
    private final SelfServicePolicy selfServicePolicy;

    public IdentityContextService(TenantTransactions transactions, IdentityDirectory directory, IdentityAudit audit,
                                  SelfServicePolicy selfServicePolicy) {
        this.transactions = Objects.requireNonNull(transactions);
        this.directory = Objects.requireNonNull(directory);
        this.audit = Objects.requireNonNull(audit);
        this.selfServicePolicy = Objects.requireNonNull(selfServicePolicy);
    }

    public ProfileView profile(AuthenticatedSession session, RequestIds requestIds) {
        return run(session, connection -> {
            SelectedSessionLock.acquire(connection, directory.tenantFor(session.human()), session.key());
            Profile who = directory.resolve(connection, session.human());
            Set<UUID> allowed = selfServicePolicy.allowedAppointments(connection, who, Action.PROFILE_READ);
            List<Appointment> visible = who.appointments().stream()
                    .filter(appointment -> allowed.contains(appointment.appointmentId())).toList();
            if (visible.isEmpty()) {
                return denied(connection, who, Action.PROFILE_READ, requestIds, Result.ACCESS_DENIED, ACCESS_DENIED);
            }
            Current previous = load(connection, who, session);
            Appointment current = null;
            if (previous != null) {
                try {
                    var bound = AppointmentSelection.requireCurrent(who, previous.binding());
                    if (allowed.contains(bound.appointmentId())) current = bound;
                } catch (Failure failure) {
                    if (failure.code() != CONTEXT_INVALID) throw failure;
                }
            }
            audit.append(connection, who.accountId(), current == null ? null : current.appointmentId(),
                    Action.PROFILE_READ, null, who.tenantEpoch(), Result.AUTHORIZED, requestIds);
            return new Outcome<>(new ProfileView(visible, current, version(previous)), null);
        });
    }

    public ContextView select(AuthenticatedSession session, UUID appointmentId, long expectedVersion,
                              String commandKey, RequestIds requestIds) {
        Objects.requireNonNull(appointmentId);
        ApiProtocol.expectedVersion(null, expectedVersion);
        if (expectedVersion > MAX_ROW_VERSION) throw new Failure(ErrorCode.INVALID_REQUEST);
        ApiProtocol.idempotencyKey(commandKey);
        return run(session, connection -> {
            SelectedSessionLock.acquire(connection, directory.tenantFor(session.human()), session.key());
            Profile who = directory.resolve(connection, session.human());
            // Check this exact appointment before loading any receipt or exposing its state.
            if (!selfServicePolicy.allowedAppointments(connection, who, Action.CONTEXT_SWITCH).contains(appointmentId)) {
                return denied(connection, who, Action.CONTEXT_SWITCH, requestIds, Result.ACCESS_DENIED, ACCESS_DENIED);
            }
            final Binding binding;
            try {
                binding = AppointmentSelection.select(who, appointmentId);
            } catch (Failure failure) {
                if (failure.code() != CONTEXT_INVALID) throw failure;
                return denied(connection, who, Action.CONTEXT_SWITCH, requestIds, Result.CONTEXT_INVALID, CONTEXT_INVALID);
            }
            Appointment chosen = AppointmentSelection.requireCurrent(who, binding);
            Current previous = load(connection, who, session);
            Replay replay = readReplay(connection, who, session, commandKey);
            if (replay != null) {
                if (!replay.appointmentId().equals(appointmentId) || replay.inputVersion() != expectedVersion) {
                    return denied(connection, who, Action.CONTEXT_SWITCH, requestIds, Result.REPLAY_CONFLICT, IDEMPOTENCY_CONFLICT);
                }
                if (previous == null || replay.resultVersion() != previous.version() || !previous.binding().equals(binding)) {
                    return denied(connection, who, Action.CONTEXT_SWITCH, requestIds, Result.CONTEXT_INVALID, VERSION_CONFLICT);
                }
                return new Outcome<>(new ContextView(chosen, replay.resultVersion()), null);
            }
            if (version(previous) != expectedVersion || expectedVersion == MAX_ROW_VERSION) {
                return denied(connection, who, Action.CONTEXT_SWITCH, requestIds, Result.CONTEXT_INVALID, VERSION_CONFLICT);
            }
            long nextVersion = expectedVersion + 1;
            persist(connection, binding, session, expectedVersion, nextVersion);
            persistReplay(connection, binding, session, commandKey, expectedVersion, nextVersion);
            audit.append(connection, who.accountId(), null, Action.CONTEXT_SWITCH, appointmentId,
                    who.tenantEpoch(), Result.AUTHORIZED, requestIds);
            return new Outcome<>(new ContextView(chosen, nextVersion), null);
        });
    }

    private <T> Outcome<T> denied(Connection connection, Profile who, Action action, RequestIds ids, Result reason, ErrorCode code) {
        audit.append(connection, who.accountId(), null, action, null, who.tenantEpoch(), reason, ids);
        // Return an internal outcome so the rejected attempt commits, separately from any business write.
        return new Outcome<>(null, code);
    }

    private <T> T run(AuthenticatedSession session, TenantTransactions.Work<Outcome<T>> work) {
        final Outcome<T> outcome;
        try {
            outcome = transactions.run(directory.tenantFor(session.human()), work);
        } catch (SQLException ex) {
            Failure safe = new Failure(DEPENDENCY_UNAVAILABLE);
            safe.initCause(ex);
            throw safe;
        }
        if (outcome.error() != null) throw new Failure(outcome.error());
        return outcome.data();
    }

    private static Current load(Connection connection, Profile who, AuthenticatedSession session) throws SQLException {
        try (var statement = connection.prepareStatement("""
                select account_id, appointment_id, account_epoch, tenant_epoch, row_version
                from iam.context_session where tenant_id = ? and id = ?
                """)) {
            statement.setObject(1, who.tenantId());
            statement.setObject(2, session.key());
            try (var rows = statement.executeQuery()) {
                if (!rows.next()) return null;
                if (!who.accountId().equals(rows.getObject("account_id", UUID.class))) throw new Failure(CONTEXT_INVALID);
                return new Current(new Binding(who.tenantId(), who.accountId(), who.personId(),
                        rows.getObject("appointment_id", UUID.class), rows.getLong("account_epoch"), rows.getLong("tenant_epoch")),
                        rows.getLong("row_version"));
            }
        }
    }

    private static Replay readReplay(Connection connection, Profile who, AuthenticatedSession session, String key) throws SQLException {
        try (var statement = connection.prepareStatement("""
                select appointment_id, input_version, result_version from iam.context_switch_command
                where tenant_id = ? and account_id = ? and session_id = ? and idempotency_key = ?
                """)) {
            statement.setObject(1, who.tenantId());
            statement.setObject(2, who.accountId());
            statement.setObject(3, session.key());
            statement.setString(4, key);
            try (var rows = statement.executeQuery()) {
                return rows.next() ? new Replay(rows.getObject(1, UUID.class), rows.getLong(2), rows.getLong(3)) : null;
            }
        }
    }

    private static void persist(Connection connection, Binding binding, AuthenticatedSession session,
                                long expected, long next) throws SQLException {
        String sql = expected == 0 ? """
                insert into iam.context_session
                  (appointment_id, account_epoch, tenant_epoch, row_version, updated_by, tenant_id, id, account_id, created_by)
                values (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """ : """
                update iam.context_session set appointment_id = ?, account_epoch = ?, tenant_epoch = ?, row_version = ?,
                  updated_by = ?, updated_at = statement_timestamp()
                where tenant_id = ? and id = ? and account_id = ? and row_version = ?
                """;
        try (var statement = connection.prepareStatement(sql)) {
            statement.setObject(1, binding.appointmentId());
            statement.setLong(2, binding.accountEpoch());
            statement.setLong(3, binding.tenantEpoch());
            statement.setLong(4, next);
            statement.setObject(5, binding.accountId());
            statement.setObject(6, binding.tenantId());
            statement.setObject(7, session.key());
            statement.setObject(8, binding.accountId());
            if (expected == 0) statement.setObject(9, binding.accountId());
            else statement.setLong(9, expected);
            if (statement.executeUpdate() != 1) throw new Failure(VERSION_CONFLICT);
        }
    }

    private static void persistReplay(Connection connection, Binding binding, AuthenticatedSession session,
                                      String key, long expected, long next) throws SQLException {
        try (var statement = connection.prepareStatement("""
                insert into iam.context_switch_command
                  (tenant_id, id, session_id, account_id, idempotency_key, appointment_id, input_version, result_version, created_by)
                values (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """)) {
            statement.setObject(1, binding.tenantId());
            statement.setObject(2, UUID.randomUUID());
            statement.setObject(3, session.key());
            statement.setObject(4, binding.accountId());
            statement.setString(5, key);
            statement.setObject(6, binding.appointmentId());
            statement.setLong(7, expected);
            statement.setLong(8, next);
            statement.setObject(9, binding.accountId());
            statement.executeUpdate();
        }
    }

    private static long version(Current current) { return current == null ? 0 : current.version(); }

    /** Session key is derived by the trusted, revocation-aware IdP adapter, never a bearer credential or browser input. */
    public record AuthenticatedSession(VerifiedHuman human, UUID key) {
        public AuthenticatedSession {
            Objects.requireNonNull(human);
            Objects.requireNonNull(key);
        }
    }

    /** Resolve independently authorized appointments for exactly one action, inside the tenant transaction. */
    @FunctionalInterface
    public interface SelfServicePolicy {
        Set<UUID> allowedAppointments(Connection transaction, Profile who, Action action) throws SQLException;
    }

    public record ProfileView(List<Appointment> appointments, Appointment context, long rowVersion) {
        public ProfileView { appointments = List.copyOf(appointments); }
    }
    public record ContextView(Appointment context, long rowVersion) {}
    private record Current(Binding binding, long version) {}
    private record Replay(UUID appointmentId, long inputVersion, long resultVersion) {}
    private record Outcome<T>(T data, ErrorCode error) {}
}
