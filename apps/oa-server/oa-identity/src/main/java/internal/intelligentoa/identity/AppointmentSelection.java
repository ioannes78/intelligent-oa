package internal.intelligentoa.identity;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.CONTEXT_INVALID;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityDirectory.Appointment;
import internal.intelligentoa.identity.IdentityDirectory.Profile;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/** Pure context binding rules. Persistent session and mutation controls are required at the HTTP boundary. */
public final class AppointmentSelection {
    private AppointmentSelection() {}

    /** The only client input is a requested appointment ID, not its owner, role, company or tenant. */
    public static Binding select(Profile current, UUID requestedAppointment) {
        Objects.requireNonNull(current);
        Appointment appointment = resolve(current, requestedAppointment).orElseThrow(() -> new Failure(CONTEXT_INVALID));
        return new Binding(current.tenantId(), current.accountId(), current.personId(), appointment.appointmentId(),
                current.accountEpoch(), current.tenantEpoch());
    }

    /** Re-evaluate against a fresh OA profile; never accept a stale binding as an authorization decision. */
    public static Appointment requireCurrent(Profile current, Binding existing) {
        Objects.requireNonNull(current);
        if (existing == null || !current.tenantId().equals(existing.tenantId())
                || !current.accountId().equals(existing.accountId()) || !current.personId().equals(existing.personId())
                || current.accountEpoch() != existing.accountEpoch() || current.tenantEpoch() != existing.tenantEpoch()) {
            throw new Failure(CONTEXT_INVALID);
        }
        return resolve(current, existing.appointmentId()).orElseThrow(() -> new Failure(CONTEXT_INVALID));
    }

    private static Optional<Appointment> resolve(Profile profile, UUID requested) {
        return profile.appointments().stream().filter(appointment -> appointment.appointmentId().equals(requested)).findFirst();
    }

    /** Internal session store type, not a client-provided payload or authorization grant. */
    public record Binding(UUID tenantId, UUID accountId, UUID personId, UUID appointmentId,
                          long accountEpoch, long tenantEpoch) {}
}
