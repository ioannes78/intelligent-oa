package internal.intelligentoa.identity;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.CONTEXT_INVALID;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityDirectory.Appointment;
import internal.intelligentoa.identity.IdentityDirectory.Profile;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AppointmentSelectionTest {
    private static final UUID TENANT = id(1), ACCOUNT = id(2), PERSON = id(3);
    private static final Appointment PRIMARY = new Appointment(id(4), id(5), "Synthetic A", id(6), "D-A", id(7), "P-A", true);
    private static final Appointment SECONDARY = new Appointment(id(8), id(9), "Synthetic B", id(10), "D-B", id(11), "P-B", false);
    private static final Profile ACTIVE = new Profile(TENANT, ACCOUNT, PERSON, 1, 2, List.of(PRIMARY, SECONDARY));

    @Test
    void resolvesOnlyTheExplicitCurrentAppointment() {
        var binding = AppointmentSelection.select(ACTIVE, SECONDARY.appointmentId());
        assertEquals(SECONDARY, AppointmentSelection.requireCurrent(ACTIVE, binding));
        invalid(() -> AppointmentSelection.select(ACTIVE, id(99)));
        invalid(() -> AppointmentSelection.select(ACTIVE, null));
    }

    @Test
    void refusesBindingsAfterRevocationOrIdentityChange() {
        var binding = AppointmentSelection.select(ACTIVE, PRIMARY.appointmentId());
        invalid(() -> AppointmentSelection.requireCurrent(new Profile(TENANT, ACCOUNT, PERSON, 2, 2, ACTIVE.appointments()), binding));
        invalid(() -> AppointmentSelection.requireCurrent(new Profile(TENANT, ACCOUNT, PERSON, 1, 3, ACTIVE.appointments()), binding));
        invalid(() -> AppointmentSelection.requireCurrent(new Profile(TENANT, ACCOUNT, PERSON, 1, 2, List.of(SECONDARY)), binding));
        invalid(() -> AppointmentSelection.requireCurrent(new Profile(id(99), ACCOUNT, PERSON, 1, 2, ACTIVE.appointments()), binding));
        invalid(() -> AppointmentSelection.requireCurrent(new Profile(TENANT, id(99), PERSON, 1, 2, ACTIVE.appointments()), binding));
        invalid(() -> AppointmentSelection.requireCurrent(ACTIVE, null));
    }

    @Test
    void tenantResolutionUsesAnExactAllowlistedIssuer() {
        String issuer = "https://idp.invalid/realms/syn-one";
        var directory = new IdentityDirectory(Map.of(issuer, TENANT));
        assertEquals(TENANT, directory.tenantFor(new VerifiedHuman(issuer, "synthetic-one")));
        assertThrows(Failure.class, () -> directory.tenantFor(new VerifiedHuman(issuer + "/", "synthetic-one")));
    }

    private static UUID id(long value) { return new UUID(0L, value); }

    private static void invalid(Runnable call) {
        assertEquals(CONTEXT_INVALID, assertThrows(Failure.class, call::run).code());
    }
}
