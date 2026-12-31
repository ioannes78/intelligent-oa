package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.PersonRegistration.Availability;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class PersonRegistrationTest {
    private static final UUID TENANT = new UUID(0, 1), ID = new UUID(0, 2);

    @Test
    void onlyPlansPersonWithTrustedIdentity() {
        var result = PersonRegistration.plan(TENANT, ID, "SYN-001", "合成人员", (tenant, id, number) -> {
            assertEquals(TENANT, tenant);
            assertEquals(ID, id);
            assertEquals("SYN-001", number);
            return new Availability(tenant, true, false, false);
        });
        assertEquals(new PersonRegistration.Person(TENANT, ID, "SYN-001", "合成人员", 0), result);
    }

    @Test
    void invalidPayloadDoesNotQueryAvailability() {
        assertEquals(INVALID_REQUEST, assertThrows(Failure.class, () -> PersonRegistration.plan(TENANT, ID, "\n", "Person",
                (tenant, id, number) -> fail("Unexpected repository call"))).code());
        assertEquals(INVALID_REQUEST, assertThrows(Failure.class, () -> PersonRegistration.plan(TENANT, ID, "A", "人".repeat(101),
                (tenant, id, number) -> fail("Unexpected repository call"))).code());
    }

    @Test
    void rejectsDuplicatesSuspendedTenantsAndUntrustedFacts() {
        for (var state : new Availability[]{new Availability(TENANT, true, true, false),
                new Availability(TENANT, true, false, true), new Availability(TENANT, false, false, false)}) {
            assertEquals(POLICY_CONFLICT, assertThrows(Failure.class,
                    () -> PersonRegistration.plan(TENANT, ID, "A", "Person", (tenant, id, number) -> state)).code());
        }
        for (var state : new Availability[]{null, new Availability(new UUID(0, 3), true, false, false)}) {
            assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                    () -> PersonRegistration.plan(TENANT, ID, "A", "Person", (tenant, id, number) -> state)).code());
        }
    }
}
