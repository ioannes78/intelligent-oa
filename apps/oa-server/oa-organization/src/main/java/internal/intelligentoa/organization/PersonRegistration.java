package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;

import internal.intelligentoa.common.ApiProtocol.Failure;
import java.util.Objects;
import java.util.UUID;

/** PM-05 person-create plan; does not create an account, grant a role or create an appointment. */
public final class PersonRegistration {
    private PersonRegistration() {}

    /** Call after authorizing person.create over its trusted organizational scope; the storage layer
     * also enforces tenant-local identifiers and uniqueness within the same audited transaction.
     */
    public static Person plan(UUID tenant, UUID generatedId, String number, String name, Directory directory) {
        Objects.requireNonNull(tenant);
        Objects.requireNonNull(generatedId);
        Objects.requireNonNull(directory);
        if (!validInput(number, name)) throw new Failure(INVALID_REQUEST);
        Availability availability = directory.observe(tenant, generatedId, number);
        if (availability == null || !tenant.equals(availability.tenant())) throw new Failure(ACCESS_DENIED);
        if (!availability.tenantActive() || availability.keyExists() || availability.numberExists()) {
            throw new Failure(POLICY_CONFLICT);
        }
        return new Person(tenant, generatedId, number, name, 0);
    }

    static boolean validInput(String number, String name) { return valid(number, 64) && valid(name, 100); }

    private static boolean valid(String text, int max) {
        return text != null && !text.isBlank() && text.codePointCount(0, text.length()) <= max
                && text.codePoints().noneMatch(point -> Character.isISOControl(point)
                || point >= Character.MIN_SURROGATE && point <= Character.MAX_SURROGATE);
    }

    @FunctionalInterface
    public interface Directory {
        Availability observe(UUID tenant, UUID generatedId, String number);
    }

    public record Availability(UUID tenant, boolean tenantActive, boolean keyExists, boolean numberExists) {}
    /** New person is ACTIVE in V001; no password, external subject or organization assignment. */
    public record Person(UUID tenant, UUID id, String number, String name, long version) {}
}
