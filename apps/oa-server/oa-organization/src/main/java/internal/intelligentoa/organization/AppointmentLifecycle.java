package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VALIDATION_FAILED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;

import internal.intelligentoa.common.ApiProtocol.Failure;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Pure appointment rules for DEL-03, DEL-10, DEL-13 and V001. No authority or storage is wired here.
 * A future write adapter must separately enforce the exact action and scope. In one tenant-scoped
 * transaction it must follow the shared tenant/lifecycle guard protocol (V005), including when no
 * appointments exist, stabilize ownership/state facts and the end target, and read the complete
 * authoritative snapshot under those protections before evaluating the rules. It must hold them
 * through the write, using exact-version compare-and-set for ending and preserving history.
 * Supply finite PostgreSQL-representable instants at microsecond precision; a fractional microsecond
 * is rejected rather than rounded across a boundary. V001 is read-only for the runtime role;
 * database writes, lock behavior and concurrent invariant verification are NOT-RUN.
 */
public final class AppointmentLifecycle {
    private static final long MAX_VERSION = 9_007_199_254_740_991L;

    private AppointmentLifecycle() {}

    public enum TenantState { ACTIVE, SUSPENDED }
    public enum DirectoryState { ACTIVE, DISABLED }
    public enum AppointmentState { ACTIVE, ENDED }

    /** Tenant and as-of time come from the trusted server context, never the request. */
    public record Context(UUID tenantId, Instant asOf) {}

    public record Tenant(UUID id, TenantState state, Instant effectiveFrom, Instant effectiveTo) {}
    public record Person(UUID tenantId, UUID id, DirectoryState state) {}
    public record Company(UUID tenantId, UUID id, DirectoryState state) {}
    public record Department(UUID tenantId, UUID id, UUID companyId, DirectoryState state) {}
    public record Position(UUID tenantId, UUID id, UUID companyId, DirectoryState state) {}

    /** Authoritative rows, not request DTOs. V001 links position to company, not directly to department. */
    public record Ownership(Tenant tenant, Person person, Company company, Department department, Position position) {}

    public record Appointment(UUID tenantId, UUID id, UUID personId, UUID companyId, UUID departmentId,
                              UUID positionId, boolean primary, Instant validFrom, Instant validTo,
                              AppointmentState state, long version) {}

    /** All rows for this tenant/person, across companies and time; not a page or a current-at-asOf filter. */
    public record PersonAppointments(UUID tenantId, UUID personId, List<Appointment> rows) {
        public PersonAppointments {
            if (rows != null) {
                rows = Collections.unmodifiableList(new ArrayList<>(rows));
            }
        }
    }

    /** Requested references are lookup keys, never proof of ownership or state. */
    public record CreateRequest(UUID personId, UUID companyId, UUID departmentId, UUID positionId,
                                boolean primary, Instant validFrom, Instant validTo) {}

    public record EndRequest(UUID appointmentId, long expectedVersion, Instant endAt) {}

    /**
     * Server-owned verification port, never constructed from an HTTP claim. Return evidence only
     * after verifying authoritative handoff for this exact appointment revision and effective end;
     * return null when unavailable or not verified. The rule itself does not perform a handoff.
     */
    @FunctionalInterface
    public interface HandoffVerifier {
        VerifiedHandoff verify(Appointment current, Instant endAt);
    }

    public record VerifiedHandoff(UUID evidenceId, UUID tenantId, UUID appointmentId,
                                  long appointmentVersion, Instant effectiveEnd) {}

    /** A proposed replacement and its immutable prior image, not a deletion or rewrite of history. */
    public record EndChange(Appointment before, Appointment after, VerifiedHandoff handoff) {}

    /** Propose an ACTIVE, version-zero appointment using an ID assigned by the server. */
    public static Appointment create(Context context, UUID newId, CreateRequest request,
                                     Ownership ownership, PersonAppointments snapshot) {
        requireContext(context);
        if (request == null || request.personId == null || request.companyId == null
                || request.departmentId == null || request.positionId == null) {
            throw new Failure(INVALID_REQUEST);
        }
        if (!validWindow(request.validFrom, request.validTo)) {
            throw new Failure(VALIDATION_FAILED);
        }
        if (newId == null || ownership == null || ownership.person == null || ownership.company == null
                || ownership.department == null || ownership.position == null) {
            throw new Failure(POLICY_CONFLICT);
        }
        requireActiveTenant(context, ownership.tenant);
        var person = ownership.person;
        var company = ownership.company;
        var department = ownership.department;
        var position = ownership.position;
        requireTenant(context, person.tenantId);
        requireTenant(context, company.tenantId);
        requireTenant(context, department.tenantId);
        requireTenant(context, position.tenantId);
        if (person.id == null || company.id == null || department.id == null || position.id == null
                || department.companyId == null || position.companyId == null
                || person.state == null || company.state == null || department.state == null || position.state == null) {
            throw new Failure(POLICY_CONFLICT);
        }
        if (!person.id.equals(request.personId) || !company.id.equals(request.companyId)
                || !department.id.equals(request.departmentId) || !position.id.equals(request.positionId)
                || !company.id.equals(department.companyId) || !company.id.equals(position.companyId)) {
            throw new Failure(ACCESS_DENIED);
        }
        if (person.state != DirectoryState.ACTIVE || company.state != DirectoryState.ACTIVE
                || department.state != DirectoryState.ACTIVE || position.state != DirectoryState.ACTIVE) {
            throw new Failure(POLICY_CONFLICT);
        }
        var candidate = new Appointment(context.tenantId, newId, person.id, company.id, department.id,
                position.id, request.primary, request.validFrom, request.validTo, AppointmentState.ACTIVE, 0);
        validateSnapshot(candidate, snapshot);
        return candidate;
    }

    /**
     * End now or record a verified past end; a future instant would incorrectly mark the row ENDED now.
     * Do not move the existing expiry later. The person or organization may already be disabled;
     * ending does not make them eligible again, and preserves the ownership on the stored appointment.
     */
    public static EndChange end(Context context, Tenant tenant, EndRequest request, Appointment current,
                                HandoffVerifier verifier) {
        requireContext(context);
        if (request == null || request.appointmentId == null || !validVersion(request.expectedVersion)) {
            throw new Failure(INVALID_REQUEST);
        }
        requireActiveTenant(context, tenant);
        if (current == null || !request.appointmentId.equals(current.id)) {
            throw new Failure(ACCESS_DENIED);
        }
        requireTenant(context, current.tenantId);
        requireWellFormed(current);
        if (current.version != request.expectedVersion || current.version == MAX_VERSION) {
            throw new Failure(VERSION_CONFLICT);
        }
        if (current.state != AppointmentState.ACTIVE) {
            throw new Failure(POLICY_CONFLICT);
        }
        if (!exactInstant(request.endAt) || !current.validFrom.isBefore(request.endAt)
                || context.asOf.isBefore(request.endAt)
                || (current.validTo != null && current.validTo.isBefore(request.endAt))) {
            throw new Failure(VALIDATION_FAILED);
        }
        var evidence = verifier == null ? null : verifier.verify(current, request.endAt);
        if (evidence == null || evidence.evidenceId == null || !current.tenantId.equals(evidence.tenantId)
                || !current.id.equals(evidence.appointmentId) || current.version != evidence.appointmentVersion
                || !request.endAt.equals(evidence.effectiveEnd)) {
            throw new Failure(POLICY_CONFLICT);
        }
        var ended = new Appointment(current.tenantId, current.id, current.personId, current.companyId,
                current.departmentId, current.positionId, current.primary, current.validFrom,
                request.endAt, AppointmentState.ENDED, current.version + 1);
        return new EndChange(current, ended, evidence);
    }

    private static void validateSnapshot(Appointment candidate, PersonAppointments snapshot) {
        if (snapshot == null || !candidate.tenantId.equals(snapshot.tenantId)
                || !candidate.personId.equals(snapshot.personId) || snapshot.rows == null) {
            throw new Failure(POLICY_CONFLICT);
        }
        Set<UUID> seen = new HashSet<>();
        seen.add(candidate.id);
        List<Appointment> companyPrimaries = new ArrayList<>();
        if (candidate.primary) {
            companyPrimaries.add(candidate);
        }
        for (Appointment row : snapshot.rows) {
            requireWellFormed(row);
            if (!candidate.tenantId.equals(row.tenantId) || !candidate.personId.equals(row.personId)
                    || !seen.add(row.id)) {
                throw new Failure(POLICY_CONFLICT);
            }
            if (row.primary && candidate.companyId.equals(row.companyId)) {
                // ENDED primary windows still hold their recorded interval; do not rewrite that history.
                companyPrimaries.add(row);
            }
        }
        companyPrimaries.sort(Comparator.comparing(Appointment::validFrom));
        Appointment previous = null;
        for (Appointment row : companyPrimaries) {
            // With [start, end), equality at the boundary does not overlap; null end is unbounded.
            if (previous != null && (previous.validTo == null || row.validFrom.isBefore(previous.validTo))) {
                throw new Failure(POLICY_CONFLICT);
            }
            previous = row;
        }
    }

    private static void requireWellFormed(Appointment row) {
        if (row == null || row.tenantId == null || row.id == null || row.personId == null || row.companyId == null
                || row.departmentId == null || row.positionId == null || row.state == null
                || !validVersion(row.version) || !validWindow(row.validFrom, row.validTo)
                || (row.state == AppointmentState.ENDED && row.validTo == null)) {
            throw new Failure(POLICY_CONFLICT);
        }
    }

    private static boolean validVersion(long version) {
        return version >= 0 && version <= MAX_VERSION;
    }

    private static boolean validWindow(Instant start, Instant end) {
        return exactInstant(start) && (end == null || (exactInstant(end) && start.isBefore(end)));
    }

    private static boolean exactInstant(Instant time) {
        return time != null && time.getNano() % 1_000 == 0;
    }

    private static void requireContext(Context context) {
        if (context == null || context.tenantId == null || !exactInstant(context.asOf)) {
            throw new Failure(ACCESS_DENIED);
        }
    }

    private static void requireTenant(Context context, UUID tenantId) {
        if (!context.tenantId.equals(tenantId)) {
            throw new Failure(ACCESS_DENIED);
        }
    }

    private static void requireActiveTenant(Context context, Tenant tenant) {
        if (tenant == null) {
            throw new Failure(ACCESS_DENIED);
        }
        requireTenant(context, tenant.id);
        if (tenant.state == null || !validWindow(tenant.effectiveFrom, tenant.effectiveTo)) {
            throw new Failure(POLICY_CONFLICT);
        }
        if (tenant.state != TenantState.ACTIVE || context.asOf.isBefore(tenant.effectiveFrom)
                || (tenant.effectiveTo != null && !context.asOf.isBefore(tenant.effectiveTo))) {
            throw new Failure(ACCESS_DENIED);
        }
    }
}
