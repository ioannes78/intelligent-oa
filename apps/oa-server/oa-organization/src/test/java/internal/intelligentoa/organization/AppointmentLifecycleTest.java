package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VALIDATION_FAILED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;
import static internal.intelligentoa.organization.AppointmentLifecycle.AppointmentState.ACTIVE;
import static internal.intelligentoa.organization.AppointmentLifecycle.AppointmentState.ENDED;
import static internal.intelligentoa.organization.AppointmentLifecycle.DirectoryState.DISABLED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.AppointmentLifecycle.Appointment;
import internal.intelligentoa.organization.AppointmentLifecycle.AppointmentState;
import internal.intelligentoa.organization.AppointmentLifecycle.Company;
import internal.intelligentoa.organization.AppointmentLifecycle.Context;
import internal.intelligentoa.organization.AppointmentLifecycle.CreateRequest;
import internal.intelligentoa.organization.AppointmentLifecycle.Department;
import internal.intelligentoa.organization.AppointmentLifecycle.DirectoryState;
import internal.intelligentoa.organization.AppointmentLifecycle.EndRequest;
import internal.intelligentoa.organization.AppointmentLifecycle.HandoffVerifier;
import internal.intelligentoa.organization.AppointmentLifecycle.Ownership;
import internal.intelligentoa.organization.AppointmentLifecycle.Person;
import internal.intelligentoa.organization.AppointmentLifecycle.PersonAppointments;
import internal.intelligentoa.organization.AppointmentLifecycle.Position;
import internal.intelligentoa.organization.AppointmentLifecycle.Tenant;
import internal.intelligentoa.organization.AppointmentLifecycle.TenantState;
import internal.intelligentoa.organization.AppointmentLifecycle.VerifiedHandoff;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class AppointmentLifecycleTest {
    private static final long MAX_VERSION = 9_007_199_254_740_991L;
    private static final UUID TENANT = id(1);
    private static final UUID OTHER_TENANT = id(2);
    private static final UUID PERSON = id(3);
    private static final UUID OTHER_PERSON = id(4);
    private static final UUID COMPANY = id(5);
    private static final UUID OTHER_COMPANY = id(6);
    private static final UUID DEPARTMENT = id(7);
    private static final UUID POSITION = id(8);
    private static final UUID CURRENT = id(9);
    private static final UUID NEW = id(10);
    private static final UUID EVIDENCE = id(11);
    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant MIDDLE = START.plusSeconds(10);
    private static final Instant END = MIDDLE.plusSeconds(10);
    private static final Instant NOW = END.plusSeconds(10);
    private static final Context CONTEXT = new Context(TENANT, NOW);
    private static final Tenant TENANT_FACT = new Tenant(TENANT, TenantState.ACTIVE, START, null);
    private static final Ownership FACTS = new Ownership(TENANT_FACT,
            new Person(TENANT, PERSON, DirectoryState.ACTIVE), new Company(TENANT, COMPANY, DirectoryState.ACTIVE),
            new Department(TENANT, DEPARTMENT, COMPANY, DirectoryState.ACTIVE),
            new Position(TENANT, POSITION, COMPANY, DirectoryState.ACTIVE));

    @Test
    void acceptsEitherOrderOfTouchingHalfOpenWindowsAndUsesServerFactsForNewRow() {
        var current = row(CURRENT, COMPANY, true, START, MIDDLE, ACTIVE);
        assertEquals(row(NEW, COMPANY, true, MIDDLE, null, ACTIVE, 0),
                create(true, MIDDLE, null, current));
        assertEquals(row(NEW, COMPANY, true, START, MIDDLE, ACTIVE, 0),
                create(true, START, MIDDLE, row(CURRENT, COMPANY, true, MIDDLE, null, ACTIVE)));
    }

    @Test
    void rejectsOverlappingActivePrimaryEvenWhenTheWindowsAreNotCurrent() {
        reject(POLICY_CONFLICT,
                () -> create(true, MIDDLE.minusNanos(1_000), END, row(CURRENT, COMPANY, true, START, MIDDLE, ACTIVE)));
        reject(POLICY_CONFLICT,
                () -> create(true, NOW, null, row(CURRENT, COMPANY, true, START, null, ACTIVE)));
        reject(POLICY_CONFLICT, () -> create(true, NOW.plusSeconds(4), NOW.plusSeconds(8),
                row(CURRENT, COMPANY, true, NOW.plusSeconds(2), NOW.plusSeconds(6), ACTIVE)));
    }

    @Test
    void reservesRecordedEndedPrimaryHistoryButAllowsAdjacentReplacement() {
        var ended = row(CURRENT, COMPANY, true, START, MIDDLE, ENDED);
        reject(POLICY_CONFLICT, () -> create(true, START, END, ended));
        assertEquals(MIDDLE, create(true, MIDDLE, null, ended).validFrom());
        reject(POLICY_CONFLICT, () -> create(false, NOW, null, ended,
                row(id(12), COMPANY, true, START, END, ENDED)));
    }

    @Test
    void permitsPrimaryPerCompanyAndNonprimaryOverlap() {
        var crossCompanyPrimary = row(CURRENT, OTHER_COMPANY, true, START, null, ACTIVE);
        var sameCompanyNonprimary = row(id(12), COMPANY, false, START, null, ACTIVE);
        assertEquals(COMPANY, create(true, START, null, crossCompanyPrimary, sameCompanyNonprimary).companyId());
        assertFalse(create(false, START, null, row(CURRENT, COMPANY, true, START, null, ACTIVE)).primary());
    }

    @Test
    void validatesRequestWindowAndTenantHalfOpenEffectivity() {
        reject(VALIDATION_FAILED, () -> create(true, null, END));
        reject(VALIDATION_FAILED, () -> create(true, START, START));
        reject(VALIDATION_FAILED, () -> create(true, MIDDLE, START));
        reject(VALIDATION_FAILED, () -> create(true, START, END.plusNanos(1)));
        var request = request(true, START, null);
        var tenant = new Tenant(TENANT, TenantState.ACTIVE, NOW, NOW.plusSeconds(1));
        var facts = new Ownership(tenant, FACTS.person(), FACTS.company(), FACTS.department(), FACTS.position());
        assertEquals(NEW, AppointmentLifecycle.create(CONTEXT, NEW, request, facts, snapshot()).id());
        reject(ACCESS_DENIED, () -> AppointmentLifecycle.create(new Context(TENANT, NOW.plusSeconds(1)), NEW,
                request, facts, snapshot()));
        reject(ACCESS_DENIED, () -> AppointmentLifecycle.create(new Context(TENANT, NOW.minusSeconds(1)), NEW,
                request, facts, snapshot()));
    }

    @Test
    void rejectsCrossTenantAndMismatchedOwnershipEvenWithMatchingRequestIds() {
        reject(ACCESS_DENIED, () -> createWith(new Ownership(TENANT_FACT, FACTS.person(), FACTS.company(),
                new Department(OTHER_TENANT, DEPARTMENT, COMPANY, DirectoryState.ACTIVE), FACTS.position())));
        reject(ACCESS_DENIED, () -> createWith(new Ownership(TENANT_FACT, FACTS.person(), FACTS.company(),
                new Department(TENANT, DEPARTMENT, OTHER_COMPANY, DirectoryState.ACTIVE), FACTS.position())));
        reject(ACCESS_DENIED, () -> createWith(new Ownership(TENANT_FACT, FACTS.person(), FACTS.company(),
                FACTS.department(), new Position(TENANT, POSITION, OTHER_COMPANY, DirectoryState.ACTIVE))));
        reject(ACCESS_DENIED, () -> createWith(new Ownership(TENANT_FACT, new Person(TENANT, OTHER_PERSON,
                DirectoryState.ACTIVE), FACTS.company(), FACTS.department(), FACTS.position())));
        reject(ACCESS_DENIED, () -> AppointmentLifecycle.create(new Context(OTHER_TENANT, NOW), NEW,
                request(true, START, null), FACTS, snapshot()));
        reject(ACCESS_DENIED, () -> AppointmentLifecycle.create(null, NEW, request(true, START, null), FACTS, snapshot()));
    }

    @Test
    void cannotCreateAgainstInactiveOrMalformedDirectoryFacts() {
        reject(ACCESS_DENIED, () -> createWith(new Ownership(new Tenant(TENANT, TenantState.SUSPENDED, START, null),
                FACTS.person(), FACTS.company(), FACTS.department(), FACTS.position())));
        reject(POLICY_CONFLICT, () -> createWith(new Ownership(TENANT_FACT, new Person(TENANT, PERSON, DISABLED),
                FACTS.company(), FACTS.department(), FACTS.position())));
        reject(POLICY_CONFLICT, () -> createWith(new Ownership(TENANT_FACT, FACTS.person(),
                new Company(TENANT, COMPANY, DISABLED), FACTS.department(), FACTS.position())));
        reject(POLICY_CONFLICT, () -> createWith(new Ownership(TENANT_FACT, FACTS.person(), FACTS.company(),
                new Department(TENANT, DEPARTMENT, COMPANY, DISABLED), FACTS.position())));
        reject(POLICY_CONFLICT, () -> createWith(new Ownership(TENANT_FACT, FACTS.person(), FACTS.company(),
                FACTS.department(), new Position(TENANT, POSITION, COMPANY, DISABLED))));
        reject(POLICY_CONFLICT, () -> createWith(new Ownership(TENANT_FACT, FACTS.person(), FACTS.company(),
                FACTS.department(), new Position(TENANT, POSITION, COMPANY, null))));
    }

    @Test
    void rejectsMalformedOrMismatchedSnapshotsBeforeAllowingEvenNonprimaryCreation() {
        var request = request(false, START, null);
        var row = row(CURRENT, COMPANY, false, START, END, ACTIVE);
        for (var snapshot : List.of(new PersonAppointments(TENANT, PERSON, null),
                new PersonAppointments(TENANT, OTHER_PERSON, List.of()),
                new PersonAppointments(OTHER_TENANT, PERSON, List.of()), snapshot(row, row),
                snapshot(row(NEW, COMPANY, false, START, END, ACTIVE)),
                snapshot(row(CURRENT, COMPANY, false, START, null, ENDED)),
                snapshot(row(CURRENT, COMPANY, false, START, START, ACTIVE)),
                snapshot(row(CURRENT, COMPANY, false, START, END, null)),
                snapshot(row(CURRENT, COMPANY, false, START, END, ACTIVE, -1)),
                snapshot(new Appointment(OTHER_TENANT, CURRENT, PERSON, COMPANY, DEPARTMENT, POSITION,
                        false, START, END, ACTIVE, 0)),
                snapshot(new Appointment(TENANT, CURRENT, OTHER_PERSON, COMPANY, DEPARTMENT, POSITION,
                        false, START, END, ACTIVE, 0)))) {
            reject(POLICY_CONFLICT, () -> AppointmentLifecycle.create(CONTEXT, NEW, request, FACTS, snapshot));
        }
        reject(POLICY_CONFLICT, () -> AppointmentLifecycle.create(CONTEXT, NEW, request, FACTS, null));
        var mutableRows = new ArrayList<Appointment>();
        mutableRows.add(null);
        var nullRowSnapshot = new PersonAppointments(TENANT, PERSON, mutableRows);
        mutableRows.clear();
        reject(POLICY_CONFLICT, () -> AppointmentLifecycle.create(CONTEXT, NEW, request, FACTS, nullRowSnapshot));
    }

    @Test
    void endingPreservesPriorImageAndOwnershipAndOnlyShortensTheWindow() {
        var current = row(CURRENT, COMPANY, true, START, END, ACTIVE);
        var evidence = new VerifiedHandoff(EVIDENCE, TENANT, CURRENT, 7, MIDDLE);
        var change = end(current, 7, MIDDLE, (row, endAt) -> {
            assertSame(current, row);
            assertEquals(MIDDLE, endAt);
            return evidence;
        });
        assertSame(current, change.before());
        assertSame(evidence, change.handoff());
        assertEquals(row(CURRENT, COMPANY, true, START, MIDDLE, ENDED, 8), change.after());
        assertEquals(END, change.before().validTo());
        assertEquals(ACTIVE, change.before().state());
        assertEquals(END, end(current, 7, END, AppointmentLifecycleTest::verified).after().validTo());
        var open = row(CURRENT, COMPANY, true, START, null, ACTIVE);
        assertEquals(NOW, end(open, 7, NOW, AppointmentLifecycleTest::verified).after().validTo());
    }

    @Test
    void endingRejectsWrongTenantTargetStateOrVersionBeforeConsultingHandoff() {
        HandoffVerifier forbidden = (row, at) -> fail("handoff must not be checked for an invalid command");
        var current = row(CURRENT, COMPANY, true, START, END, ACTIVE);
        reject(VERSION_CONFLICT, () -> end(current, 6, MIDDLE, forbidden));
        reject(VERSION_CONFLICT, () -> end(current, 8, MIDDLE, forbidden));
        reject(INVALID_REQUEST, () -> end(current, -1, MIDDLE, forbidden));
        reject(POLICY_CONFLICT, () -> end(row(CURRENT, COMPANY, true, START, END, ENDED), 7, MIDDLE, forbidden));
        reject(INVALID_REQUEST, () -> end(current, MAX_VERSION + 1, MIDDLE, forbidden));
        reject(VERSION_CONFLICT, () -> end(row(CURRENT, COMPANY, true, START, END, ACTIVE, MAX_VERSION),
                MAX_VERSION, MIDDLE, forbidden));
        reject(POLICY_CONFLICT, () -> end(row(CURRENT, COMPANY, true, START, END, ACTIVE, MAX_VERSION + 1),
                7, MIDDLE, forbidden));
        reject(POLICY_CONFLICT, () -> end(row(CURRENT, COMPANY, true, START, START, ACTIVE), 7, MIDDLE, forbidden));
        reject(ACCESS_DENIED, () -> end(null, 7, MIDDLE, forbidden));
        reject(ACCESS_DENIED, () -> end(row(NEW, COMPANY, true, START, END, ACTIVE), 7, MIDDLE, forbidden));
        var otherTenant = new Appointment(OTHER_TENANT, CURRENT, PERSON, COMPANY, DEPARTMENT, POSITION,
                true, START, END, ACTIVE, 7);
        reject(ACCESS_DENIED, () -> end(otherTenant, 7, MIDDLE, forbidden));
    }

    @Test
    void endingRejectsInvalidTimeAndMissingOrUnboundServerEvidence() {
        var current = row(CURRENT, COMPANY, true, START, END, ACTIVE);
        HandoffVerifier forbidden = (row, at) -> fail("handoff must not be checked for an invalid time");
        reject(VALIDATION_FAILED, () -> end(current, 7, null, forbidden));
        reject(VALIDATION_FAILED, () -> end(current, 7, START, forbidden));
        reject(VALIDATION_FAILED, () -> end(current, 7, START.minusSeconds(1), forbidden));
        reject(VALIDATION_FAILED, () -> end(current, 7, MIDDLE.plusNanos(1), forbidden));
        reject(VALIDATION_FAILED, () -> end(current, 7, END.plusNanos(1_000), forbidden));
        reject(VALIDATION_FAILED, () -> end(row(CURRENT, COMPANY, true, START, null, ACTIVE),
                7, NOW.plusNanos(1_000), forbidden));
        reject(POLICY_CONFLICT, () -> end(current, 7, MIDDLE, null));
        reject(POLICY_CONFLICT, () -> end(current, 7, MIDDLE, (row, at) -> null));
        for (var evidence : List.of(new VerifiedHandoff(null, TENANT, CURRENT, 7, MIDDLE),
                new VerifiedHandoff(EVIDENCE, OTHER_TENANT, CURRENT, 7, MIDDLE),
                new VerifiedHandoff(EVIDENCE, TENANT, NEW, 7, MIDDLE),
                new VerifiedHandoff(EVIDENCE, TENANT, CURRENT, 6, MIDDLE),
                new VerifiedHandoff(EVIDENCE, TENANT, CURRENT, 7, END))) {
            reject(POLICY_CONFLICT, () -> end(current, 7, MIDDLE, (row, at) -> evidence));
        }
    }

    private static Appointment create(boolean primary, Instant from, Instant to, Appointment... rows) {
        return AppointmentLifecycle.create(CONTEXT, NEW, request(primary, from, to), FACTS, snapshot(rows));
    }

    private static Appointment createWith(Ownership ownership) {
        return AppointmentLifecycle.create(CONTEXT, NEW, request(true, START, null), ownership, snapshot());
    }

    private static CreateRequest request(boolean primary, Instant from, Instant to) {
        return new CreateRequest(PERSON, COMPANY, DEPARTMENT, POSITION, primary, from, to);
    }

    private static PersonAppointments snapshot(Appointment... rows) {
        return new PersonAppointments(TENANT, PERSON, List.of(rows));
    }

    private static Appointment row(UUID id, UUID company, boolean primary, Instant from, Instant to,
                                   AppointmentState state) {
        return row(id, company, primary, from, to, state, 7);
    }

    private static Appointment row(UUID id, UUID company, boolean primary, Instant from, Instant to,
                                   AppointmentState state, long version) {
        return new Appointment(TENANT, id, PERSON, company, DEPARTMENT, POSITION, primary, from, to, state, version);
    }

    private static AppointmentLifecycle.EndChange end(Appointment row, long version, Instant endAt,
                                                       HandoffVerifier verifier) {
        return AppointmentLifecycle.end(CONTEXT, TENANT_FACT, new EndRequest(CURRENT, version, endAt), row, verifier);
    }

    private static VerifiedHandoff verified(Appointment row, Instant endAt) {
        return new VerifiedHandoff(EVIDENCE, row.tenantId(), row.id(), row.version(), endAt);
    }

    private static void reject(ErrorCode code, Executable operation) {
        assertEquals(code, assertThrows(Failure.class, operation).code());
    }

    private static UUID id(long value) {
        return new UUID(0, value);
    }
}
