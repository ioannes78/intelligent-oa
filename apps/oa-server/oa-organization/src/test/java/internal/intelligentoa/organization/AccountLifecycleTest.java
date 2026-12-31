package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;
import static internal.intelligentoa.organization.AccountLifecycle.State.ACTIVE;
import static internal.intelligentoa.organization.AccountLifecycle.State.DISABLED;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.AccountLifecycle.Account;
import internal.intelligentoa.organization.AccountLifecycle.Preconditions;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AccountLifecycleTest {
    private static final UUID TENANT = new UUID(0, 1), ACCOUNT = new UUID(0, 2), PERSON = new UUID(0, 3);
    private static final Account CURRENT = new Account(TENANT, ACCOUNT, PERSON, "https://id.invalid/realms/synthetic",
            "synthetic-identity", ACTIVE, 4, 16);
    private final List<String> checks = new ArrayList<>();
    private final Preconditions ready = new Preconditions() {
        public void requireHandoverTracking(Account account) { checks.add("handover:" + account.id()); }
        public void requireEligibleReactivation(Account account) { checks.add("reactivate:" + account.id()); }
    };

    @Test
    void disablingBumpsAuthorityEpochWithoutReassigningIdentity() {
        var result = AccountLifecycle.change(TENANT, ACCOUNT, 4, DISABLED, CURRENT, ready);
        assertEquals(List.of("handover:" + ACCOUNT), checks);
        assertEquals(CURRENT, result.before());
        assertEquals(DISABLED, result.after().state());
        assertEquals(5, result.after().version());
        assertEquals(17, result.after().authorizationEpoch());
        assertEquals(PERSON, result.after().person());
        assertEquals(CURRENT.issuer(), result.after().issuer());
        assertEquals(CURRENT.subject(), result.after().subject());
    }

    @Test
    void reactivationHasSeparateTrustedPreconditionsAndNeverRestoresOldEpoch() {
        var ended = AccountLifecycle.change(TENANT, ACCOUNT, 4, DISABLED, CURRENT, ready).after();
        var newState = AccountLifecycle.change(TENANT, ACCOUNT, 5, ACTIVE, ended, ready).after();
        assertEquals(List.of("handover:" + ACCOUNT, "reactivate:" + ACCOUNT), checks);
        assertEquals(18, newState.authorizationEpoch());
        assertEquals(6, newState.version());
    }

    @Test
    void deniesMissingForeignStaleAndInertTransitionsBeforeConsultingDependencies() {
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                () -> AccountLifecycle.change(new UUID(0, 9), ACCOUNT, 4, DISABLED, CURRENT, ready)).code());
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                () -> AccountLifecycle.change(TENANT, new UUID(0, 9), 4, DISABLED, CURRENT, ready)).code());
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                () -> AccountLifecycle.change(TENANT, ACCOUNT, 4, DISABLED, null, ready)).code());
        assertEquals(VERSION_CONFLICT, assertThrows(Failure.class,
                () -> AccountLifecycle.change(TENANT, ACCOUNT, 3, DISABLED, CURRENT, ready)).code());
        assertEquals(POLICY_CONFLICT, assertThrows(Failure.class,
                () -> AccountLifecycle.change(TENANT, ACCOUNT, 4, ACTIVE, CURRENT, ready)).code());
        assertTrue(checks.isEmpty());
    }

    @Test
    void missingTrustedLifecycleEvidenceDoesNotProduceAWritePlan() {
        var unavailable = new Preconditions() {
            public void requireHandoverTracking(Account account) { throw new Failure(POLICY_CONFLICT); }
            public void requireEligibleReactivation(Account account) { throw new Failure(POLICY_CONFLICT); }
        };
        assertEquals(POLICY_CONFLICT, assertThrows(Failure.class,
                () -> AccountLifecycle.change(TENANT, ACCOUNT, 4, DISABLED, CURRENT, unavailable)).code());
        var max = new Account(TENANT, ACCOUNT, PERSON, CURRENT.issuer(), CURRENT.subject(), ACTIVE, 4, Long.MAX_VALUE);
        assertEquals(POLICY_CONFLICT, assertThrows(Failure.class,
                () -> AccountLifecycle.change(TENANT, ACCOUNT, 4, DISABLED, max, ready)).code());
        assertTrue(checks.isEmpty());
    }
}
