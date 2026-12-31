package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;

import internal.intelligentoa.common.ApiProtocol.Failure;
import java.util.Objects;
import java.util.UUID;

/** PM-05 managed account-state preflight, not the emergency access cut-off path.
 * Call only inside an independently authorized and locked mutation.
 */
public final class AccountLifecycle {
    private static final long MAX_VERSION = 9_007_199_254_740_991L;

    private AccountLifecycle() {}

    /** State changes never replace the account-to-person or IdP mapping. OA epoch invalidation must
     * commit with the state change and audit; Keycloak/session/assignment integration is separate.
     */
    public static Transition change(UUID trustedTenant, UUID target, long version, State desired, Account current,
                                    Preconditions preconditions) {
        Objects.requireNonNull(trustedTenant);
        Objects.requireNonNull(preconditions);
        if (target == null || desired == null || version < 0 || version > MAX_VERSION) throw new Failure(INVALID_REQUEST);
        if (current == null || !trustedTenant.equals(current.tenant()) || !target.equals(current.id())) {
            throw new Failure(ACCESS_DENIED);
        }
        if (current.version() != version || version == MAX_VERSION) throw new Failure(VERSION_CONFLICT);
        if (desired == current.state() || current.authorizationEpoch() == Long.MAX_VALUE) throw new Failure(POLICY_CONFLICT);
        if (desired == State.DISABLED) preconditions.requireHandoverTracking(current);
        else preconditions.requireEligibleReactivation(current);
        return new Transition(current, new Account(trustedTenant, target, current.person(), current.issuer(),
                current.subject(), desired, version + 1, current.authorizationEpoch() + 1));
    }

    public enum State { ACTIVE, DISABLED }

    public record Account(UUID tenant, UUID id, UUID person, String issuer, String subject, State state,
                          long version, long authorizationEpoch) {
        public Account {
            Objects.requireNonNull(tenant);
            Objects.requireNonNull(id);
            Objects.requireNonNull(person);
            Objects.requireNonNull(state);
            if (!validIdentityText(issuer) || !validIdentityText(subject) || version < 0 || version > MAX_VERSION
                    || authorizationEpoch < 0) throw new Failure(POLICY_CONFLICT);
        }

        private static boolean validIdentityText(String text) {
            return text != null && !text.isBlank() && text.length() <= 255
                    && text.codePoints().noneMatch(point -> Character.isISOControl(point)
                    || point >= Character.MIN_SURROGATE && point <= Character.MAX_SURROGATE);
        }
    }

    public record Transition(Account before, Account after) {}

    public interface Preconditions {
        /** Ensure outstanding assignments can be tracked in a handover or exception queue; their completion
         * must not be required before urgent access revocation. Never accept a caller flag as evidence.
         */
        void requireHandoverTracking(Account account);
        /** Trusted lifecycle adapter; verifies active person and eligibility, no conflicting active account, and explicit approval. */
        void requireEligibleReactivation(Account account);
    }
}
