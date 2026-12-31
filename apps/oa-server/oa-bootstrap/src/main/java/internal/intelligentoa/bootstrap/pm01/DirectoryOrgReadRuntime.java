package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.organization.DirectoryReadPort.Page;
import java.sql.SQLException;

/**
 * Trusted deployment bean for PM-04 only. There is no in-repository default implementation.
 * The deployment owner must attest the actual independent non-owner directory runtime, approved
 * fixed projection and lock/fence coverage, and governed org.read evidence source. A feature flag,
 * username, PM-01 pool, or unqualified directory port cannot supply this attestation.
 */
@FunctionalInterface
public interface DirectoryOrgReadRuntime {
    /**
     * Called at startup; fail if any required approval or actual runtime prerequisite is absent.
     * Supply the org-only reader backed by the approved directory implementation, not a test port.
     */
    Organizations attest();

    @FunctionalInterface
    interface Organizations {
        /**
         * Recheck the actual borrowed runtime identity and current locked human context and authority
         * on every request (including continuations), before any directory projection. Only the
         * authenticated human and fixed contract pagination inputs cross this boundary.
         */
        Page readOrganizations(AuthenticatedSession human, int pageSize, String cursor) throws SQLException;
    }
}
