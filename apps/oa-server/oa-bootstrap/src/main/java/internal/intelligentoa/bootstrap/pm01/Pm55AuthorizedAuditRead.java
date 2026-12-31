package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Trusted, read-only PM-55 application entry point; explicitly bind it as {@value #BEAN_NAME}.
 * This is not a repository port: implementations must resolve the OA tenant from the verified human,
 * revalidate the selected appointment and epochs, and authorize the exact R19/current-company/S2
 * action, window, and fixed projection with explicit deny taking precedence on every page.
 * Use the governed transaction and least-privilege role for the fixed historical grant-execution
 * projection; never infer company from a current appointment or fall back to base-table reads.
 * Preserve the application's denial audit, cursor binding and failure handling. Do not implement this
 * port with owner credentials, the PM-01 pool, or solely with IdP claims or an HTTP-supplied identifier.
 * No production implementation or database privileges are supplied by the HTTP registration.
 */
@FunctionalInterface
public interface Pm55AuthorizedAuditRead {
    String BEAN_NAME = "pm55AuthorizedAuditRead";

    Page readCurrentCompany(AuthenticatedSession human, Instant from, Instant to, int pageSize, String cursor,
                            RequestIds ids);

    record Page(List<Entry> entries, String nextCursor) {
        public Page { entries = List.copyOf(entries); }
    }

    record Entry(UUID id, String action, String outcome, Instant occurredAt) {}
}
