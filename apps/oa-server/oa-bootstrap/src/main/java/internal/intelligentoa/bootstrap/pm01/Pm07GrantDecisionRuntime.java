package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Approved PM-07 application operations, bound explicitly as {@value #BEAN_NAME}.
 * No implementation is registered by bootstrap. These are not repository methods: each must
 * revalidate the verified human's current OA tenant and appointment and authorize the exact
 * action and upstream request, including segregation of duties, publication, delegation and
 * explicit denies. Enforce the review sequence within that boundary; disclose a conflict only
 * after current authorization and result visibility are established. Do not replay a decision.
 * Treat reason text (optional only for approval) as protected input, never as a reason reference
 * or audit detail. Return a decision reference only after its decision, receipt and critical
 * audit commit atomically. Do not use owner credentials or assume the PM-01 pool grants this authority.
 */
public interface Pm07GrantDecisionRuntime {
    String BEAN_NAME = "pm07GrantDecisionRuntime";

    UUID approve(AuthenticatedSession human, UUID requestLookup, long expectedReviewSequence,
                 String reason, String idempotencyKey, RequestIds ids) throws SQLException;

    UUID reject(AuthenticatedSession human, UUID requestLookup, long expectedReviewSequence,
                String reason, String idempotencyKey, RequestIds ids) throws SQLException;
}
