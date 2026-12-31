package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;

import internal.intelligentoa.authorization.GrantReviewWorkflow.Action;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.SQLException;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** Default-off PM-07 registration; the wider grant transport is never registered as a controller. */
@RestController
@Lazy(false)
@ConditionalOnProperty(name = "oa.pm07.grant-decision.enabled", havingValue = "true")
final class Pm07GrantDecisionController {
    private final GrantWriteHttp approval;
    private final GrantWriteHttp rejection;

    Pm07GrantDecisionController(@Qualifier("pm01Authentication") Pm01Authentication bearer,
                                @Qualifier(Pm07GrantDecisionRuntime.BEAN_NAME) Pm07GrantDecisionRuntime runtime) {
        approval = new GrantWriteHttp(bearer, new DecisionOnly(Action.APPROVE, runtime::approve));
        rejection = new GrantWriteHttp(bearer, new DecisionOnly(Action.REJECT, runtime::reject));
    }

    @PostMapping("/api/v1/grant-requests/{id}/approve")
    public ResponseEntity<?> approve(HttpServletRequest request) {
        return approval.handle(request);
    }

    @PostMapping("/api/v1/grant-requests/{id}/reject")
    public ResponseEntity<?> reject(HttpServletRequest request) {
        return rejection.handle(request);
    }

    @FunctionalInterface
    private interface Decision {
        UUID record(AuthenticatedSession human, UUID requestLookup, long sequence, String reason,
                    String key, RequestIds ids) throws SQLException;
    }

    // Pin each MVC mapping to its exact operation even if the raw servlet URI disagrees with it.
    private record DecisionOnly(Action action, Decision operation) implements GrantWriteHttp.Operations {
        @Override
        public UUID decide(AuthenticatedSession human, GrantWriteHttp.DecisionInput input,
                           String key, RequestIds ids) throws SQLException {
            if (input.action() != action) throw new Failure(INVALID_REQUEST);
            return operation.record(human, input.requestLookup(), input.expectedReviewSequence(), input.reason(), key, ids);
        }

        @Override
        public UUID createRoleDraft(AuthenticatedSession human, GrantWriteHttp.DraftInput input, String key, RequestIds ids) {
            throw new Failure(DEPENDENCY_UNAVAILABLE);
        }

        @Override
        public GrantWriteHttp.Effect execute(AuthenticatedSession human, GrantWriteHttp.ExecutionInput input,
                                             String key, RequestIds ids) {
            throw new Failure(DEPENDENCY_UNAVAILABLE);
        }
    }
}
