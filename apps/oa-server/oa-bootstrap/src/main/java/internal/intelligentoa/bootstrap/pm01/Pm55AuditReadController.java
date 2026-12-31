package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Opt-in HTTP registration only. No export mapping and no default authority or database adapter. */
@RestController
@ConditionalOnProperty(name = "oa.pm55.audit-read.enabled", havingValue = "true")
final class Pm55AuditReadController {
    private final AuditAccessHttp http;

    Pm55AuditReadController(@Qualifier("pm01Authentication") Pm01Authentication authentication,
                            @Qualifier(Pm55AuthorizedAuditRead.BEAN_NAME) Optional<Pm55AuthorizedAuditRead> read) {
        http = new AuditAccessHttp(authentication, new AuditAccessHttp.Operations() {
            @Override
            public AuditAccessHttp.Page read(AuthenticatedSession who, AuditAccessHttp.Window window, int pageSize,
                                             String cursor, RequestIds ids) {
                var port = read.orElseThrow(() -> new Failure(DEPENDENCY_UNAVAILABLE));
                var result = port.readCurrentCompany(who, window.from(), window.to(), pageSize, cursor, ids);
                if (result == null) throw new Failure(DEPENDENCY_UNAVAILABLE);
                return new AuditAccessHttp.Page(result.entries().stream().map(row ->
                        new AuditAccessHttp.Entry(row.id(), row.action(), row.outcome(), row.occurredAt())).toList(),
                        result.nextCursor());
            }

            @Override
            public UUID queue(AuthenticatedSession who, AuditAccessHttp.Window window, UUID approvalLookup,
                              String key, RequestIds ids) {
                throw new Failure(DEPENDENCY_UNAVAILABLE);
            }
        });
    }

    @GetMapping(path = "/api/v1/audit", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> read(HttpServletRequest request) {
        return http.read(request);
    }
}
