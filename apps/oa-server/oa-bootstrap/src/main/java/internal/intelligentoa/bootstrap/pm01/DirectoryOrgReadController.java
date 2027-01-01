package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.organization.DirectoryReadPort;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.SQLException;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Only the PM-04 organization projection can be registered here. No PM-05 handler exists. */
@RestController
@Lazy(false)
@ConditionalOnProperty(name = "oa.directory.org-read.enabled", havingValue = "true")
final class DirectoryOrgReadController {
    private final DirectoryReadHttp http;

    DirectoryOrgReadController(Pm01Authentication authentication, DirectoryOrgReadRuntime runtime) {
        if (!authentication.usesSignedAccessTokens()) {
            throw new IllegalStateException("PM-04 requires signed access token verification");
        }
        DirectoryOrgReadRuntime.Organizations organizations = attest(runtime);
        this.http = new DirectoryReadHttp(authentication, new DirectoryReadPort() {
            @Override public Page readOrganizations(AuthenticatedSession human, int pageSize, String cursor)
                    throws SQLException {
                return organizations.readOrganizations(human, pageSize, cursor);
            }

            @Override public Page readPeople(AuthenticatedSession human, int pageSize, String cursor) {
                throw new Failure(ACCESS_DENIED);
            }
        });
    }

    @GetMapping("/api/v1/orgs")
    public ResponseEntity<?> organizations(HttpServletRequest request) {
        return http.organizations(request);
    }

    ResponseEntity<?> browserOrganizations(HttpServletRequest request, Pm01WebSessionHttp browser) {
        return http.browserOrganizations(request, browser);
    }

    private static DirectoryOrgReadRuntime.Organizations attest(DirectoryOrgReadRuntime runtime) {
        try {
            var organizations = runtime.attest();
            if (organizations != null) return organizations;
        } catch (RuntimeException ignored) {
            // The attestor can have sensitive governance or connection diagnostics. Do not disclose them.
        }
        throw new IllegalStateException("PM-04 directory runtime is not attested");
    }
}
