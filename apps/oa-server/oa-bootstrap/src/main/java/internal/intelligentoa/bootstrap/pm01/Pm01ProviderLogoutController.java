package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;

import internal.intelligentoa.common.ApiProtocol.Failure;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.time.Duration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;

/** Optional Keycloak-confirmed sign-out. The return is not proof that the IdP session ended. */
@RestController
@ConditionalOnProperty(name = {"oa.pm01.web.enabled", "oa.pm01.web.provider-logout.enabled"}, havingValue = "true")
final class Pm01ProviderLogoutController {
    static final String START = "/oidc/pm01/logout/provider";
    static final String RETURN = "/oidc/pm01/signed-out";
    static final String BINDING_COOKIE = "__Host-OA_PM01_LOGOUT";
    private final Pm01BrowserRuntime.WebSettings web;
    private final Pm01WebSessionHttp bridge;
    private final Pm01ServletWebSessions sessions;
    private final Pm01LogoutTransactions transactions;
    private final String endSessionUrl;
    private final String returnUrl;

    Pm01ProviderLogoutController(Pm01BrowserRuntime.WebSettings web, Pm01WebSessionHttp bridge,
                                 Pm01ServletWebSessions sessions, Pm01LogoutTransactions transactions) {
        this.web = web;
        this.bridge = bridge;
        this.sessions = sessions;
        this.transactions = transactions;
        String origin = web.origin().toString();
        var candidate = Pm01OidcClientCandidate.fromTrustedConfiguration(web.issuer(), origin,
                origin + Pm01BrowserRuntime.CALLBACK, origin + RETURN, web.humanClientId());
        this.endSessionUrl = (String) candidate.registration().getProviderDetails().getConfigurationMetadata()
                .get(Pm01OidcClientCandidate.END_SESSION_ENDPOINT);
        this.returnUrl = candidate.postLogoutRedirectUri();
    }

    @PostMapping(path = START)
    ResponseEntity<Void> start(HttpServletRequest request) {
        if (!entry(request, "POST", START)) return reply(HttpStatus.FORBIDDEN.value()).build();
        try {
            var proof = bridge.logoutProof(request, START);
            // The lock in the Servlet adapter binds validation and removal to the same session generation.
            // Even inability to allocate an exit transaction cannot restore the local session.
            if (!sessions.logoutForProvider(request, proof.marker(), proof.csrf())) throw new Failure(ACCESS_DENIED);
            var pending = transactions.issue().orElseThrow(() -> new Failure(DEPENDENCY_UNAVAILABLE));
            URI target = UriComponentsBuilder.fromUriString(endSessionUrl)
                    .queryParam("client_id", web.humanClientId()).queryParam("post_logout_redirect_uri", returnUrl)
                    .queryParam("state", pending.state()).build().encode().toUri();
            var binding = ResponseCookie.from(BINDING_COOKIE, pending.browserBinding()).secure(true).httpOnly(true)
                    .sameSite("Lax").path("/").maxAge(Duration.ofSeconds(Pm01LogoutTransactions.TTL_SECONDS)).build();
            return reply(303).location(target).header(HttpHeaders.SET_COOKIE, binding.toString()).build();
        } catch (Failure denied) {
            return reply(denied.code().status()).build();
        } catch (RuntimeException ignored) {
            return reply(DEPENDENCY_UNAVAILABLE.status()).build();
        }
    }

    @GetMapping(path = RETURN)
    ResponseEntity<Void> signedOut(HttpServletRequest request) {
        // Return only consumes a separate exit transaction. Never read, create, rotate or clear the OA session.
        if (!entry(request, "GET", RETURN) || request.getContentLengthLong() > 0
                || request.getHeader(HttpHeaders.TRANSFER_ENCODING) != null
                || request.getHeader(HttpHeaders.AUTHORIZATION) != null) return reply(400).build();
        String query = request.getQueryString();
        // Exactly one canonical state parameter; no decoded aliases, duplicates, errors, or return target.
        if (query == null || query.length() != 49 || !query.startsWith("state=")) return reply(400).build();
        String binding = null;
        var cookies = request.getCookies();
        if (cookies != null) for (var cookie : cookies) {
            if (!BINDING_COOKIE.equals(cookie.getName())) continue;
            if (binding != null || cookie.getValue() == null) return reply(400).build();
            binding = cookie.getValue();
        }
        if (!transactions.consume(query.substring(6), binding)) return reply(400).build();
        // Let the independent short-lived cookie expire; clearing it on a late response could clobber a newer exit.
        return reply(204).build();
    }

    private boolean entry(HttpServletRequest request, String method, String path) {
        return web.matches(request) && request.getDispatcherType() == DispatcherType.REQUEST
                && method.equals(request.getMethod()) && path.equals(request.getRequestURI());
    }

    private static ResponseEntity.BodyBuilder reply(int status) {
        return ResponseEntity.status(status).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header("Referrer-Policy", "no-referrer").header("X-Content-Type-Options", "nosniff");
    }
}
