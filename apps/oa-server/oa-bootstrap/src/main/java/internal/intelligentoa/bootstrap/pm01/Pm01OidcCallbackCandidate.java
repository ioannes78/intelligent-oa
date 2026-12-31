package internal.intelligentoa.bootstrap.pm01;

import java.net.URL;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

/** Inert callback-only candidate: no beans, routes, persistence, refresh or business authorization. */
final class Pm01OidcCallbackCandidate {
    private static final OAuth2Error DENIED = new OAuth2Error("invalid_pm01_callback");
    private static final Pattern BEARER_VALUE = Pattern.compile("[A-Za-z0-9._~+/\\-]++=*+");
    private static final int MAX_IDENTITY_LENGTH = 255;
    private static final int MAX_BEARER_LENGTH = 16_384;
    private static final String SID = "sid";

    private final ClientRegistration registration;
    private final String issuer;
    private final Clock clock;

    Pm01OidcCallbackCandidate(Pm01OidcClientCandidate trustedConfiguration, Clock clock) {
        this.registration = trustedConfiguration.registration();
        this.issuer = this.registration.getProviderDetails().getIssuerUri();
        this.clock = Objects.requireNonNull(clock);
    }

    /**
     * A candidate for the SDK's post-provider converter, before the filter saves the authorized client.
     * The input must come directly from successful Spring Security OIDC callback authentication, including
     * SDK signature, issuer, audience and nonce validation and the authorization code transaction bound to the
     * browser's SDK authorization request. SDK objects, including isAuthenticated(), are not proof of provenance.
     * This hook never validates state, nonce, signatures or authorization codes itself.
     *
     * @see OAuth2LoginAuthenticationFilter#setAuthenticationResultConverter(Converter)
     */
    Converter<OAuth2LoginAuthenticationToken, OAuth2AuthenticationToken> authenticationResultConverter() {
        return login -> {
            CheckedLogin checked = requireLogin(login);
            // Do not copy provider authorities into a PM-01 authority decision.
            return new OAuth2AuthenticationToken(checked.principal(), List.of(), registration.getRegistrationId());
        };
    }

    /**
     * Checks the objects from the same in-memory SDK callback, not a client loaded by name from a service,
     * a prior callback, or a deserialized cache. The SDK filter constructs the authorized client from the
     * same registration and access-token object it passed to the converter. Use the SDK's validated
     * result only. This is not a cookie/session, bearer authentication, logout, or browser output API.
     */
    AcceptedCallback acceptForServer(OAuth2LoginAuthenticationToken login, OAuth2AuthenticationToken authentication,
            OAuth2AuthorizedClient authorizedClient) {
        CheckedLogin checked = requireLogin(login);
        if (authentication == null || !authentication.isAuthenticated()
                || !registration.getRegistrationId().equals(authentication.getAuthorizedClientRegistrationId())
                || authentication.getPrincipal() != checked.principal()
                || !checked.subject().equals(authentication.getName())
                || authorizedClient == null || authorizedClient.getClientRegistration() != registration
                || !checked.subject().equals(authorizedClient.getPrincipalName())
                || authorizedClient.getAccessToken() != checked.accessToken()
                || authorizedClient.getRefreshToken() != null) {
            throw denied();
        }
        return new AcceptedCallback(issuer, checked.subject(), checked.sid(), checked.accessToken());
    }

    private CheckedLogin requireLogin(OAuth2LoginAuthenticationToken login) {
        // The probe uses a single in-memory ClientRegistration instance from trusted configuration.
        if (login == null || !login.isAuthenticated() || login.getClientRegistration() != registration
                || !(login.getPrincipal() instanceof OidcUser principal) || principal.getUserInfo() != null
                || login.getRefreshToken() != null) {
            throw denied();
        }
        Instant now = clock.instant();
        OidcIdToken idToken = principal.getIdToken();
        OAuth2AccessToken accessToken = login.getAccessToken();
        if (idToken == null || !usableAt(idToken.getIssuedAt(), idToken.getExpiresAt(), now)
                || accessToken == null || !OAuth2AccessToken.TokenType.BEARER.equals(accessToken.getTokenType())
                || !usableAt(accessToken.getIssuedAt(), accessToken.getExpiresAt(), now)) {
            throw denied();
        }
        String bearer = accessToken.getTokenValue();
        if (bearer == null || bearer.length() > MAX_BEARER_LENGTH || !BEARER_VALUE.matcher(bearer).matches()
                || bearer.equals(idToken.getTokenValue())) {
            throw denied();
        }
        // Read identity from the validated ID token, not merged UserInfo, authorities or a servlet parameter.
        var claims = idToken.getClaims();
        Object issuerClaim = claims.get(IdTokenClaimNames.ISS);
        // Spring's default ID-token decoder converts iss to URL. Never use URL.equals (may resolve DNS).
        if (!issuer.equals(issuerClaim instanceof URL url ? url.toExternalForm() : issuerClaim)
                || !(claims.get(IdTokenClaimNames.SUB) instanceof String subject) || !isIdentityText(subject)
                || !subject.equals(principal.getName())
                || !(claims.get(SID) instanceof String sid) || !isIdentityText(sid)) {
            throw denied();
        }
        return new CheckedLogin(principal, subject, sid, accessToken);
    }

    private static boolean usableAt(Instant issuedAt, Instant expiresAt, Instant now) {
        return issuedAt != null && expiresAt != null && !issuedAt.isAfter(now) && expiresAt.isAfter(now);
    }

    private static boolean isIdentityText(String text) {
        return !text.isBlank() && text.length() <= MAX_IDENTITY_LENGTH && text.codePoints().noneMatch(codePoint ->
                Character.isISOControl(codePoint)
                        || (codePoint >= Character.MIN_SURROGATE && codePoint <= Character.MAX_SURROGATE));
    }

    private static OAuth2AuthenticationException denied() {
        return new OAuth2AuthenticationException(DENIED, "PM-01 OIDC callback denied");
    }

    private record CheckedLogin(OidcUser principal, String subject, String sid, OAuth2AccessToken accessToken) {
        @Override
        public String toString() {
            return "CheckedLogin[redacted]";
        }
    }

    /** Server-only callback evidence, not an OA authentication or serializable browser DTO. */
    static final class AcceptedCallback {
        private final String issuer;
        private final String subject;
        private final String sid;
        private final OAuth2AccessToken accessToken;

        private AcceptedCallback(String issuer, String subject, String sid, OAuth2AccessToken accessToken) {
            this.issuer = issuer;
            this.subject = subject;
            this.sid = sid;
            this.accessToken = accessToken;
        }

        String issuer() { return issuer; }
        String subject() { return subject; }
        String sid() { return sid; } // IdP session only, not the local browser session identifier.
        // SDK response deadline (e.g. derived from expires_in); not the signed JWT/live expiry.
        Instant sdkAccessTokenDeadline() { return accessToken.getExpiresAt(); }

        // Pass unchanged to existing server-side PM-01 verification. Use the signed token/live introspection
        // for authoritative expiry, and match their verified issuer/subject/sid before establishing any OA
        // session. Do not require the SDK response deadline to equal the authoritative expiry.
        String bearerForPm01() { return accessToken.getTokenValue(); }

        @Override
        public String toString() {
            return "AcceptedCallback[redacted]";
        }
    }
}
