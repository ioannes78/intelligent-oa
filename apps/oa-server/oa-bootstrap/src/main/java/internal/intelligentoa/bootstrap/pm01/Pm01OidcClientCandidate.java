package internal.intelligentoa.bootstrap.pm01;

import java.net.URI;
import java.util.Map;

import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;

/** Inert configuration candidate; not a Spring bean or an entry point. */
final class Pm01OidcClientCandidate {
    static final String REGISTRATION_ID = "pm01";
    static final String END_SESSION_ENDPOINT = "end_session_endpoint";
    private static final String CALLBACK_PATH = "/oidc/pm01/callback";
    private static final String SIGNED_OUT_PATH = "/oidc/pm01/signed-out";
    private static final String KEYCLOAK_OIDC_PATH = "/protocol/openid-connect";
    private static final int MAX_BASE_URI_LENGTH = 255;

    private final ClientRegistration registration;
    private final String postLogoutRedirectUri;

    private Pm01OidcClientCandidate(ClientRegistration registration, String postLogoutRedirectUri) {
        this.registration = registration;
        this.postLogoutRedirectUri = postLogoutRedirectUri;
    }

    /** Accepts only preapproved server configuration, never values from a servlet request. */
    static Pm01OidcClientCandidate fromTrustedConfiguration(String issuer, String webOrigin,
            String callbackUri, String postLogoutRedirectUri, String clientId) {
        URI issuerUri = requireHttpsUri(issuer, "issuer");
        if (!issuerUri.getRawPath().matches("/realms/[A-Za-z0-9][A-Za-z0-9._-]{0,127}")) {
            throw new IllegalArgumentException("Expected an exact Keycloak realm issuer");
        }
        URI origin = requireHttpsUri(webOrigin, "web origin");
        if (!origin.getRawPath().isEmpty()) {
            throw new IllegalArgumentException("Expected a web origin without a path");
        }
        requireExactRedirect(callbackUri, webOrigin + CALLBACK_PATH, "callback URI");
        requireExactRedirect(postLogoutRedirectUri, webOrigin + SIGNED_OUT_PATH, "post-logout redirect URI");
        if (clientId == null || !clientId.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}")) {
            throw new IllegalArgumentException("Expected an explicit public client ID");
        }

        // Construct from the pinned realm, not from discovery or an independently settable endpoint.
        String endpointBase = issuer + KEYCLOAK_OIDC_PATH;
        var registration = ClientRegistration.withRegistrationId(REGISTRATION_ID)
                .clientId(clientId)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .scope(OidcScopes.OPENID)
                .redirectUri(callbackUri)
                .issuerUri(issuer)
                .authorizationUri(endpointBase + "/auth")
                .tokenUri(endpointBase + "/token")
                .jwkSetUri(endpointBase + "/certs")
                .providerConfigurationMetadata(Map.of(END_SESSION_ENDPOINT, endpointBase + "/logout"))
                .clientSettings(ClientRegistration.ClientSettings.builder().requireProofKey(true).build())
                .build();
        return new Pm01OidcClientCandidate(registration, postLogoutRedirectUri);
    }

    ClientRegistration registration() {
        return this.registration;
    }

    // Configuration only; no logout handler or token transport is selected or exercised here.
    String postLogoutRedirectUri() {
        return this.postLogoutRedirectUri;
    }

    OAuth2AuthorizationRequestResolver authorizationRequestResolver() {
        // The SDK applies PKCE for this registration. Refuse to emit an SDK request if it
        // cannot produce S256; never fall back to a plain challenge. This does not validate
        // callback state, nonce, or browser-session binding, which require later wiring.
        var resolver = new DefaultOAuth2AuthorizationRequestResolver(
                new InMemoryClientRegistrationRepository(this.registration));
        resolver.setAuthorizationRequestCustomizer(Pm01OidcClientCandidate::requireS256);
        return resolver;
    }

    static void requireS256(OAuth2AuthorizationRequest.Builder builder) {
        builder.additionalParameters(parameters -> {
            if (!"S256".equals(parameters.get(PkceParameterNames.CODE_CHALLENGE_METHOD))
                    || !(parameters.get(PkceParameterNames.CODE_CHALLENGE) instanceof String challenge)
                    || !challenge.matches("[A-Za-z0-9_-]{43}")
                    || parameters.containsKey(PkceParameterNames.CODE_VERIFIER)) {
                throw new IllegalStateException("Expected an S256 PKCE authorization request");
            }
        });
        builder.attributes(attributes -> {
            if (!(attributes.get(PkceParameterNames.CODE_VERIFIER) instanceof String verifier)
                    || !verifier.matches("[A-Za-z0-9._~-]{43,128}")) {
                throw new IllegalStateException("Expected an SDK-held PKCE verifier");
            }
        });
    }

    private static void requireExactRedirect(String actual, String expected, String field) {
        // Compare the literal, not a decoded or normalized URL or a URI template.
        if (!expected.equals(actual)) {
            throw new IllegalArgumentException("Expected exact same-origin " + field);
        }
    }

    private static URI requireHttpsUri(String value, String field) {
        URI uri = null;
        if (value != null && value.length() <= MAX_BASE_URI_LENGTH) {
            try {
                uri = URI.create(value);
            }
            catch (IllegalArgumentException ignored) {
                // Do not include configuration values in diagnostics.
            }
        }
        if (uri == null || !"https".equals(uri.getScheme()) || uri.getHost() == null
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
                || uri.getPort() == 0 || uri.getPort() > 65535
                || !uri.getRawAuthority().equals(uri.getHost() + (uri.getPort() < 0 ? "" : ":" + uri.getPort()))) {
            throw new IllegalArgumentException("Expected an absolute HTTPS " + field);
        }
        return uri;
    }
}
