package internal.intelligentoa.bootstrap.pm01;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;

/** Synthetic assertions, run with java -ea; no server, Spring context, or outbound requests. */
final class Pm01OidcClientCandidateSelfTest {
    private static final String ISSUER = "https://identity.example.invalid/realms/pm01-synthetic";
    private static final String ORIGIN = "https://oa.example.invalid";
    private static final String CALLBACK = ORIGIN + "/oidc/pm01/callback";
    private static final String EXIT = ORIGIN + "/oidc/pm01/signed-out";
    private static final String CLIENT = "oa-pm01-human";
    private static final String ENDPOINT_BASE = ISSUER + "/protocol/openid-connect";

    @org.junit.jupiter.api.Test
    void sdkBoundaries() throws Exception {
        if (!Pm01OidcClientCandidateSelfTest.class.desiredAssertionStatus()) {
            throw new IllegalStateException("Launch this self-test with -ea");
        }
        var candidate = Pm01OidcClientCandidate.fromTrustedConfiguration(ISSUER, ORIGIN, CALLBACK, EXIT, CLIENT);
        registrationIsPinned(candidate);
        malformedConfigurationIsRejected();
        configurationBoundsAreEnforced();
        authorizationRequestUsesSdkS256AndPinnedUrls(candidate);
        weakenedPkceIsRejected();
        System.out.println("PM-01 OIDC candidate self-test passed (configuration and SDK authorization request only)");
    }

    private static void registrationIsPinned(Pm01OidcClientCandidate candidate) {
        var registration = candidate.registration();
        assert "pm01".equals(registration.getRegistrationId());
        assert CLIENT.equals(registration.getClientId());
        assert ClientAuthenticationMethod.NONE.equals(registration.getClientAuthenticationMethod());
        assert registration.getClientSecret() == null || registration.getClientSecret().isEmpty();
        assert AuthorizationGrantType.AUTHORIZATION_CODE.equals(registration.getAuthorizationGrantType());
        assert registration.getScopes().equals(Set.of("openid"));
        assert registration.getClientSettings().isRequireProofKey();
        assert CALLBACK.equals(registration.getRedirectUri());
        assert EXIT.equals(candidate.postLogoutRedirectUri());
        var provider = registration.getProviderDetails();
        assert ISSUER.equals(provider.getIssuerUri());
        assert (ENDPOINT_BASE + "/auth").equals(provider.getAuthorizationUri());
        assert (ENDPOINT_BASE + "/token").equals(provider.getTokenUri());
        assert (ENDPOINT_BASE + "/certs").equals(provider.getJwkSetUri());
        assert provider.getConfigurationMetadata().equals(Map.of("end_session_endpoint", ENDPOINT_BASE + "/logout"));
        assert provider.getUserInfoEndpoint().getUri() == null;
    }

    private static void malformedConfigurationIsRejected() {
        for (String issuer : List.of("http://localhost/realms/pm01-synthetic", ISSUER + "/", ISSUER + "/../other",
                ISSUER + "?realm=other", ISSUER + "#fragment", ENDPOINT_BASE + "/auth",
                "https://user@identity.example.invalid/realms/pm01-synthetic",
                "https://identity.example.invalid/realms/%70m01-synthetic")) {
            rejectConfiguration(issuer, ORIGIN, CALLBACK, EXIT, CLIENT);
        }
        for (String origin : List.of("http://oa.example.invalid", ORIGIN + "/", ORIGIN + ":65536",
                ORIGIN + ":", ORIGIN + "?test", "https://user@oa.example.invalid")) {
            rejectConfiguration(ISSUER, origin, CALLBACK, EXIT, CLIENT);
        }
        for (String callback : List.of(CALLBACK + "?code=test", CALLBACK + "#fragment", CALLBACK + "/",
                ORIGIN + "/oidc/pm01/%63allback", "https://other.example.invalid/oidc/pm01/callback",
                ORIGIN + ":443/oidc/pm01/callback", "{baseUrl}/oidc/pm01/callback", "/oidc/pm01/callback")) {
            rejectConfiguration(ISSUER, ORIGIN, callback, EXIT, CLIENT);
        }
        for (String exit : List.of(EXIT + "?return=other", EXIT + "#fragment", EXIT + "/", CALLBACK,
                "https://other.example.invalid/oidc/pm01/signed-out", "{baseUrl}/oidc/pm01/signed-out")) {
            rejectConfiguration(ISSUER, ORIGIN, CALLBACK, exit, CLIENT);
        }
        rejectConfiguration(null, ORIGIN, CALLBACK, EXIT, CLIENT);
        rejectConfiguration(ISSUER, null, CALLBACK, EXIT, CLIENT);
        rejectConfiguration(ISSUER, ORIGIN, null, EXIT, CLIENT);
        rejectConfiguration(ISSUER, ORIGIN, CALLBACK, null, CLIENT);
        rejectConfiguration(ISSUER, ORIGIN, CALLBACK, EXIT, null);
        rejectConfiguration(ISSUER, ORIGIN, CALLBACK, EXIT, " ");
    }

    private static void configurationBoundsAreEnforced() {
        String longIssuer = "https://" + "a".repeat(60) + "." + "b".repeat(50) + "/realms/" + "c".repeat(126) + "._";
        String longOrigin = "https://" + "a".repeat(62) + "." + ("b".repeat(61) + ".").repeat(2) + "c".repeat(58) + ":1";
        assert longIssuer.length() == 255 && longOrigin.length() == 255;
        String callbackPath = "/oidc/pm01/callback";
        String exitPath = "/oidc/pm01/signed-out";
        var valid = Pm01OidcClientCandidate.fromTrustedConfiguration(longIssuer, longOrigin, longOrigin + callbackPath,
                longOrigin + exitPath, "a".repeat(64));
        assert longIssuer.equals(valid.registration().getProviderDetails().getIssuerUri());
        rejectConfiguration(longIssuer.replace("https://", "https://a"), ORIGIN, CALLBACK, EXIT, CLIENT);
        rejectConfiguration(ISSUER, longOrigin + "1", longOrigin + "1" + callbackPath,
                longOrigin + "1" + exitPath, CLIENT);
        rejectConfiguration(ISSUER, ORIGIN, CALLBACK, EXIT, "a".repeat(65));
        rejectConfiguration("https://identity.example.invalid/realms/" + "a".repeat(129), ORIGIN, CALLBACK, EXIT, CLIENT);
        rejectConfiguration("https://identity.example.invalid/realms/_realm", ORIGIN, CALLBACK, EXIT, CLIENT);
    }

    private static void rejectConfiguration(String issuer, String origin, String callback, String exit, String clientId) {
        try {
            Pm01OidcClientCandidate.fromTrustedConfiguration(issuer, origin, callback, exit, clientId);
            throw new AssertionError("Invalid configuration was accepted");
        }
        catch (IllegalArgumentException expected) { }
    }

    private static void authorizationRequestUsesSdkS256AndPinnedUrls(Pm01OidcClientCandidate candidate) throws Exception {
        var resolver = candidate.authorizationRequestResolver();
        var authorization = resolver.resolve(syntheticRequest(), Pm01OidcClientCandidate.REGISTRATION_ID);
        assert (ENDPOINT_BASE + "/auth").equals(authorization.getAuthorizationUri());
        assert CALLBACK.equals(authorization.getRedirectUri());
        assert authorization.getScopes().equals(Set.of("openid"));
        var target = URI.create(authorization.getAuthorizationRequestUri());
        assert "identity.example.invalid".equals(target.getHost());
        assert target.getPath().equals("/realms/pm01-synthetic/protocol/openid-connect/auth");
        assert target.getQuery().contains("redirect_uri=" + CALLBACK);
        assert target.getQuery().contains("response_type=code");
        assert !target.toString().contains("request-controlled");
        assert "S256".equals(authorization.getAdditionalParameters().get(PkceParameterNames.CODE_CHALLENGE_METHOD));
        String verifier = authorization.getAttribute(PkceParameterNames.CODE_VERIFIER);
        assert verifier != null && verifier.matches("[A-Za-z0-9._~-]{43,128}");
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        assert challenge.equals(authorization.getAdditionalParameters().get(PkceParameterNames.CODE_CHALLENGE));
        assert target.getQuery().contains("code_challenge=" + challenge);
        assert !authorization.getAdditionalParameters().containsKey(PkceParameterNames.CODE_VERIFIER);
        assert !target.toString().contains(verifier);
        // SDK generation only, not validation, callback binding, or replay rejection.
        assert authorization.getState() != null && !authorization.getState().isBlank();
        assert authorization.getAdditionalParameters().get("nonce") instanceof String nonce && !nonce.isBlank();
    }

    private static void weakenedPkceIsRejected() {
        rejectPkce(Map.of());
        rejectPkce(Map.of(PkceParameterNames.CODE_CHALLENGE, "A".repeat(43)));
        rejectPkce(Map.of(PkceParameterNames.CODE_CHALLENGE_METHOD, "plain",
                PkceParameterNames.CODE_CHALLENGE, "A".repeat(43)));
        rejectPkce(Map.of(PkceParameterNames.CODE_CHALLENGE_METHOD, "S256",
                PkceParameterNames.CODE_CHALLENGE, "short"));
        rejectPkce(Map.of(PkceParameterNames.CODE_CHALLENGE_METHOD, "S256",
                PkceParameterNames.CODE_CHALLENGE, "A".repeat(43)));
        rejectPkce(Map.of(PkceParameterNames.CODE_CHALLENGE_METHOD, "S256",
                PkceParameterNames.CODE_CHALLENGE, "A".repeat(43), PkceParameterNames.CODE_VERIFIER, "not-public"));
    }

    private static void rejectPkce(Map<String, Object> parameters) {
        var builder = OAuth2AuthorizationRequest.authorizationCode().additionalParameters(parameters);
        try {
            Pm01OidcClientCandidate.requireS256(builder);
            throw new AssertionError("Missing or weakened PKCE was accepted");
        }
        catch (IllegalStateException expected) { }
    }

    private static HttpServletRequest syntheticRequest() {
        return (HttpServletRequest) Proxy.newProxyInstance(HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "getScheme" -> "http";
                    case "getServerName" -> "request-controlled.example.invalid";
                    case "getServerPort" -> 8080;
                    case "getRequestURI" -> "/synthetic";
                    case "getContextPath" -> "";
                    case "getQueryString" -> "redirect_uri=https://request-controlled.example.invalid";
                    case "getParameter" -> "https://request-controlled.example.invalid";
                    default -> throw new AssertionError("Unexpected servlet method: " + method.getName());
                });
    }
}
