package internal.intelligentoa.bootstrap.pm01;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;

/** SDK object and filter-extension assertions, run with java -ea. No real callback validation or I/O. */
final class Pm01OidcCallbackCandidateSelfTest {
    private static final Instant NOW = Instant.parse("2026-12-31T00:00:00Z");
    private static final Instant PAST = NOW.minusSeconds(30);
    private static final Instant EXPIRES = NOW.plusSeconds(90);
    private static final String ISSUER = "https://identity.example.invalid/realms/pm01-synthetic";
    private static final String ORIGIN = "https://oa.example.invalid";
    private static final String CALLBACK_PATH = "/oidc/pm01/callback";
    private static final String CLIENT = "oa-pm01-human";
    private static final String SUBJECT = "synthetic-person";
    private static final String SID = "synthetic-session";
    private static final String ID = "synthetic.id.token";
    private static final String BEARER = "synthetic.access.token";
    private static final String REFRESH = "synthetic.refresh.token";
    private static final String STATE = "opaque-synthetic-filter-input";
    private static final String CODE = "opaque-synthetic-code";
    private static final List<SimpleGrantedAuthority> IDP_AUTHORITIES = List.of(new SimpleGrantedAuthority("ROLE_SYNTHETIC"));
    private static final Pm01OidcClientCandidate CONFIG = otherConfiguration(ISSUER, CLIENT);
    private static final ClientRegistration REGISTRATION = CONFIG.registration();
    private static final OAuth2AccessToken ACCESS = access(BEARER, PAST, EXPIRES);
    private static final OAuth2AuthorizationRequest REQUEST = OAuth2AuthorizationRequest.authorizationCode()
            .authorizationUri(REGISTRATION.getProviderDetails().getAuthorizationUri()).clientId(CLIENT)
            .redirectUri(ORIGIN + CALLBACK_PATH).scopes(Set.of("openid")).state(STATE)
            .attributes(attributes -> attributes.put("registration_id", REGISTRATION.getRegistrationId())).build();
    private static final OAuth2AuthorizationExchange EXCHANGE = new OAuth2AuthorizationExchange(REQUEST,
            OAuth2AuthorizationResponse.success(CODE).state(STATE).redirectUri(ORIGIN + CALLBACK_PATH).build());
    private static final Pm01OidcCallbackCandidate CANDIDATE =
            new Pm01OidcCallbackCandidate(CONFIG, Clock.fixed(NOW, ZoneOffset.UTC));

    @org.junit.jupiter.api.Test
    void sdkBoundaries() throws Exception {
        if (!Pm01OidcCallbackCandidateSelfTest.class.desiredAssertionStatus()) {
            throw new IllegalStateException("Launch this self-test with -ea");
        }
        filterConverterRunsBeforeAuthorizedClientSave();
        exactCallbackPairIsRequired();
        invalidOidcIdentityIsRejected();
        unusableTokenOrRefreshIsRejected();
        System.out.println("PM-01 OIDC callback self-test passed (SDK post-provider filter hook and in-memory binding only)");
    }

    private static void filterConverterRunsBeforeAuthorizedClientSave() throws Exception {
        // No real provider invoked: this fixture injects a synthetic, already-completed provider result.
        var valid = login(REGISTRATION, user(claim("iss", URI.create(ISSUER).toURL())), ACCESS, null);
        var capture = new CaptureClient();
        var filter = filter(valid, capture);
        var auth = (OAuth2AuthenticationToken) filter.attemptAuthentication(request(), response());
        assert capture.saved == 1 && capture.principal == auth;
        assert capture.client.getAccessToken() == ACCESS;
        assert capture.client.getRefreshToken() == null;
        assert auth.getAuthorities().isEmpty();
        var evidence = CANDIDATE.acceptForServer(valid, auth, capture.client);
        assert ISSUER.equals(evidence.issuer()) && SUBJECT.equals(evidence.subject()) && SID.equals(evidence.sid());
        assert BEARER.equals(evidence.bearerForPm01()) && EXPIRES.equals(evidence.sdkAccessTokenDeadline());
        assert "AcceptedCallback[redacted]".equals(evidence.toString());

        capture = new CaptureClient();
        var rejected = filter(login(REGISTRATION, user(claim("sid", null)), ACCESS, null), capture);
        reject(() -> rejected.attemptAuthentication(request(), response()));
        var refreshBearing = filter(login(REGISTRATION, user(claims()), ACCESS, refresh()), capture);
        reject(() -> refreshBearing.attemptAuthentication(request(), response()));
        assert capture.saved == 0 && capture.client == null;
    }

    private static void exactCallbackPairIsRequired() {
        var user = user(claims());
        var completed = login(REGISTRATION, user, ACCESS, null);
        var auth = CANDIDATE.authenticationResultConverter().convert(completed);
        var client = new OAuth2AuthorizedClient(REGISTRATION, SUBJECT, ACCESS);
        assert CANDIDATE.acceptForServer(completed, auth, client) != null;
        reject(() -> CANDIDATE.acceptForServer(null, auth, client));
        reject(() -> CANDIDATE.acceptForServer(completed, null, client));
        reject(() -> CANDIDATE.acceptForServer(completed, auth, null));
        reject(() -> CANDIDATE.acceptForServer(completed, authentication(user, "elsewhere"), client));
        reject(() -> CANDIDATE.acceptForServer(completed, authentication(user(claims()), "pm01"), client));
        reject(() -> CANDIDATE.acceptForServer(completed, authentication(user(claim("sid", "other-session")), "pm01"), client));
        var unauthenticated = authentication(user, "pm01");
        unauthenticated.setAuthenticated(false);
        reject(() -> CANDIDATE.acceptForServer(completed, unauthenticated, client));
        reject(() -> CANDIDATE.acceptForServer(completed, auth, new OAuth2AuthorizedClient(REGISTRATION, "other", ACCESS)));
        for (var other : List.of(otherConfiguration(ISSUER, CLIENT).registration(),
                otherConfiguration(ISSUER, "other-client").registration(),
                otherConfiguration(ISSUER + "-other", CLIENT).registration())) {
            // Even an otherwise identical copy with registration ID pm01 is not the trusted runtime instance.
            reject(() -> CANDIDATE.authenticationResultConverter().convert(login(other, user, ACCESS, null)));
            reject(() -> CANDIDATE.acceptForServer(completed, auth, new OAuth2AuthorizedClient(other, SUBJECT, ACCESS)));
        }
        for (var swapped : List.of(access("substituted.access.token", PAST, EXPIRES),
                access(BEARER, PAST, EXPIRES.plusSeconds(1)), access(BEARER, PAST, EXPIRES))) {
            reject(() -> CANDIDATE.acceptForServer(completed, auth, new OAuth2AuthorizedClient(REGISTRATION, SUBJECT, swapped)));
        }
        reject(() -> CANDIDATE.acceptForServer(completed, auth, new OAuth2AuthorizedClient(REGISTRATION, SUBJECT, ACCESS, refresh())));
    }

    private static void invalidOidcIdentityIsRejected() {
        reject(() -> CANDIDATE.authenticationResultConverter().convert(new OAuth2LoginAuthenticationToken(REGISTRATION, EXCHANGE)));
        rejectPrincipal(new DefaultOAuth2User(IDP_AUTHORITIES, Map.of("sub", SUBJECT), "sub"));
        rejectPrincipal(new DefaultOidcUser(IDP_AUTHORITIES, idToken(claims()), "preferred_username"));
        rejectPrincipal(new DefaultOidcUser(IDP_AUTHORITIES, idToken(claims()), new OidcUserInfo(Map.of("sub", SUBJECT))));
        for (String issuer : List.of(ISSUER + "/", ISSUER + "-other", ISSUER.replace("identity.", "IDENTITY."))) {
            rejectPrincipal(user(claim("iss", issuer)));
        }
        rejectPrincipal(user(claim("iss", null)));
        rejectPrincipal(user(claim("iss", URI.create(ISSUER))));
        for (String field : List.of("sub", "sid")) {
            rejectPrincipal(user(claim(field, null)));
            for (Object malformed : List.of("", " ", 7, List.of("x"), "x\ny", "x\uDC00", "x".repeat(256))) {
                rejectPrincipal(user(claim(field, malformed)));
            }
        }
        var onlyLegacySession = claim("sid", null);
        onlyLegacySession.put("session_state", SID);
        rejectPrincipal(user(onlyLegacySession));
    }

    private static void unusableTokenOrRefreshIsRejected() {
        var principal = user(claims());
        for (var token : List.of(access(BEARER, PAST, NOW), access(BEARER, PAST, NOW.minusNanos(1)),
                access(BEARER, PAST, null), access(BEARER, null, EXPIRES), access(BEARER, NOW.plusNanos(1), EXPIRES),
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.DPOP, BEARER, PAST, EXPIRES),
                access(ID, PAST, EXPIRES), access("Bearer " + BEARER, PAST, EXPIRES),
                access("x".repeat(16_385), PAST, EXPIRES))) {
            reject(() -> CANDIDATE.authenticationResultConverter().convert(login(REGISTRATION, principal, token, null)));
        }
        for (var token : List.of(new OidcIdToken(ID, PAST, NOW, claim("exp", NOW)),
                new OidcIdToken(ID, PAST, null, claim("exp", null)),
                new OidcIdToken(ID, NOW.plusNanos(1), EXPIRES, claim("iat", NOW.plusNanos(1))))) {
            rejectPrincipal(new DefaultOidcUser(IDP_AUTHORITIES, token));
        }
        reject(() -> CANDIDATE.authenticationResultConverter().convert(login(REGISTRATION, principal, ACCESS, refresh())));
    }

    private static OAuth2LoginAuthenticationFilter filter(OAuth2LoginAuthenticationToken providerResult, CaptureClient capture) {
        // Direct method invocation: no filter chain, servlet container, listeners, providers or routes.
        var filter = new OAuth2LoginAuthenticationFilter(new InMemoryClientRegistrationRepository(REGISTRATION), capture, CALLBACK_PATH);
        filter.setAuthenticationManager(ignored -> providerResult);
        filter.setAuthenticationDetailsSource(ignored -> null);
        filter.setAuthenticationResultConverter(CANDIDATE.authenticationResultConverter());
        filter.setAuthorizationRequestRepository(new AuthorizationRequestRepository<OAuth2AuthorizationRequest>() {
            @Override public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest req, HttpServletResponse res) {
                return REQUEST;
            }
            @Override public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest req) {
                throw new AssertionError("Unexpected fixture load");
            }
            @Override public void saveAuthorizationRequest(OAuth2AuthorizationRequest value, HttpServletRequest req, HttpServletResponse res) {
                throw new AssertionError("Unexpected fixture save");
            }
        });
        return filter;
    }

    private static final class CaptureClient implements OAuth2AuthorizedClientRepository {
        private int saved;
        private OAuth2AuthorizedClient client;
        private Authentication principal;

        @Override public void saveAuthorizedClient(OAuth2AuthorizedClient value, Authentication auth,
                HttpServletRequest req, HttpServletResponse res) {
            saved++;
            client = value;
            principal = auth;
        }
        @Override public <T extends OAuth2AuthorizedClient> T loadAuthorizedClient(String id, Authentication auth, HttpServletRequest req) {
            throw new AssertionError("Unexpected client load");
        }
        @Override public void removeAuthorizedClient(String id, Authentication auth, HttpServletRequest req, HttpServletResponse res) {
            throw new AssertionError("Unexpected client removal");
        }
    }

    private static HttpServletRequest request() {
        return fixture(HttpServletRequest.class, method -> switch (method) {
            case "getParameterMap" -> Map.of("code", new String[]{CODE}, "state", new String[]{STATE});
            case "getScheme" -> "https";
            case "getServerName" -> "oa.example.invalid";
            case "getServerPort" -> 443;
            case "getRequestURI" -> CALLBACK_PATH;
            case "getQueryString" -> null;
            default -> throw new AssertionError("Unexpected synthetic request method: " + method);
        });
    }

    private static HttpServletResponse response() {
        // Assert there are no browser response calls at all in the exercised SDK handoff.
        return fixture(HttpServletResponse.class, method -> { throw new AssertionError("Unexpected response method: " + method); });
    }

    private static <T> T fixture(Class<T> type, Function<String, Object> handle) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (proxy, method, args) -> handle.apply(method.getName())));
    }

    private static Pm01OidcClientCandidate otherConfiguration(String issuer, String client) {
        return Pm01OidcClientCandidate.fromTrustedConfiguration(issuer, ORIGIN, ORIGIN + CALLBACK_PATH,
                ORIGIN + "/oidc/pm01/signed-out", client);
    }

    private static OAuth2LoginAuthenticationToken login(ClientRegistration registration, OAuth2User user,
            OAuth2AccessToken access, OAuth2RefreshToken refresh) {
        return new OAuth2LoginAuthenticationToken(registration, EXCHANGE, user, user.getAuthorities(), access, refresh);
    }

    private static OAuth2AuthenticationToken authentication(OAuth2User user, String registrationId) {
        return new OAuth2AuthenticationToken(user, List.of(), registrationId);
    }

    private static OAuth2AccessToken access(String value, Instant issuedAt, Instant expiresAt) {
        return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, value, issuedAt, expiresAt);
    }

    private static OAuth2RefreshToken refresh() { return new OAuth2RefreshToken(REFRESH, PAST); }

    private static DefaultOidcUser user(Map<String, Object> claims) {
        // For deliberately malformed sub values use another display name, so the SDK fixture remains constructible.
        return new DefaultOidcUser(IDP_AUTHORITIES, idToken(claims),
                claims.get("sub") instanceof String subject && !subject.isEmpty() ? "sub" : "preferred_username");
    }

    private static OidcIdToken idToken(Map<String, Object> claims) { return new OidcIdToken(ID, PAST, EXPIRES, claims); }

    private static Map<String, Object> claims() {
        return Map.of("iss", ISSUER, "sub", SUBJECT, "sid", SID, "aud", List.of(CLIENT), "iat", PAST, "exp", EXPIRES,
                "preferred_username", "synthetic-display");
    }

    private static Map<String, Object> claim(String key, Object value) {
        var result = new HashMap<>(claims());
        if (value == null) result.remove(key);
        else result.put(key, value);
        return result;
    }

    private static void rejectPrincipal(OAuth2User principal) {
        reject(() -> CANDIDATE.authenticationResultConverter().convert(login(REGISTRATION, principal, ACCESS, null)));
    }

    private static void reject(Runnable action) {
        try {
            action.run();
            throw new AssertionError("Invalid callback input was accepted");
        }
        catch (OAuth2AuthenticationException expected) {
            assert "invalid_pm01_callback".equals(expected.getError().getErrorCode());
            assert "PM-01 OIDC callback denied".equals(expected.getMessage());
            assert expected.getCause() == null;
        }
    }
}
