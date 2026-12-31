package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.*;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSASSASigner;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityContextService.ContextView;
import internal.intelligentoa.identity.IdentityContextService.ProfileView;
import internal.intelligentoa.identity.IdentityDirectory.Appointment;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.ClassPathBeanDefinitionScanner;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import tools.jackson.databind.json.JsonMapper;

final class Pm01SignedSessionTest {
    private static final String ISSUER = "https://id.example.invalid/realms/synthetic";
    private static final String HUMAN = "oa-human", AUD = "oa-api", CHECK = "oa-introspect", KID = "synthetic-pin";
    private static final Instant NOW = Instant.parse("2026-12-29T13:00:00Z");
    private static final Instant EXP = NOW.plusSeconds(120);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static KeyPair keys;

    @BeforeAll static void makeSyntheticKey() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keys = generator.generateKeyPair();
    }

    @Test void verifiesSignedAccessAndSameRawBearerLiveBeforeEmittingLimitedEvidence() throws Exception {
        var token = sign(claims());
        var seen = new AtomicInteger();
        var auth = adapter(value -> {
            assertEquals(token, value);
            seen.incrementAndGet();
            var live = live();
            live.put("acr", "not-the-signed-acr");
            live.put("amr", List.of("bad"));
            return principal(live);
        }, Clock.fixed(NOW, ZoneOffset.UTC));
        var result = auth.authenticateWithEvidence(token);
        assertEquals("synthetic-person", result.session().human().subject());
        var policy = new Pm01MfaEvidencePolicy(new Pm01MfaEvidencePolicy.Recognizer(Set.of("synthetic-strong"),
                Map.of("pwd", "knowledge", "otp", "possession"), Set.of("knowledge", "possession")),
                Duration.ofMinutes(5), Duration.ofSeconds(10), Clock.fixed(NOW, ZoneOffset.UTC));
        assertTrue(policy.satisfies(result.mfa().orElseThrow()));
        assertEquals(1, seen.get());
    }

    @Test void aDifferentOrInactiveLiveIdentityCannotConfirmASignedBearer() throws Exception {
        var token = sign(claims());
        for (var change : Map.<String, Object>of("active", false, "iss", ISSUER + "/wrong", "sub", "different",
                "sid", "different-session", "aud", List.of(AUD), "exp", EXP.plusSeconds(1), "client_id", "other").entrySet()) {
            var live = live(); live.put(change.getKey(), change.getValue());
            denied(AUTH_REQUIRED, () -> adapter(t -> principal(live), Clock.fixed(NOW, ZoneOffset.UTC)).authenticate(token));
        }
    }

    @Test void anExpiredTokenOrInactiveIntrospectionResponseCannotBeRescuedByPreviouslyValidIdentity() throws Exception {
        var token = sign(claims());
        var used = new AtomicInteger();
        var auth = adapter(t -> {
            var active = live();
            if (used.incrementAndGet() > 1) active.put("active", false);
            return principal(active);
        }, Clock.fixed(NOW, ZoneOffset.UTC));
        auth.authenticate(token);
        denied(AUTH_REQUIRED, () -> auth.authenticate(token));
        assertEquals(2, used.get());

        var clock = new MovingClock();
        var expiresDuringRequest = adapter(t -> { clock.at = EXP; return principal(live()); }, clock);
        denied(AUTH_REQUIRED, () -> expiresDuringRequest.authenticate(token));
        clock.at = NOW;
        var movingBackwards = adapter(t -> { clock.at = NOW.minusSeconds(1); return principal(live()); }, clock);
        denied(AUTH_REQUIRED, () -> movingBackwards.authenticate(token));
    }

    @Test void signatureAndCoreJwtClaimsFailBeforeIntrospectionWithoutFallback() throws Exception {
        var auth = adapter(t -> { throw new AssertionError("no provider call expected"); }, Clock.fixed(NOW, ZoneOffset.UTC));
        for (var change : Map.<String, Object>of("typ", "ID", "iat", NOW.plusSeconds(1).getEpochSecond(),
                "nbf", NOW.plusSeconds(1).getEpochSecond(), "exp", NOW.getEpochSecond(),
                "iss", ISSUER + "/wrong", "azp", CHECK, "sid", "", "aud", List.of(CHECK), "sub", "").entrySet()) {
            var claims = claims(); claims.put(change.getKey(), change.getValue());
            var token = sign(claims);
            denied(AUTH_REQUIRED, () -> auth.authenticate(token));
        }
        var missingIat = claims(); missingIat.remove("iat");
        var token = sign(missingIat);
        denied(AUTH_REQUIRED, () -> auth.authenticate(token));
        var badKeyLabel = sign(claims(), "not-pinned");
        denied(AUTH_REQUIRED, () -> auth.authenticate(badKeyLabel));
        denied(AUTH_REQUIRED, () -> auth.authenticate("opaque-synthetic-credential"));
        denied(AUTH_REQUIRED, () -> auth.authenticate("x".repeat(16_385)));
    }

    @Test void liveDependencyErrorIsNotAValidSignedSessionAndNoCredentialIsExposed() throws Exception {
        var token = sign(claims());
        denied(DEPENDENCY_UNAVAILABLE, () -> adapter(t -> { throw new OAuth2IntrospectionException(t); },
                Clock.fixed(NOW, ZoneOffset.UTC)).authenticateWithEvidence(token));
    }

    @Test void unsignedOrIntrospectionOnlyMfaDoesNotCountAndWrongTypeMfaCannotGrant() throws Exception {
        var provider = live();
        provider.put("acr", "synthetic-strong"); provider.put("amr", List.of("pwd", "otp"));
        provider.put("auth_time", NOW.minusSeconds(10));
        var syntheticIntrospection = new Pm01Authentication(t -> principal(provider), ISSUER, AUD, HUMAN,
                Optional.empty(), Clock.fixed(NOW, ZoneOffset.UTC));
        assertTrue(syntheticIntrospection.authenticateWithEvidence("synthetic-active").mfa().isEmpty());
        var malformed = claims(); malformed.put("auth_time", Long.toString(NOW.minusSeconds(10).getEpochSecond()));
        assertTrue(adapter(t -> principal(provider), Clock.fixed(NOW, ZoneOffset.UTC))
                .authenticateWithEvidence(sign(malformed)).mfa().isEmpty());
    }

    private static final String ORIGIN = "https://oa.example.invalid";
    private static final String MARKER = "a".repeat(32);
    private static final String CSRF = "synthetic-csrf";
    private static final UUID APPOINTMENT = UUID.fromString("11111111-0000-4000-8000-000000000001");

    @Test void browserBridgeReusesOneSignedLiveCheckPerCommandAndExposesOnlyOperationsData() throws Exception {
        var f = new BrowserFixture();
        assertStatus(200, f.http.profile(browserRequest(false)), f.token);
        assertStatus(200, f.http.select(browserRequest(true)), f.token);
        assertEquals(2, f.introspections.get());
        assertEquals(1, f.profiles.get());
        assertEquals(1, f.selections.get());
        assertEquals(1, f.csrfChecks.get());
    }

    @Test void browserBridgeRejectsBadOriginCsrfAndStaleTabsBeforeLookingUpCredentials() throws Exception {
        var f = new BrowserFixture();
        var request = browserRequest(true);
        request.removeHeader("Origin");
        assertStatus(403, f.http.select(request), f.token);
        request.addHeader("Origin", "https://different.example.invalid");
        assertStatus(403, f.http.select(request), f.token);
        request = browserRequest(true);
        request.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, CSRF);
        assertStatus(403, f.http.select(request), f.token);
        request = browserRequest(false);
        request.addHeader("Authorization", "Bearer synthetic-untrusted");
        assertStatus(401, f.http.profile(request), f.token);
        request = browserRequest(false);
        request.removeHeader(Pm01WebSessionBoundary.MARKER_HEADER);
        request.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, "b".repeat(32));
        assertStatus(401, f.http.profile(request), f.token);
        f.acceptCsrf = false;
        assertStatus(403, f.http.select(browserRequest(true)), f.token);
        assertEquals(0, f.introspections.get());
        assertEquals(0, f.profiles.get());
        assertEquals(0, f.selections.get());
    }

    @Test void browserBridgeRefusesSessionReplacementAndTokenIdentityMismatch() throws Exception {
        var f = new BrowserFixture();
        f.session.set(new Pm01WebSessionBoundary.ServerSession(MARKER, ISSUER, "wrong-subject", "synthetic-sid", f.token, EXP, EXP));
        assertStatus(401, f.http.profile(browserRequest(false)), f.token);
        f.session.set(new Pm01WebSessionBoundary.ServerSession(MARKER, ISSUER, "synthetic-person", "wrong-sid", f.token, EXP, EXP));
        assertStatus(401, f.http.profile(browserRequest(false)), f.token);
        f.session.set(new Pm01WebSessionBoundary.ServerSession(MARKER, ISSUER, "synthetic-person", "synthetic-sid", f.token, EXP.plusSeconds(1), EXP));
        assertStatus(401, f.http.profile(browserRequest(false)), f.token);
        f.session.set(f.original);
        f.changeDuringIntrospection = true;
        assertStatus(401, f.http.select(browserRequest(true)), f.token);
        assertEquals(0, f.profiles.get());
        assertEquals(0, f.selections.get());
        f.changeDuringIntrospection = false;
        f.session.set(f.original);
        f.changeAfterRead = true;
        assertStatus(401, f.http.profile(browserRequest(false)), f.token);
        assertEquals(1, f.profiles.get());
    }

    @Test void browserEstablishmentSeparatesSignedExpiryFromTheEarlierSdkOrLocalDeadline() throws Exception {
        var f = new BrowserFixture();
        var verified = f.boundary.establish(MARKER, ISSUER, "synthetic-person", "synthetic-sid", f.token,
                EXP.plusSeconds(1), EXP.minusSeconds(2));
        assertEquals(EXP, verified.accessExpiry());
        assertEquals(EXP.minusSeconds(2), verified.localExpiry());
        f.session.set(verified);
        assertStatus(200, f.http.profile(browserRequest(false)), f.token);
        assertEquals(2, f.introspections.get());
        denied(AUTH_REQUIRED, () -> f.boundary.establish(MARKER, ISSUER, "synthetic-person", "synthetic-sid", f.token, NOW, EXP));
        denied(AUTH_REQUIRED, () -> f.boundary.establish(MARKER, ISSUER, "synthetic-person", "mismatched", f.token, EXP, EXP));
    }

    @Test void browserBridgeNeverFallsBackToUnsignedLabAuthenticationAndChecksExpiry() throws Exception {
        var f = new BrowserFixture();
        var noSignature = new Pm01Authentication(t -> { throw new AssertionError("unsigned must not introspect"); },
                ISSUER, AUD, HUMAN, Optional.empty(), f.clock);
        var unsigned = new Pm01WebSessionHttp(new Pm01WebSessionBoundary(noSignature, f.operations, f.clock), f.lookup, ORIGIN);
        assertStatus(401, unsigned.profile(browserRequest(false)), f.token);
        f.session.set(new Pm01WebSessionBoundary.ServerSession(MARKER, ISSUER, "synthetic-person", "synthetic-sid", f.token, EXP, NOW));
        assertStatus(401, f.http.profile(browserRequest(false)), f.token);
        assertEquals(0, f.introspections.get());
        assertFalse(f.original.toString().contains(f.token));
    }

    @Test void servletSessionRotatesAndReturnsOnlyCurrentSafeMetadataBeforeIndependentProfile() throws Exception {
        var f = new BrowserFixture();
        var store = new Pm01ServletWebSessions(f.boundary, f.clock);
        var bridge = new Pm01WebSessionHttp(f.boundary, store, ORIGIN);
        var session = new MockHttpSession();
        var oldId = session.getId();
        var start = servletRequest("GET", "/oidc/pm01/callback", session);
        complete(store, start, f.token);
        assertNotEquals(oldId, session.getId());
        var preRotation = servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, session);
        preRotation.setRequestedSessionId(oldId);
        assertStatus(401, bridge.metadata(preRotation), f.token);
        assertNull(store.current(start));
        assertEquals(1, f.introspections.get());
        var response = bridge.metadata(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, session));
        assertStatus(200, response, f.token);
        var envelope = (Map<?, ?>) response.getBody();
        assertNotNull(envelope);
        assertEquals(Set.of("requestId", "traceId", "data", "meta"), envelope.keySet());
        assertEquals(Map.of(), envelope.get("meta"));
        var metadata = assertInstanceOf(Pm01WebSessionHttp.Metadata.class, envelope.get("data"));
        assertTrue(Pm01WebSessionBoundary.marker(metadata.sessionMarker()));
        assertTrue(metadata.csrfToken().matches("[A-Za-z0-9_-]{43}"));
        assertEquals(EXP.minusSeconds(4).toEpochMilli(), metadata.expiresAtMs());
        assertEquals(0, f.profiles.get());
        var profile = servletRequest("GET", Pm01WebSessionBoundary.PROFILE_PATH, session);
        profile.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, metadata.sessionMarker());
        assertStatus(200, bridge.profile(profile), f.token);
        assertEquals(1, f.profiles.get());
        assertEquals(3, f.introspections.get());
        assertFalse(metadata.toString().contains(metadata.csrfToken()));
    }

    @Test void servletSessionRejectsNonCookieCallbacksAndDuplicateEstablishment() throws Exception {
        var f = new BrowserFixture();
        var store = new Pm01ServletWebSessions(f.boundary, f.clock);
        var session = new MockHttpSession();
        var start = servletRequest("GET", "/oidc/pm01/callback", session);
        start.setRequestedSessionIdFromURL(true);
        denied(AUTH_REQUIRED, () -> complete(store, start, f.token));
        start.setRequestedSessionIdFromURL(false); start.setSecure(false);
        denied(AUTH_REQUIRED, () -> complete(store, start, f.token));
        assertEquals(0, f.introspections.get());
        start.setSecure(true);
        complete(store, start, f.token);
        var newId = session.getId();
        denied(AUTH_REQUIRED, () -> complete(store, servletRequest("GET", "/oidc/pm01/callback", session), f.token));
        assertEquals(newId, session.getId());
        assertNotNull(store.current(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, session)));
    }

    @Test void servletLocalLogoutRequiresExactCsrfAndNeverCallsIdpOrInvalidatesAnotherSession() throws Exception {
        var f = new BrowserFixture();
        var store = new Pm01ServletWebSessions(f.boundary, f.clock);
        var bridge = new Pm01WebSessionHttp(f.boundary, store, ORIGIN);
        var first = new MockHttpSession(); var second = new MockHttpSession();
        complete(store, servletRequest("GET", "/oidc/pm01/callback", first), f.token);
        complete(store, servletRequest("GET", "/oidc/pm01/callback", second), f.token);
        var metadata = store.metadata(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, first));
        var other = store.metadata(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, second));
        assertNotEquals(metadata.sessionMarker(), other.sessionMarker());
        assertNotEquals(metadata.csrfToken(), other.csrfToken());
        var request = servletRequest("POST", Pm01WebSessionHttp.LOGOUT_PATH, first);
        request.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, metadata.sessionMarker());
        request.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, other.csrfToken());
        assertStatus(403, bridge.logout(request), f.token);
        request.removeHeader(Pm01WebSessionBoundary.CSRF_HEADER);
        request.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, metadata.csrfToken());
        request.removeHeader("Origin");
        assertStatus(403, bridge.logout(request), f.token);
        request.addHeader("Origin", ORIGIN);
        request.setContent(new byte[]{1});
        assertStatus(400, bridge.logout(request), f.token);
        request.setContent(new byte[0]);
        var before = f.introspections.get();
        var result = bridge.logout(request);
        assertEquals(204, result.getStatusCode().value());
        assertEquals("no-store", result.getHeaders().getCacheControl());
        assertNull(result.getBody());
        assertTrue(first.isInvalid());
        assertFalse(second.isInvalid());
        assertNull(store.current(request));
        assertEquals(before, f.introspections.get());
    }

    @Test void defaultContextDoesNotRegisterBrowserBridgeOrServletStore() {
        try (var context = new AnnotationConfigApplicationContext()) {
            var scan = new ClassPathBeanDefinitionScanner(context);
            // Exclude synthetic MVC harnesses which exist only on the test classpath.
            scan.addExcludeFilter((reader, factory) -> reader.getClassMetadata().getClassName().contains("Test$"));
            scan.scan("internal.intelligentoa.bootstrap.pm01");
            context.refresh();
            assertTrue(context.getBeansOfType(Pm01Controller.class).isEmpty());
            assertTrue(context.getBeansOfType(Pm01WebSessionHttp.class).isEmpty());
            assertTrue(context.getBeansOfType(Pm01WebSessionBoundary.class).isEmpty());
            assertTrue(context.getBeansOfType(Pm01ServletWebSessions.class).isEmpty());
        }
    }

    private static MockHttpServletRequest servletRequest(String method, String path, MockHttpSession session) {
        var request = new MockHttpServletRequest(method, path);
        request.setSecure(true);
        request.setSession(session);
        request.setRequestedSessionIdFromCookie(true);
        request.setRequestedSessionIdValid(true);
        request.setRequestedSessionId(session.getId());
        if (method.equals("POST")) request.addHeader("Origin", ORIGIN);
        return request;
    }

    private static void complete(Pm01ServletWebSessions store, HttpServletRequest request, String token) {
        store.acceptCompletedCallback(request, ISSUER, "synthetic-person", "synthetic-sid", token, EXP, EXP.minusSeconds(4));
    }

    private static MockHttpServletRequest browserRequest(boolean write) {
        var r = new MockHttpServletRequest(write ? "POST" : "GET", write ? Pm01WebSessionBoundary.CONTEXT_PATH : Pm01WebSessionBoundary.PROFILE_PATH);
        r.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, MARKER);
        if (write) {
            r.addHeader("Origin", ORIGIN);
            r.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, CSRF);
            r.setContentType("application/json");
            r.addHeader("If-Match", "\"7\"");
            r.addHeader("Idempotency-Key", "synthetic-browser-command");
            r.setContent(("{\"appointmentId\":\"" + APPOINTMENT + "\"}").getBytes(StandardCharsets.UTF_8));
        }
        return r;
    }

    private static void assertStatus(int expected, ResponseEntity<?> response, String token) {
        assertEquals(expected, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        assertFalse(JSON.writeValueAsString(response.getBody()).contains(token));
        assertFalse(JSON.writeValueAsString(response.getBody()).contains(CSRF));
        assertFalse(JSON.writeValueAsString(response.getBody()).contains(MARKER));
    }

    private static final class BrowserFixture {
        final AtomicInteger introspections = new AtomicInteger(), profiles = new AtomicInteger(), selections = new AtomicInteger(), csrfChecks = new AtomicInteger();
        final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        final String token = sign(claims());
        final Pm01WebSessionBoundary.ServerSession original = new Pm01WebSessionBoundary.ServerSession(MARKER, ISSUER,
                "synthetic-person", "synthetic-sid", token, EXP, EXP.minusSeconds(1));
        final AtomicReference<Pm01WebSessionBoundary.ServerSession> session = new AtomicReference<>(original);
        boolean acceptCsrf = true, changeDuringIntrospection, changeAfterRead;
        final Pm01WebSessionHttp.BrowserSessions lookup = new Pm01WebSessionHttp.BrowserSessions() {
            @Override public Pm01WebSessionBoundary.ServerSession current(HttpServletRequest request) { return session.get(); }
            @Override public boolean csrfVerified(HttpServletRequest request, Pm01WebSessionBoundary.ServerSession observed, String csrf) {
                assertSame(session.get(), observed); assertEquals(CSRF, csrf); csrfChecks.incrementAndGet(); return acceptCsrf;
            }
        };
        final Pm01Controller.Operations operations = new Pm01Controller.Operations() {
            @Override public ProfileView profile(AuthenticatedSession verified, RequestIds ids) {
                assertEquals("synthetic-person", verified.human().subject());
                profiles.incrementAndGet();
                if (changeAfterRead) session.set(null);
                return new ProfileView(List.of(), null, 7);
            }
            @Override public ContextView select(AuthenticatedSession verified, UUID appointment, long expected, String key, RequestIds ids) {
                assertEquals("synthetic-person", verified.human().subject()); assertEquals(APPOINTMENT, appointment);
                assertEquals(7, expected); assertEquals("synthetic-browser-command", key); selections.incrementAndGet();
                return new ContextView(new Appointment(appointment, appointment, "Synthetic", appointment, "Synthetic", appointment, "Synthetic", true), 8);
            }
        };
        final Pm01WebSessionBoundary boundary = new Pm01WebSessionBoundary(adapter(t -> {
            assertEquals(token, t); introspections.incrementAndGet();
            if (changeDuringIntrospection) session.set(null);
            return principal(live());
        }, clock), operations, clock);
        final Pm01WebSessionHttp http = new Pm01WebSessionHttp(boundary, lookup, ORIGIN);
        BrowserFixture() throws Exception { }
    }

    private static Pm01Authentication adapter(org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector live,
                                              Clock clock) {
        var pin = new Pm01SignedAccessToken((RSAPublicKey) keys.getPublic(), KID);
        return new Pm01Authentication(live, ISSUER, AUD, HUMAN, Optional.of(pin), clock);
    }
    private static DefaultOAuth2AuthenticatedPrincipal principal(Map<String, Object> claims) {
        return new DefaultOAuth2AuthenticatedPrincipal("test", claims, List.of());
    }
    private static Map<String, Object> claims() {
        var result = live(); result.remove("active"); result.remove("client_id");
        result.put("aud", List.of(CHECK, AUD)); result.put("typ", "Bearer");
        result.put("exp", EXP.getEpochSecond()); result.put("iat", NOW.minusSeconds(30).getEpochSecond());
        result.put("acr", "synthetic-strong"); result.put("amr", List.of("pwd", "otp"));
        result.put("auth_time", NOW.minusSeconds(35).getEpochSecond());
        return result;
    }
    private static Map<String, Object> live() {
        return new HashMap<>(Map.of("iss", ISSUER, "sub", "synthetic-person", "sid", "synthetic-sid", "aud", List.of(AUD, CHECK),
                "azp", HUMAN, "client_id", HUMAN, "exp", EXP, "active", true));
    }
    private static String sign(Map<String, Object> claims) throws Exception { return sign(claims, KID); }
    private static String sign(Map<String, Object> claims, String keyId) throws Exception {
        var header = new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).keyID(keyId).build();
        var object = new JWSObject(header, new Payload(JSON.writeValueAsString(claims)));
        object.sign(new RSASSASigner(keys.getPrivate()));
        return object.serialize();
    }
    private static void denied(ErrorCode code, Runnable action) {
        var safe = assertThrows(Failure.class, action::run);
        assertEquals(code, safe.code());
        assertEquals(code.name(), safe.getMessage());
        assertNull(safe.getCause());
    }
    private static final class MovingClock extends Clock {
        Instant at = NOW;
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(at, zone); }
        @Override public Instant instant() { return at; }
    }
}
