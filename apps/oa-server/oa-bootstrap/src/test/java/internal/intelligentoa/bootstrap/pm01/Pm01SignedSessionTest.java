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
import internal.intelligentoa.organization.DirectoryReadPort.Entry;
import internal.intelligentoa.organization.DirectoryReadPort.Kind;
import internal.intelligentoa.organization.DirectoryReadPort.Page;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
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

    @Test void profileMfaCandidateRequiresActualSignedFactorsAndFreshAuthentication() throws Exception {
        var verified = new BrowserFixture();
        var guarded = verified.profileMfaHttp();
        assertStatus(200, guarded.profile(browserRequest(false)), verified.token);
        assertEquals(1, verified.introspections.get());
        assertEquals(1, verified.profiles.get());
        verified.profileAuthorityDenied = true;
        assertStatus(403, guarded.profile(browserRequest(false)), verified.token);
        assertEquals(2, verified.introspections.get());
        assertEquals(2, verified.profiles.get());

        for (var change : Map.<String, Object>of(
                "amr", List.of("pwd"),
                "acr", "unapproved",
                "auth_time", NOW.minusSeconds(300).getEpochSecond()).entrySet()) {
            var signed = claims();
            signed.put(change.getKey(), change.getValue());
            var refused = new BrowserFixture(signed);
            assertStatus(403, refused.profileMfaHttp().profile(browserRequest(false)), refused.token);
            assertEquals(1, refused.introspections.get());
            assertEquals(0, refused.profiles.get());
        }
        var missing = claims();
        missing.remove("auth_time");
        var refused = new BrowserFixture(missing);
        refused.advertiseProviderOnlyMfa = true;
        assertStatus(403, refused.profileMfaHttp().profile(browserRequest(false)), refused.token);
        assertEquals(1, refused.introspections.get());
        assertEquals(0, refused.profiles.get());
    }

    @Test void profileMfaCandidateKeepsSignedLiveChecksOnEachRequestAndRejectsConcurrentSessionReplacement() throws Exception {
        var f = new BrowserFixture();
        var guarded = f.profileMfaHttp();
        assertStatus(200, guarded.profile(browserRequest(false)), f.token);
        f.providerActive = false;
        assertStatus(401, guarded.profile(browserRequest(false)), f.token);
        assertEquals(2, f.introspections.get());
        assertEquals(1, f.profiles.get());
        f.providerActive = true;
        f.changeDuringIntrospection = true;
        assertStatus(401, guarded.profile(browserRequest(false)), f.token);
        assertEquals(3, f.introspections.get());
        assertEquals(1, f.profiles.get());
    }

    @Test void profileMfaCandidateSuppressesReadIfEvidenceAgesOutBeforeReply() throws Exception {
        var f = new BrowserFixture();
        f.ageEvidenceAfterRead = true;
        assertStatus(403, f.profileMfaHttp().profile(browserRequest(false)), f.token);
        assertEquals(1, f.introspections.get());
        assertEquals(1, f.profiles.get());
    }

    @Test void profileMfaCandidateIsExplicitAndDoesNotChangeContextSelectionPolicy() throws Exception {
        var signed = claims();
        signed.put("amr", List.of("pwd"));
        var f = new BrowserFixture(signed);
        assertStatus(200, f.http.profile(browserRequest(false)), f.token);
        var guarded = f.profileMfaHttp();
        assertStatus(403, guarded.profile(browserRequest(false)), f.token);
        assertStatus(200, guarded.select(browserRequest(true)), f.token);
        assertEquals(3, f.introspections.get());
        assertEquals(1, f.profiles.get());
        assertEquals(1, f.selections.get());
        assertThrows(NullPointerException.class, () -> Pm01WebSessionBoundary.requiringProfileMfa(
                f.authentication, f.operations, f.clock, null));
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

    @Test void profileMfaCandidateUsesOnlyTheEvidenceBoundToTheCurrentServletSession() throws Exception {
        var f = new BrowserFixture();
        var weakClaims = claims();
        weakClaims.put("amr", List.of("pwd"));
        var weakToken = sign(weakClaims);
        var authentication = adapter(token -> {
            assertTrue(Set.of(weakToken, f.token).contains(token));
            return principal(live());
        }, f.clock);
        var web = new Pm01BrowserRuntime.WebSettings(URI.create(Pm01BrowserRuntimeTest.LOOPBACK_ORIGIN),
                Pm01BrowserRuntimeTest.LOOPBACK_ISSUER, HUMAN, Duration.ofSeconds(90));
        var boundary = Pm01BrowserRuntime.browserBoundary(authentication, f.operations,
                Pm01BrowserRuntimeTest.profileMfaEnv(), web, f.clock);
        var store = new Pm01ServletWebSessions(boundary, f.clock);
        var bridge = new Pm01WebSessionHttp(boundary, store, ORIGIN);

        var weakSession = new MockHttpSession();
        complete(store, servletRequest("GET", Pm01BrowserRuntime.CALLBACK, weakSession), weakToken);
        var weakProof = store.metadata(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, weakSession));
        var weakProfile = servletRequest("GET", Pm01WebSessionBoundary.PROFILE_PATH, weakSession);
        weakProfile.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, weakProof.sessionMarker());
        assertStatus(403, bridge.profile(weakProfile), weakToken);
        assertEquals(0, f.profiles.get());
        var weakCookie = weakSession.getId();
        var logout = servletRequest("POST", Pm01WebSessionHttp.LOGOUT_PATH, weakSession);
        logout.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, weakProof.sessionMarker());
        logout.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, weakProof.csrfToken());
        assertStatus(204, bridge.logout(logout), weakToken);
        assertTrue(weakSession.isInvalid());
        assertStatus(401, bridge.profile(weakProfile), weakToken);

        var strongSession = new MockHttpSession();
        var pendingCookie = strongSession.getId();
        complete(store, servletRequest("GET", Pm01BrowserRuntime.CALLBACK, strongSession), f.token);
        assertNotEquals(pendingCookie, strongSession.getId());
        var strongProof = store.metadata(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, strongSession));
        assertNotEquals(weakProof.sessionMarker(), strongProof.sessionMarker());
        assertNotEquals(weakProof.csrfToken(), strongProof.csrfToken());

        var profile = servletRequest("GET", Pm01WebSessionBoundary.PROFILE_PATH, strongSession);
        profile.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, weakProof.sessionMarker());
        assertStatus(401, bridge.profile(profile), f.token);
        profile.removeHeader(Pm01WebSessionBoundary.MARKER_HEADER);
        profile.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, strongProof.sessionMarker());
        profile.setRequestedSessionId(weakCookie);
        assertStatus(401, bridge.profile(profile), f.token);
        assertEquals(0, f.profiles.get());

        profile.setRequestedSessionId(strongSession.getId());
        var response = bridge.profile(profile);
        assertStatus(200, response, f.token);
        assertEquals(1, f.profiles.get());
        var serialized = JSON.writeValueAsString(response.getBody());
        for (var secret : List.of(weakToken, weakProof.sessionMarker(), weakProof.csrfToken(),
                strongProof.sessionMarker(), strongProof.csrfToken())) {
            assertFalse(serialized.contains(secret));
        }
    }

    @Test void stepUpRotatesOnlyAfterFreshSameSessionTwoFactorEvidence() throws Exception {
        var fixture = new BrowserFixture();
        var clock = fixture.clock;
        var weakClaims = claims();
        weakClaims.put("acr", "1");
        weakClaims.put("amr", List.of("pwd"));
        var weak = sign(weakClaims);
        var stale = fixture.token; // Correct factors but previous auth_time.
        var highClaims = claims();
        highClaims.put("auth_time", NOW.plusSeconds(2).getEpochSecond());
        var high = sign(highClaims);
        var oneFactorClaims = new HashMap<>(highClaims);
        oneFactorClaims.put("amr", List.of("pwd"));
        var oneFactor = sign(oneFactorClaims);
        var auth = adapter(t -> principal(live()), clock);
        var boundary = fixture.profileMfaBoundary(auth);
        var store = new Pm01ServletWebSessions(boundary, clock);
        var http = new Pm01WebSessionHttp(boundary, store, ORIGIN);
        var session = new MockHttpSession();
        complete(store, servletRequest("GET", Pm01SpringOidcLogin.CALLBACK, session), weak);
        var oldId = session.getId();
        var metadataPath = Pm01WebSessionHttp.METADATA_PATH;
        var old = store.metadata(servletRequest("GET", metadataPath, session));
        var start = servletRequest("POST", Pm01SpringOidcLogin.STEP_UP, session);
        denied(AUTH_REQUIRED, () -> store.prepareStepUp(start, old.sessionMarker(), "wrong", "synthetic-strong"));
        var binding = store.prepareStepUp(start, old.sessionMarker(), old.csrfToken(), "synthetic-strong");
        clock.at = NOW.plusSeconds(2);
        var callback = servletRequest("GET", Pm01SpringOidcLogin.CALLBACK, session);
        denied(ErrorCode.ACCESS_DENIED, () -> store.acceptStepUp(callback, binding, ISSUER, "synthetic-person", "synthetic-sid", stale, EXP));
        denied(ErrorCode.ACCESS_DENIED, () -> store.acceptStepUp(callback, binding, ISSUER, "synthetic-person", "synthetic-sid", oneFactor, EXP));
        denied(AUTH_REQUIRED, () -> store.acceptStepUp(callback, binding, ISSUER, "synthetic-other", "synthetic-sid", high, EXP));
        denied(AUTH_REQUIRED, () -> store.acceptStepUp(callback, binding, ISSUER, "synthetic-person", "different-sid", high, EXP));
        assertEquals(oldId, session.getId());
        var oldProfile = servletRequest("GET", Pm01WebSessionBoundary.PROFILE_PATH, session);
        oldProfile.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, old.sessionMarker());
        assertStatus(403, http.profile(oldProfile), weak);
        store.acceptStepUp(callback, binding, ISSUER, "synthetic-person", "synthetic-sid", high, EXP);
        assertNotEquals(oldId, session.getId());
        assertStatus(401, http.profile(oldProfile), weak);
        var fresh = store.metadata(servletRequest("GET", metadataPath, session));
        assertNotEquals(old.sessionMarker(), fresh.sessionMarker());
        assertNotEquals(old.csrfToken(), fresh.csrfToken());
        assertEquals(old.expiresAtMs(), fresh.expiresAtMs());
        var newProfile = servletRequest("GET", Pm01WebSessionBoundary.PROFILE_PATH, session);
        newProfile.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, fresh.sessionMarker());
        assertStatus(200, http.profile(newProfile), high);
        denied(AUTH_REQUIRED, () -> store.acceptStepUp(servletRequest("GET", Pm01SpringOidcLogin.CALLBACK, session),
                binding, ISSUER, "synthetic-person", "synthetic-sid", high, EXP));
    }

    @Test void stepUpPostHasFixedDestinationAndMatchedProviderCancellationConsumesOnlyThePendingRequest() throws Exception {
        var f = new BrowserFixture();
        var weakClaims = claims();
        weakClaims.put("acr", "1");
        weakClaims.put("amr", List.of("pwd"));
        var weak = sign(weakClaims);
        var boundary = f.profileMfaBoundary(adapter(t -> principal(live()), f.clock));
        var store = new Pm01ServletWebSessions(boundary, f.clock);
        var bridge = new Pm01WebSessionHttp(boundary, store, ORIGIN);
        var session = new MockHttpSession();
        var config = Pm01OidcClientCandidate.fromTrustedConfiguration(ISSUER, ORIGIN,
                ORIGIN + Pm01SpringOidcLogin.CALLBACK, ORIGIN + "/oidc/pm01/signed-out", HUMAN);
        var filter = Pm01SpringOidcLogin.scoped(Pm01SpringOidcLogin.build(config, f.clock,
                (r, i, sub, sid, token, deadline) -> fail("must not fall back to ordinary login"),
                auth -> fail("must not exchange cancellation or replay"),
                new Pm01SpringOidcLogin.StepUp(bridge, store, "synthetic-strong")));
        complete(store, servletRequest("GET", Pm01SpringOidcLogin.CALLBACK, session), weak);
        var originalId = session.getId();
        var old = store.metadata(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, session));
        var start = servletRequest("POST", Pm01SpringOidcLogin.STEP_UP, session);
        start.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, old.sessionMarker());
        start.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, old.csrfToken());
        start.setQueryString("acr_values=untrusted");
        assertEquals(400, stepUpResponse(filter, start).getStatus());
        start.setQueryString(null);
        start.removeHeader("Origin");
        assertEquals(400, stepUpResponse(filter, start).getStatus());
        start.addHeader("Origin", ORIGIN);
        var started = stepUpResponse(filter, start);
        assertEquals(204, started.getStatus());
        assertEquals("no-store", started.getHeader("Cache-Control"));
        assertNull(started.getHeader("Location"));
        var target = URI.create(started.getHeader("X-OA-Step-Up-Location"));
        assertEquals(ISSUER + "/protocol/openid-connect/auth", target.toString().split("\\?", 2)[0]);
        assertFalse(target.toString().contains(old.csrfToken()));
        assertFalse(target.toString().contains(old.sessionMarker()));
        var query = org.springframework.web.util.UriComponentsBuilder.fromUri(target).build().getQueryParams();
        assertEquals("S256", query.getFirst("code_challenge_method"));
        assertEquals("synthetic-strong", query.getFirst("acr_values"));
        assertNotNull(query.getFirst("claims"));
        assertNotNull(query.getFirst("nonce"));
        assertFalse(query.containsKey("code_verifier"));
        var cancel = servletRequest("GET", Pm01SpringOidcLogin.CALLBACK, session);
        cancel.setParameter("state", "incorrect");
        cancel.setParameter("error", "access_denied");
        assertEquals(400, stepUpResponse(filter, cancel).getStatus());
        cancel.setParameter("state", java.net.URLDecoder.decode(query.getFirst("state"), StandardCharsets.UTF_8));
        var cancelled = stepUpResponse(filter, cancel);
        assertEquals(303, cancelled.getStatus());
        assertEquals("/", cancelled.getHeader("Location"));
        assertNull(cancelled.getHeader("Set-Cookie"));
        assertEquals(originalId, session.getId());
        cancel.removeParameter("error");
        cancel.setParameter("code", "synthetic-code");
        assertEquals(400, stepUpResponse(filter, cancel).getStatus());
        var profile = servletRequest("GET", Pm01WebSessionBoundary.PROFILE_PATH, session);
        profile.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, old.sessionMarker());
        assertStatus(403, bridge.profile(profile), weak);
    }

    private static org.springframework.mock.web.MockHttpServletResponse stepUpResponse(jakarta.servlet.Filter filter,
            MockHttpServletRequest request) throws Exception {
        request.setScheme("https"); request.setServerName(URI.create(ORIGIN).getHost()); request.setServerPort(443);
        var response = new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(request, response, (r, s) -> fail("technical endpoint fell through"));
        return response;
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

    @Test void providerLogoutValidatesExactOriginAndCurrentProofWithoutUserControlledDestination() throws Exception {
        var f = new ExitFixture();
        for (var change : List.<java.util.function.Consumer<MockHttpServletRequest>>of(
                    r -> r.removeHeader("Origin"),
                    r -> { r.removeHeader("Origin"); r.addHeader("Origin", "https://other.example.invalid"); },
                    r -> r.addHeader("Origin", ORIGIN),
                    r -> r.removeHeader(Pm01WebSessionBoundary.CSRF_HEADER),
                    r -> r.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, "duplicate"),
                    r -> { r.removeHeader(Pm01WebSessionBoundary.CSRF_HEADER); r.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, "wrong"); },
                    r -> r.removeHeader(Pm01WebSessionBoundary.MARKER_HEADER),
                    r -> { r.removeHeader(Pm01WebSessionBoundary.MARKER_HEADER); r.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, MARKER); },
                    r -> r.setQueryString("post_logout_redirect_uri=https://other.example.invalid"),
                    r -> r.setContent("{\"redirect\":\"https://other.example.invalid\"}".getBytes(StandardCharsets.UTF_8)),
                    r -> r.setRequestedSessionId("stale-pre-rotation-id"),
                    r -> r.setRequestedSessionIdFromURL(true),
                    r -> r.setServerName("other.example.invalid"),
                    r -> r.setDispatcherType(jakarta.servlet.DispatcherType.FORWARD))) {
            var request = f.startRequest(f.first, f.proof);
            change.accept(request);
            var response = f.exit.start(request);
            assertTrue(Set.of(400, 401, 403).contains(response.getStatusCode().value()));
            assertNull(response.getHeaders().getLocation());
            assertNull(response.getHeaders().getFirst("Set-Cookie"));
            assertFalse(f.first.isInvalid());
        }
    }

    @Test void providerLogoutEndsLocalSessionBeforeFixedTokenFreeRedirectAndConsumesReturnOnlyOnce() throws Exception {
        var f = new ExitFixture();
        var firstRequest = f.startRequest(f.first, f.proof);
        var duplicate = f.startRequest(f.first, f.proof);
        var started = f.exit.start(firstRequest);
        assertTrue(f.first.isInvalid());
        assertEquals(303, started.getStatusCode().value());
        var stale = f.exit.start(duplicate);
        assertEquals(403, stale.getStatusCode().value());
        assertNull(stale.getHeaders().getLocation());
        assertNull(stale.getHeaders().getFirst("Set-Cookie"));
        assertEquals("no-store", started.getHeaders().getCacheControl());
        assertEquals("no-referrer", started.getHeaders().getFirst("Referrer-Policy"));
        var location = started.getHeaders().getLocation();
        assertNotNull(location);
        assertEquals(ISSUER + "/protocol/openid-connect/logout", location.toString().split("\\?", 2)[0]);
        var parameters = org.springframework.web.util.UriComponentsBuilder.fromUri(location).build().getQueryParams();
        assertEquals(Set.of("client_id", "post_logout_redirect_uri", "state"), parameters.keySet());
        assertEquals(List.of(HUMAN), parameters.get("client_id"));
        assertEquals(ORIGIN + Pm01ProviderLogoutController.RETURN, java.net.URLDecoder.decode(
                parameters.getFirst("post_logout_redirect_uri"), StandardCharsets.UTF_8));
        assertFalse(location.toString().contains(f.browser.token));
        assertNull(started.getBody());
        var binding = started.getHeaders().getFirst("Set-Cookie");
        assertNotNull(binding);
        assertTrue(binding.startsWith(Pm01ProviderLogoutController.BINDING_COOKIE + "="));
        for (String attr : List.of("Path=/", "Max-Age=90", "Secure", "HttpOnly", "SameSite=Lax")) assertTrue(binding.contains(attr));
        assertFalse(binding.toLowerCase(java.util.Locale.ROOT).contains("domain="));
        var ret = f.returnRequest(started);
        var response = f.exit.signedOut(ret);
        assertEquals(204, response.getStatusCode().value());
        assertNull(response.getBody());
        assertNull(response.getHeaders().getLocation());
        assertNull(response.getHeaders().getFirst("Set-Cookie"));
        assertEquals(400, f.exit.signedOut(ret).getStatusCode().value());
        assertEquals(2, f.browser.introspections.get()); // Only attachment and initial metadata; no provider call during exit.
    }

    @Test void providerReturnRejectsWrongBrowserAmbiguityAndNonGetWithoutConsumingValidState() throws Exception {
        var f = new ExitFixture();
        var started = f.exit.start(f.startRequest(f.first, f.proof));
        for (var change : List.<java.util.function.Consumer<MockHttpServletRequest>>of(
                r -> r.setQueryString(null),
                r -> r.setQueryString(r.getQueryString() + "&" + r.getQueryString()),
                r -> r.setQueryString(r.getQueryString().replace("state=", "%73tate=")),
                r -> r.setQueryString("state=" + "!".repeat(43)),
                r -> r.setCookies(),
                r -> r.setCookies(new jakarta.servlet.http.Cookie(Pm01ProviderLogoutController.BINDING_COOKIE,
                        f.transactions.issue().orElseThrow().browserBinding())),
                r -> r.setCookies(r.getCookies()[0], r.getCookies()[0]),
                r -> r.setMethod("HEAD"),
                r -> r.setDispatcherType(jakarta.servlet.DispatcherType.ERROR),
                r -> r.setServerName("other.example.invalid"))) {
            var request = f.returnRequest(started);
            change.accept(request);
            var response = f.exit.signedOut(request);
            assertEquals(400, response.getStatusCode().value());
            assertEquals("no-store", response.getHeaders().getCacheControl());
            assertNull(response.getBody());
            assertNull(response.getHeaders().getLocation());
        }
        assertEquals(204, f.exit.signedOut(f.returnRequest(started)).getStatusCode().value());
    }

    @Test void noReturnOrExpiredReturnNeverRestoresLocalAuthentication() throws Exception {
        var f = new ExitFixture();
        var presented = servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, f.first);
        var started = f.exit.start(f.startRequest(f.first, f.proof));
        assertEquals(303, started.getStatusCode().value());
        // No outbound request is made by this handler. Not following Location covers no response/cancel locally.
        assertEquals(401, f.bridge.metadata(presented).getStatusCode().value());
        var errorReturn = f.returnRequest(started);
        errorReturn.setQueryString("error=cancelled");
        assertEquals(400, f.exit.signedOut(errorReturn).getStatusCode().value());
        f.exitClock.at = NOW.plusSeconds(Pm01LogoutTransactions.TTL_SECONDS);
        assertEquals(400, f.exit.signedOut(f.returnRequest(started)).getStatusCode().value());
        assertEquals(401, f.bridge.metadata(presented).getStatusCode().value());
    }

    @Test void capacityFailureStillLeavesLocalSessionEndedAndNoRedirect() throws Exception {
        var f = new ExitFixture();
        for (int i = 0; i < 1024; i++) assertTrue(f.transactions.issue().isPresent());
        var result = f.exit.start(f.startRequest(f.first, f.proof));
        assertEquals(503, result.getStatusCode().value());
        assertTrue(f.first.isInvalid());
        assertNull(result.getHeaders().getLocation());
        assertNull(result.getHeaders().getFirst("Set-Cookie"));
    }

    @Test void aLateReturnCannotTouchFreshLoginOrHelpOldProofEndIt() throws Exception {
        var f = new ExitFixture();
        var started = f.exit.start(f.startRequest(f.first, f.proof));
        var replacement = new MockHttpSession();
        complete(f.store, servletRequest("GET", Pm01BrowserRuntime.CALLBACK, replacement), f.browser.token);
        var newMeta = servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, replacement);
        var before = f.store.metadata(newMeta);
        assertNotEquals(f.proof.sessionMarker(), before.sessionMarker());
        assertEquals(403, f.exit.start(f.startRequest(replacement, f.proof)).getStatusCode().value());
        // Even with the new authenticated session present, return never accesses Servlet session APIs.
        var late = f.returnRequest(started);
        late.setSession(replacement);
        var response = f.exit.signedOut(late);
        assertEquals(204, response.getStatusCode().value());
        assertNull(response.getHeaders().getFirst("Set-Cookie"));
        assertFalse(replacement.isInvalid());
        assertEquals(before, f.store.metadata(newMeta));
    }

    private static final class ExitFixture {
        final BrowserFixture browser = new BrowserFixture();
        final Pm01ServletWebSessions store = new Pm01ServletWebSessions(browser.boundary, browser.clock);
        final Pm01WebSessionHttp bridge = new Pm01WebSessionHttp(browser.boundary, store, ORIGIN);
        final MovingClock exitClock = new MovingClock();
        final Pm01LogoutTransactions transactions = new Pm01LogoutTransactions(exitClock);
        final Pm01ProviderLogoutController exit = new Pm01ProviderLogoutController(new Pm01BrowserRuntime.WebSettings(
                java.net.URI.create(ORIGIN), ISSUER, HUMAN, Duration.ofSeconds(120)), bridge, store, transactions);
        final MockHttpSession first = new MockHttpSession();
        final Pm01WebSessionHttp.Metadata proof;

        ExitFixture() throws Exception {
            complete(store, servletRequest("GET", Pm01BrowserRuntime.CALLBACK, first), browser.token);
            proof = store.metadata(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, first));
        }

        MockHttpServletRequest startRequest(MockHttpSession session, Pm01WebSessionHttp.Metadata metadata) {
            var r = servletRequest("POST", Pm01ProviderLogoutController.START, session);
            exactAuthority(r);
            r.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, metadata.sessionMarker());
            r.addHeader(Pm01WebSessionBoundary.CSRF_HEADER, metadata.csrfToken());
            return r;
        }

        MockHttpServletRequest returnRequest(ResponseEntity<Void> started) {
            var r = new MockHttpServletRequest("GET", Pm01ProviderLogoutController.RETURN) {
                @Override public jakarta.servlet.http.HttpSession getSession(boolean create) { return fail("return must not touch OA session"); }
                @Override public jakarta.servlet.http.HttpSession getSession() { return fail("return must not touch OA session"); }
            };
            exactAuthority(r);
            var value = started.getHeaders().getFirst("Set-Cookie").split("[=;]", 3)[1];
            var loc = started.getHeaders().getLocation();
            var state = org.springframework.web.util.UriComponentsBuilder.fromUri(loc).build().getQueryParams().getFirst("state");
            r.setCookies(new jakarta.servlet.http.Cookie(Pm01ProviderLogoutController.BINDING_COOKIE, value));
            r.setQueryString("state=" + state);
            return r;
        }

        private static void exactAuthority(MockHttpServletRequest r) {
            r.setScheme("https"); r.setSecure(true); r.setServerName("oa.example.invalid"); r.setServerPort(443);
        }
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
            assertTrue(context.getBeansOfType(DirectoryBrowserReadController.class).isEmpty());
        }
    }

    @Test void directoryBrowserReadsOnlyFromCurrentSameOriginServletSession() throws Exception {
        var f = new BrowserFixture();
        var store = new Pm01ServletWebSessions(f.boundary, f.clock);
        var bridge = new Pm01WebSessionHttp(f.boundary, store, ORIGIN);
        var session = new MockHttpSession();
        complete(store, servletRequest("GET", Pm01BrowserRuntime.CALLBACK, session), f.token);
        var metadata = store.metadata(servletRequest("GET", Pm01WebSessionHttp.METADATA_PATH, session));
        var reads = new AtomicInteger();
        var cursor = "b".repeat(32);
        var directory = new DirectoryOrgReadController(f.authentication, () -> (actor, size, suppliedCursor) -> {
            reads.incrementAndGet();
            assertEquals("synthetic-person", actor.human().subject());
            assertEquals(1, size);
            if (suppliedCursor != null) {
                assertEquals(cursor, suppliedCursor);
                session.invalidate();
            }
            return new Page(List.of(new Entry(Kind.COMPANY, APPOINTMENT, "Synthetic company")), cursor);
        });
        var controller = new DirectoryBrowserReadController(directory, bridge,
                new Pm01BrowserRuntime.WebSettings(URI.create(ORIGIN), ISSUER, HUMAN, Duration.ofSeconds(90)));
        var request = servletRequest("GET", DirectoryBrowserReadController.PATH, session);
        request.setScheme("https");
        request.setServerName("oa.example.invalid");
        request.setServerPort(443);
        request.setQueryString("pageSize=1");

        assertStatus(401, controller.organizations(request), f.token);
        request.addHeader(Pm01WebSessionBoundary.MARKER_HEADER, metadata.sessionMarker());
        request.addHeader("Origin", "https://elsewhere.example.invalid");
        assertStatus(403, controller.organizations(request), f.token);
        request.removeHeader("Origin");
        request.addHeader("Authorization", "Bearer " + f.token);
        assertStatus(401, controller.organizations(request), f.token);
        request.removeHeader("Authorization");
        assertEquals(0, reads.get());

        var first = controller.organizations(request);
        assertStatus(200, first, f.token);
        assertEquals("same-origin", first.getHeaders().getFirst("Cross-Origin-Resource-Policy"));
        var body = JSON.valueToTree(first.getBody());
        assertEquals(cursor, body.path("meta").path("cursor").stringValue());
        request.setQueryString("pageSize=1&cursor=" + cursor);
        var invalidated = controller.organizations(request);
        assertStatus(401, invalidated, f.token);
        assertNull(invalidated.getHeaders().getFirst("WWW-Authenticate"));
        assertFalse(JSON.valueToTree(invalidated.getBody()).has("data"));
        assertStatus(401, controller.organizations(request), f.token);
        assertEquals(2, reads.get());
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
        final MovingClock clock = new MovingClock();
        final String token;
        final Pm01WebSessionBoundary.ServerSession original;
        final AtomicReference<Pm01WebSessionBoundary.ServerSession> session = new AtomicReference<>();
        boolean acceptCsrf = true, changeDuringIntrospection, changeAfterRead;
        boolean providerActive = true, advertiseProviderOnlyMfa, profileAuthorityDenied, ageEvidenceAfterRead;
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
                if (profileAuthorityDenied) throw new Failure(ErrorCode.ACCESS_DENIED);
                if (changeAfterRead) session.set(null);
                if (ageEvidenceAfterRead) clock.at = NOW.plusSeconds(10);
                return new ProfileView(List.of(), null, 7);
            }
            @Override public ContextView select(AuthenticatedSession verified, UUID appointment, long expected, String key, RequestIds ids) {
                assertEquals("synthetic-person", verified.human().subject()); assertEquals(APPOINTMENT, appointment);
                assertEquals(7, expected); assertEquals("synthetic-browser-command", key); selections.incrementAndGet();
                return new ContextView(new Appointment(appointment, appointment, "Synthetic", appointment, "Synthetic", appointment, "Synthetic", true), 8);
            }
        };
        final Pm01Authentication authentication;
        final Pm01WebSessionBoundary boundary;
        final Pm01WebSessionHttp http;

        BrowserFixture() throws Exception { this(claims()); }

        BrowserFixture(Map<String, Object> signedClaims) throws Exception {
            token = sign(signedClaims);
            original = new Pm01WebSessionBoundary.ServerSession(MARKER, ISSUER, "synthetic-person",
                    "synthetic-sid", token, EXP, EXP.minusSeconds(1));
            session.set(original);
            authentication = adapter(t -> {
                assertEquals(token, t); introspections.incrementAndGet();
                if (changeDuringIntrospection) session.set(null);
                var provider = live();
                provider.put("active", providerActive);
                if (advertiseProviderOnlyMfa) {
                    provider.putAll(Map.of("acr", "synthetic-strong", "amr", List.of("pwd", "otp"),
                            "auth_time", NOW.minusSeconds(1)));
                }
                return principal(provider);
            }, clock);
            boundary = new Pm01WebSessionBoundary(authentication, operations, clock);
            http = new Pm01WebSessionHttp(boundary, lookup, ORIGIN);
        }

        Pm01WebSessionHttp profileMfaHttp() {
            return new Pm01WebSessionHttp(profileMfaBoundary(authentication), lookup, ORIGIN);
        }

        Pm01WebSessionBoundary profileMfaBoundary(Pm01Authentication verifier) {
            var policy = new Pm01MfaEvidencePolicy(new Pm01MfaEvidencePolicy.Recognizer(Set.of("synthetic-strong"),
                    Map.of("pwd", "knowledge", "otp", "possession"), Set.of("knowledge", "possession")),
                    Duration.ofMinutes(5), Duration.ofSeconds(10), clock);
            return Pm01WebSessionBoundary.requiringProfileMfa(verifier, operations, clock, policy);
        }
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
