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
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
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
