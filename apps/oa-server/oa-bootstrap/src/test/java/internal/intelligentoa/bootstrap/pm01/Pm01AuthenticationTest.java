package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;

class Pm01AuthenticationTest {
    private static final String ISSUER = "https://issuer.example/realms/pm01";
    private static final String AUDIENCE = "oa-api";
    private static final String HUMAN_CLIENT = "oa-human";
    private static final String TOKEN = "synthetic.opaque-bearer_123";

    @Test
    void usesLiveIntrospectionAndOnlyTheAllowlistedIdentity() {
        var calls = new AtomicInteger();
        var adapter = new Pm01Authentication(token -> {
            var claims = validClaims();
            if (calls.incrementAndGet() == 2) {
                assertEquals("rotated-bearer", token);
                claims.put("tenant_id", "untrusted-tenant");
                claims.put("roles", List.of("ADMIN"));
                return new DefaultOAuth2AuthenticatedPrincipal("not-subject", claims,
                        List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));
            }
            assertEquals(TOKEN, token);
            return principal(claims);
        }, ISSUER, AUDIENCE, HUMAN_CLIENT);

        var session = adapter.authenticate(TOKEN);
        assertEquals(new VerifiedHuman(ISSUER, "alice"), session.human());
        assertEquals(UUID.fromString("8d674584-8707-843a-b969-265671c68493"), session.key());
        assertEquals(session, adapter.authenticate("rotated-bearer"));
        assertEquals(2, calls.get());
    }

    @Test
    void scopesSessionKeyByIssuerSubjectAndSidWithUnambiguousFields() {
        var original = authenticate(TOKEN, validClaims()).key();
        var otherIssuer = validClaims();
        otherIssuer.put("iss", ISSUER + "-second");
        assertNotEquals(original, new Pm01Authentication(token -> principal(otherIssuer),
                ISSUER + "-second", AUDIENCE, HUMAN_CLIENT).authenticate(TOKEN).key());
        assertNotEquals(original, authenticate(TOKEN, claim("sub", "bob")).key());
        assertNotEquals(original, authenticate(TOKEN, claim("sid", "other-session")).key());

        var left = claim("sub", "a:b");
        left.put("sid", "c");
        var right = claim("sub", "a");
        right.put("sid", "b:c");
        assertNotEquals(authenticate(TOKEN, left).key(), authenticate(TOKEN, right).key());
    }

    @Test
    void rejectsMissingOrMalformedBearerWithoutCallingProvider() {
        var adapter = new Pm01Authentication(token -> {
            throw new AssertionError("Provider should not be called");
        }, ISSUER, AUDIENCE, HUMAN_CLIENT);
        for (String token : new String[]{null, "", " ", "Bearer " + TOKEN, " " + TOKEN, TOKEN + "\r\n"}) {
            assertSafeFailure(AUTH_REQUIRED, () -> adapter.authenticate(token));
        }
    }

    @Test
    void rejectsNonBooleanFalseOrMissingActiveAndRechecksPreviouslyAcceptedToken() {
        assertInvalid("active", false, "true", 1);
        assertMissing("active");
        var calls = new AtomicInteger();
        var adapter = new Pm01Authentication(token -> {
            if (calls.incrementAndGet() > 1) {
                throw new BadOpaqueTokenException(TOKEN, new IllegalArgumentException(TOKEN));
            }
            return principal(validClaims());
        }, ISSUER, AUDIENCE, HUMAN_CLIENT);
        adapter.authenticate(TOKEN);
        assertSafeFailure(AUTH_REQUIRED, () -> adapter.authenticate(TOKEN));
        assertEquals(2, calls.get());
    }

    @Test
    void requiresExactIssuerAndAudienceMembership() {
        assertMissing("iss");
        assertInvalid("iss", ISSUER + "/", ISSUER.toUpperCase(Locale.ROOT), List.of(ISSUER));
        assertMissing("aud");
        assertInvalid("aud", AUDIENCE + "-wrong", AUDIENCE + " other", List.of(), List.of("other"),
                List.of(AUDIENCE, 42), List.of(AUDIENCE, " "));
        assertEquals(authenticate(TOKEN, validClaims()), authenticate(TOKEN, claim("aud", AUDIENCE)));
        assertEquals(authenticate(TOKEN, validClaims()),
                authenticate(TOKEN, claim("aud", List.of("other", AUDIENCE))));
    }

    @Test
    void acceptsEitherClientClaimButNeverIgnoresAnExplicitMismatch() {
        var clientIdOnly = validClaims();
        clientIdOnly.remove("azp");
        clientIdOnly.put("client_id", HUMAN_CLIENT);
        var both = claim("client_id", HUMAN_CLIENT);
        var expected = authenticate(TOKEN, validClaims());
        assertEquals(expected, authenticate(TOKEN, clientIdOnly));
        assertEquals(expected, authenticate(TOKEN, both));

        assertMissing("azp");
        assertInvalid("azp", "oa-service", "OA-HUMAN", "", List.of(HUMAN_CLIENT));
        assertInvalid("client_id", "oa-service", "", List.of(HUMAN_CLIENT));
        both.put("azp", "oa-service");
        assertSafeFailure(AUTH_REQUIRED, () -> authenticate(TOKEN, both));
        clientIdOnly.put("client_id", "oa-service");
        assertSafeFailure(AUTH_REQUIRED, () -> authenticate(TOKEN, clientIdOnly));
        assertSafeFailure(AUTH_REQUIRED, () -> authenticate(TOKEN, claim("client_id", null)));
    }

    @Test
    void requiresTypedNonblankSubjectAndSessionId() {
        assertMissing("sub");
        assertMissing("sid");
        assertInvalid("sub", "", "   ", 42, List.of("alice"), "a".repeat(256), "bad\uD800");
        assertInvalid("sid", "", "   ", 42, List.of("login-session"), "bad\uDC00", "bad\n");
    }

    @Test
    void failsClosedOnMissingMalformedOrNonFutureExpiry() {
        assertMissing("exp");
        assertInvalid("exp", "2027-01-01T00:00:00Z", Instant.now().plusSeconds(60).getEpochSecond(),
                Instant.now(), Instant.now().minusSeconds(5));
        assertSafeFailure(AUTH_REQUIRED, () -> authenticate(TOKEN, claim("exp", null)));
    }

    @Test
    void mapsProviderErrorsToSafeDependencyFailureWithoutCredentialsOrCauses() {
        var unavailable = new Pm01Authentication(token -> {
            throw new OAuth2IntrospectionException(TOKEN, new IllegalStateException(TOKEN));
        }, ISSUER, AUDIENCE, HUMAN_CLIENT);
        var badProviderConversion = new Pm01Authentication(token -> {
            throw new ClassCastException(TOKEN);
        }, ISSUER, AUDIENCE, HUMAN_CLIENT);
        var nullPrincipal = new Pm01Authentication(token -> null, ISSUER, AUDIENCE, HUMAN_CLIENT);
        assertSafeFailure(DEPENDENCY_UNAVAILABLE, () -> unavailable.authenticate(TOKEN));
        assertSafeFailure(DEPENDENCY_UNAVAILABLE, () -> badProviderConversion.authenticate(TOKEN));
        assertSafeFailure(DEPENDENCY_UNAVAILABLE, () -> nullPrincipal.authenticate(TOKEN));
    }

    private static void assertMissing(String key) {
        var claims = validClaims();
        claims.remove(key);
        assertSafeFailure(AUTH_REQUIRED, () -> authenticate(TOKEN, claims));
    }

    private static void assertInvalid(String key, Object... values) {
        for (Object value : values) {
            assertSafeFailure(AUTH_REQUIRED, () -> authenticate(TOKEN, claim(key, value)));
        }
    }

    private static void assertSafeFailure(ErrorCode expected, Runnable operation) {
        var failure = assertThrows(Failure.class, operation::run);
        assertEquals(expected, failure.code());
        assertEquals(expected.name(), failure.getMessage());
        assertNull(failure.getCause());
        assertEquals(0, failure.getSuppressed().length);
    }

    private static DefaultOAuth2AuthenticatedPrincipal principal(Map<String, Object> claims) {
        // An explicit name avoids letting the fixture coerce or cast the subject claim.
        return new DefaultOAuth2AuthenticatedPrincipal("not-subject", claims, List.of());
    }

    private static AuthenticatedSession authenticate(String token, Map<String, Object> claims) {
        return new Pm01Authentication(bearer -> principal(claims), ISSUER, AUDIENCE, HUMAN_CLIENT).authenticate(token);
    }

    private static Map<String, Object> claim(String key, Object value) {
        var claims = validClaims();
        claims.put(key, value);
        return claims;
    }

    private static Map<String, Object> validClaims() {
        return new HashMap<>(Map.of(
                "active", true,
                "iss", ISSUER,
                "aud", List.of(AUDIENCE),
                "azp", HUMAN_CLIENT,
                "sub", "alice",
                "sid", "login-session",
                "exp", Instant.now().plusSeconds(60)));
    }
}
