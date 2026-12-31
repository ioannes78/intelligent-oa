package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.bootstrap.pm01.Pm01MfaEvidencePolicy.selectFromVerifiedSignedAccessTokenAndLiveIntrospection;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import internal.intelligentoa.bootstrap.pm01.Pm01MfaEvidencePolicy.Recognizer;
import java.math.BigDecimal;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class Pm01MfaEvidencePolicyTest {
    private static final Instant NOW = Instant.parse("2026-12-30T01:00:00Z");
    private static final Duration AUTH_AGE = Duration.ofMinutes(5);
    private static final Duration INTROSPECTION_AGE = Duration.ofSeconds(10);

    // Opaque, synthetic labels; no assertion about Keycloak defaults or real AMR/ACR semantics.
    private static final String ACR = "urn:test:loa:verified";
    private static final String METHOD_A = "test-method-a";
    private static final String METHOD_A_ALIAS = "test-method-a-alt";
    private static final String METHOD_B = "test-method-b";
    private static final String METHOD_C = "test-method-c";
    private static final Set<String> REQUIRED = Set.of("synthetic-family-a", "synthetic-family-b");
    private static final Map<String, String> FAMILIES = Map.of(
            METHOD_A, "synthetic-family-a", METHOD_A_ALIAS, "synthetic-family-a",
            METHOD_B, "synthetic-family-b", METHOD_C, "synthetic-family-c");
    private static final Map<String, ?> ACTIVE = Map.of("active", true);

    @Test
    void acceptsMatchingSignedEvidenceWithRequiredFamiliesAndRecentActiveIntrospection() {
        assertTrue(accepts(signedClaims()));
        assertTrue(accepts(claim("amr", List.of(METHOD_B, METHOD_A_ALIAS))));
        assertTrue(accepts(claim("amr", List.of(METHOD_C, METHOD_A, METHOD_B))));
        assertTrue(accepts(claim("auth_time", (int) NOW.minusSeconds(30).getEpochSecond())));
        assertTrue(accepts(claim("exp", NOW.plusSeconds(60))));
    }

    @Test
    void enforcesConfiguredAcrByExactEqualityWithoutCoercionOrNormalization() {
        for (Object acr : Arrays.asList(null, "", " ", 2, true, List.of(ACR), "unknown", " " + ACR,
                ACR + " ", "urn:test:loa:Verified", "urn:test:loa:verifieD", ACR + "\u00a0", ACR + "\uD800")) {
            assertFalse(accepts(claim("acr", acr)));
        }
        var different = new Recognizer(Set.of("urn:test:loa:another"), FAMILIES, REQUIRED);
        var evidence = selectFromVerifiedSignedAccessTokenAndLiveIntrospection(signedClaims(), ACTIVE, NOW).orElseThrow();
        assertFalse(policy(different, NOW).satisfies(evidence));
    }

    @Test
    void requiresTwoConfiguredFamiliesRatherThanTwoMethodNamesOrAnyTwoFamilies() {
        assertFalse(accepts(claim("amr", List.of(METHOD_A))));
        assertFalse(accepts(claim("amr", List.of(METHOD_A, METHOD_A_ALIAS))));
        assertFalse(accepts(claim("amr", List.of(METHOD_A, METHOD_C))));
        assertFalse(accepts(claim("amr", List.of(METHOD_B, METHOD_C))));
    }

    @Test
    void deniesTheEntireEvidenceIfAnyMethodIsUnknownEvenWithTwoRecognizedFamilies() {
        for (String unknown : List.of("unknown", "mfa", "TEST-METHOD-A", METHOD_A + ":anything")) {
            assertFalse(accepts(claim("amr", List.of(METHOD_A, METHOD_B, unknown))));
        }
    }

    @Test
    void rejectsMalformedMethodListAndDuplicateMethods() {
        for (Object amr : Arrays.asList(null, List.of(), Set.of(METHOD_A, METHOD_B), METHOD_A + " " + METHOD_B,
                new String[]{METHOD_A, METHOD_B}, true, List.of(List.of(METHOD_A), METHOD_B),
                List.of(METHOD_A, METHOD_B, 7), Arrays.asList(METHOD_A, METHOD_B, null),
                List.of(METHOD_A, METHOD_B, " "), List.of(METHOD_A, METHOD_B, "bad\n"),
                List.of(METHOD_A, METHOD_B, "bad\uDC00"), List.of(METHOD_A, METHOD_B, METHOD_A))) {
            assertFalse(accepts(claim("amr", amr)));
        }
    }

    @Test
    void selectsOnlyRegisteredSignedMfaClaimsAndNeverFallsBackToIntrospectionOrLookalikes() {
        var claims = signedClaims();
        var introspection = signedClaims();
        introspection.put("active", true);
        claims.put("mfa", true);
        claims.put("authentication_methods", List.of(METHOD_A, METHOD_B));
        claims.put("roles", List.of("strong-authentication"));
        claims.put("iat", NOW.getEpochSecond());
        for (String name : List.of("acr", "amr", "auth_time", "exp")) {
            Object selected = claims.remove(name);
            assertTrue(selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claims, introspection, NOW).isEmpty());
            claims.put(name, selected);
        }
        introspection.put("amr", List.of("unrelated-value"));
        introspection.put("acr", "another-context");
        assertTrue(policy(recognizer(), NOW).satisfies(
                selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claims, introspection, NOW).orElseThrow()));
    }

    @Test
    void requiresExplicitBooleanActiveFromIntrospectionAndBothInputs() {
        var claims = signedClaims();
        claims.put("active", true);
        for (Object active : Arrays.asList(null, false, "true", 1, List.of(true))) {
            var response = new HashMap<String, Object>();
            response.put("active", active);
            assertTrue(selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claims, response, NOW).isEmpty());
        }
        assertTrue(selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claims, Map.of(), NOW).isEmpty());
        assertTrue(selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claims, null, NOW).isEmpty());
        assertTrue(selectFromVerifiedSignedAccessTokenAndLiveIntrospection(null, ACTIVE, NOW).isEmpty());
        assertTrue(selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claims, ACTIVE, null).isEmpty());
        assertFalse(policy(recognizer(), NOW).satisfies(null));
    }

    @Test
    void rejectsMalformedOrUnrepresentableRegisteredTimestampsWithoutCoercion() {
        for (String name : List.of("auth_time", "exp")) {
            for (Object time : Arrays.asList(null, "1760000000", NOW.toString(), true, 1.0d,
                    new BigDecimal("1798592400.0"), List.of(NOW), Long.MAX_VALUE, Long.MIN_VALUE)) {
                assertFalse(accepts(claim(name, time)));
            }
        }
    }

    @Test
    void requiresAuthenticationToOccurNoLaterThanLiveIntrospectionAndTokenToBeUnexpired() {
        assertTrue(accepts(claim("auth_time", NOW)));
        assertFalse(accepts(claim("auth_time", NOW.plusNanos(1))));
        assertTrue(selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claim("auth_time", NOW.minusSeconds(1)),
                ACTIVE, NOW.minusSeconds(2)).isEmpty());
        assertFalse(accepts(claim("exp", NOW)));
        assertFalse(accepts(claim("exp", NOW.minusNanos(1))));
        assertTrue(accepts(claim("exp", NOW.plusNanos(1))));
    }

    @Test
    void requiresAuthenticationStrictlyWithinConfiguredAge() {
        Instant boundary = NOW.minus(AUTH_AGE);
        assertTrue(accepts(claim("auth_time", boundary.plusNanos(1))));
        assertFalse(accepts(claim("auth_time", boundary)));
        assertFalse(accepts(claim("auth_time", boundary.minusNanos(1))));
    }

    @Test
    void requiresObservationNotInTheFutureAndStrictlyWithinConfiguredAge() {
        Instant boundary = NOW.minus(INTROSPECTION_AGE);
        assertTrue(accepts(signedClaims(), boundary.plusNanos(1)));
        assertFalse(accepts(signedClaims(), boundary));
        assertFalse(accepts(signedClaims(), boundary.minusNanos(1)));
        assertFalse(accepts(signedClaims(), NOW.plusNanos(1)));
    }

    @Test
    void reevaluatesExpiryAfterIntrospectionEvenIfObservationAndFactorsAreStillFresh() {
        var evidence = selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claim("exp", NOW.plusSeconds(1)),
                ACTIVE, NOW).orElseThrow();
        assertTrue(policy(recognizer(), NOW).satisfies(evidence));
        assertFalse(policy(recognizer(), NOW.plusSeconds(1)).satisfies(evidence));
    }

    @Test
    void snapshotsConfiguredRecognizerAndSelectedEvidence() {
        var acrs = new HashSet<>(Set.of(ACR));
        var methods = new HashMap<>(FAMILIES);
        var required = new HashSet<>(REQUIRED);
        var recognizer = new Recognizer(acrs, methods, required);
        acrs.clear();
        methods.clear();
        required.clear();
        assertThrows(UnsupportedOperationException.class, () -> recognizer.trustedAcrs().clear());
        assertThrows(UnsupportedOperationException.class, () -> recognizer.methodFamilies().clear());
        assertThrows(UnsupportedOperationException.class, () -> recognizer.requiredFamilies().clear());

        var amr = new ArrayList<>(List.of(METHOD_A, METHOD_B));
        var claims = claim("amr", amr);
        var introspection = new HashMap<>(ACTIVE);
        var evidence = selectFromVerifiedSignedAccessTokenAndLiveIntrospection(claims, introspection, NOW).orElseThrow();
        amr.clear();
        claims.clear();
        introspection.clear();
        assertTrue(policy(recognizer, NOW).satisfies(evidence));
    }

    @Test
    void rejectsIncompleteOrMalformedRecognizerAndNonpositiveFreshnessConfiguration() {
        assertThrows(IllegalArgumentException.class, () -> new Recognizer(Set.of(), FAMILIES, REQUIRED));
        assertThrows(IllegalArgumentException.class, () -> new Recognizer(Set.of(""), FAMILIES, REQUIRED));
        assertThrows(IllegalArgumentException.class, () -> new Recognizer(Set.of(ACR), null, REQUIRED));
        assertThrows(IllegalArgumentException.class, () -> new Recognizer(Set.of(ACR), FAMILIES, Set.of()));
        assertThrows(IllegalArgumentException.class, () -> new Recognizer(Set.of(ACR), FAMILIES, Set.of("only")));
        assertThrows(IllegalArgumentException.class,
                () -> new Recognizer(Set.of(ACR), FAMILIES, Set.of("first", "second", "third")));
        assertThrows(IllegalArgumentException.class, () -> new Recognizer(Set.of(ACR), FAMILIES, Set.of("x", " ")));
        assertThrows(IllegalArgumentException.class,
                () -> new Recognizer(Set.of(ACR), Map.of("mfa", "synthetic-family-a"), REQUIRED));
        var malformed = new HashMap<>(FAMILIES);
        malformed.put("misconfigured", null);
        assertThrows(IllegalArgumentException.class, () -> new Recognizer(Set.of(ACR), malformed, REQUIRED));
        for (Duration invalid : Arrays.asList(null, Duration.ZERO, Duration.ofNanos(-1))) {
            assertThrows(IllegalArgumentException.class,
                    () -> new Pm01MfaEvidencePolicy(recognizer(), invalid, INTROSPECTION_AGE, clock(NOW)));
            assertThrows(IllegalArgumentException.class,
                    () -> new Pm01MfaEvidencePolicy(recognizer(), AUTH_AGE, invalid, clock(NOW)));
        }
    }

    private static boolean accepts(Map<String, ?> signed) {
        return accepts(signed, NOW);
    }

    private static boolean accepts(Map<String, ?> signed, Instant introspectedAt) {
        return policy(recognizer(), NOW).satisfies(
                selectFromVerifiedSignedAccessTokenAndLiveIntrospection(signed, ACTIVE, introspectedAt).orElse(null));
    }

    private static Pm01MfaEvidencePolicy policy(Recognizer recognizer, Instant now) {
        return new Pm01MfaEvidencePolicy(recognizer, AUTH_AGE, INTROSPECTION_AGE, clock(now));
    }

    private static Clock clock(Instant now) {
        return Clock.fixed(now, ZoneOffset.UTC);
    }

    private static Recognizer recognizer() {
        return new Recognizer(Set.of(ACR), FAMILIES, REQUIRED);
    }

    private static Map<String, Object> claim(String name, Object value) {
        var claims = signedClaims();
        claims.put(name, value);
        return claims;
    }

    private static Map<String, Object> signedClaims() {
        return new HashMap<>(Map.of("acr", ACR, "amr", List.of(METHOD_A, METHOD_B),
                "auth_time", NOW.minusSeconds(30).getEpochSecond(), "exp", NOW.plusSeconds(60).getEpochSecond()));
    }
}
