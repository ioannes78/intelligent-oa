package internal.intelligentoa.bootstrap.pm01;

import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/** Opt-in server-side check of a single access token's MFA evidence; not an authenticator or authorization grant. */
final class Pm01MfaEvidencePolicy {
    private final Recognizer recognizer;
    private final Duration maxAuthenticationAge;
    private final Duration maxIntrospectionAge;
    private final Clock clock;

    Pm01MfaEvidencePolicy(Recognizer recognizer, Duration maxAuthenticationAge,
                         Duration maxIntrospectionAge, Clock clock) {
        this.recognizer = Objects.requireNonNull(recognizer);
        this.maxAuthenticationAge = positive(maxAuthenticationAge);
        this.maxIntrospectionAge = positive(maxIntrospectionAge);
        this.clock = Objects.requireNonNull(clock);
    }

    /**
     * Trusted server boundary, not a verifier. Call only after verifying the Keycloak access token's signature,
     * issuer, audience, human client and session, and obtaining a live response from that realm's trusted
     * introspection endpoint for the <em>same</em> token in this request. {@code introspectedAt} is the server's
     * observation time for that response, not a claim or caller-supplied request time. The deployment must first
     * vet that the realm emits these registered claims as server-controlled evidence of the same authentication
     * event, and that {@code auth_time} attests when those factors were performed, including after step-up.
     * Pass uncoerced claim values (or strictly decoded {@code Instant} timestamps); never feed request fields,
     * unsigned JWT claims, ID tokens, cached introspection or claims merged from different sources.
     */
    static Optional<VerifiedEvidence> selectFromVerifiedSignedAccessTokenAndLiveIntrospection(
            Map<String, ?> signedAccessTokenClaims, Map<String, ?> liveIntrospectionClaims, Instant introspectedAt) {
        if (signedAccessTokenClaims == null || liveIntrospectionClaims == null || introspectedAt == null
                || !Boolean.TRUE.equals(liveIntrospectionClaims.get("active"))) {
            return Optional.empty();
        }
        // Introspection establishes activity; it is never an alternate source for any of these signed claims.
        Object rawAcr = signedAccessTokenClaims.get("acr");
        if (!(rawAcr instanceof String acr) || !identifier(acr)
                || !(signedAccessTokenClaims.get("amr") instanceof List<?> methods) || methods.isEmpty()) {
            return Optional.empty();
        }
        var amr = new HashSet<String>();
        for (Object method : methods) {
            if (!(method instanceof String value) || !identifier(value) || !amr.add(value)) {
                return Optional.empty();
            }
        }
        Instant authenticatedAt = timestamp(signedAccessTokenClaims.get("auth_time"));
        Instant expiresAt = timestamp(signedAccessTokenClaims.get("exp"));
        if (authenticatedAt == null || expiresAt == null || authenticatedAt.isAfter(introspectedAt)
                || !expiresAt.isAfter(introspectedAt)) {
            return Optional.empty();
        }
        return Optional.of(new VerifiedEvidence(acr, Set.copyOf(amr), authenticatedAt, expiresAt, introspectedAt));
    }

    /** Recheck on use, in the request for which the evidence was obtained. Missing evidence always denies. */
    boolean satisfies(VerifiedEvidence evidence) {
        if (evidence == null || !recognizer.trustedAcrs().contains(evidence.acr)) {
            return false;
        }
        Instant now = clock.instant();
        if (!evidence.expiresAt.isAfter(now) || evidence.introspectedAt.isAfter(now)
                || Duration.between(evidence.authenticatedAt, now).compareTo(maxAuthenticationAge) >= 0
                || Duration.between(evidence.introspectedAt, now).compareTo(maxIntrospectionAge) >= 0) {
            return false;
        }
        var families = new HashSet<String>();
        for (String method : evidence.amr) {
            String family = recognizer.methodFamilies().get(method);
            if (family == null) {
                return false;
            }
            families.add(family);
        }
        return families.containsAll(recognizer.requiredFamilies());
    }

    /**
     * Deployment-vetted exact ACR/method values and two required, independent semantic factor families.
     * Multiple methods may be aliases within a family; a method contributes to at most one family.
     * This configuration must not treat a composite/assurance label as an independent factor. The software
     * does not infer any method's semantics, independence, or suitability for a particular action.
     */
    record Recognizer(Set<String> trustedAcrs, Map<String, String> methodFamilies, Set<String> requiredFamilies) {
        Recognizer {
            if (trustedAcrs == null || trustedAcrs.isEmpty() || methodFamilies == null
                    || requiredFamilies == null || requiredFamilies.size() != 2
                    || !trustedAcrs.stream().allMatch(Pm01MfaEvidencePolicy::identifier)
                    || !requiredFamilies.stream().allMatch(Pm01MfaEvidencePolicy::identifier)
                    || !methodFamilies.entrySet().stream().allMatch(entry -> identifier(entry.getKey())
                            && identifier(entry.getValue()))
                    || !methodFamilies.values().containsAll(requiredFamilies)) {
                throw invalidConfiguration();
            }
            trustedAcrs = Set.copyOf(trustedAcrs);
            methodFamilies = Map.copyOf(methodFamilies);
            requiredFamilies = Set.copyOf(requiredFamilies);
        }
    }

    /** Immutable, request-local; only created by the trusted server selector. */
    static final class VerifiedEvidence {
        private final String acr;
        private final Set<String> amr;
        private final Instant authenticatedAt;
        private final Instant expiresAt;
        private final Instant introspectedAt;

        String acr() { return acr; }
        Instant authenticatedAt() { return authenticatedAt; }

        private VerifiedEvidence(String acr, Set<String> amr, Instant authenticatedAt, Instant expiresAt,
                                 Instant introspectedAt) {
            this.acr = acr;
            this.amr = amr;
            this.authenticatedAt = authenticatedAt;
            this.expiresAt = expiresAt;
            this.introspectedAt = introspectedAt;
        }
    }

    private static Instant timestamp(Object claim) {
        if (claim instanceof Instant decoded) {
            return decoded;
        }
        try {
            if (claim instanceof Integer seconds) {
                return Instant.ofEpochSecond(seconds.longValue());
            }
            if (claim instanceof Long seconds) {
                return Instant.ofEpochSecond(seconds);
            }
        } catch (DateTimeException ignored) {
            // Out-of-range NumericDate is invalid; never fall back to another claim or to the current time.
        }
        return null;
    }

    private static boolean identifier(String value) {
        return value != null && !value.isEmpty() && value.codePoints().noneMatch(cp ->
                Character.isWhitespace(cp) || Character.isSpaceChar(cp) || Character.isISOControl(cp)
                        || cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE);
    }

    private static Duration positive(Duration duration) {
        if (duration == null || duration.isNegative() || duration.isZero()) {
            throw invalidConfiguration();
        }
        return duration;
    }

    private static IllegalArgumentException invalidConfiguration() {
        return new IllegalArgumentException("Invalid PM-01 MFA evidence configuration");
    }
}
