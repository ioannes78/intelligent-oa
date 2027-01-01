package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;

/** Anchors human identity to the configured provider. Signed mode also validates the same token locally. */
final class Pm01Authentication {
    private static final Pattern BEARER_VALUE = Pattern.compile("[A-Za-z0-9._~+/\\-]++=*+");
    private static final String SESSION_DOMAIN = "intelligent-oa:pm01:session:v1";
    // The identity directory stores and validates issuer and subject at this limit.
    private static final int MAX_IDENTITY_LENGTH = 255;

    private final OpaqueTokenIntrospector introspector;
    private final String issuer;
    private final String audience;
    private final String humanClientId;
    private final Optional<Pm01SignedAccessToken> signedVerifier;
    private final Clock clock;

    Pm01Authentication(OpaqueTokenIntrospector introspector, String issuer, String audience, String humanClientId) {
        this(introspector, issuer, audience, humanClientId, Optional.empty(), Clock.systemUTC());
    }

    Pm01Authentication(OpaqueTokenIntrospector introspector, String issuer, String audience, String humanClientId,
                       Optional<Pm01SignedAccessToken> signedVerifier, Clock clock) {
        this.introspector = Objects.requireNonNull(introspector);
        this.signedVerifier = Objects.requireNonNull(signedVerifier);
        this.clock = Objects.requireNonNull(clock);
        if (!isText(issuer) || issuer.length() > MAX_IDENTITY_LENGTH || !isText(audience) || !isText(humanClientId)) {
            throw new IllegalArgumentException("Invalid PM-01 authentication configuration");
        }
        this.issuer = issuer;
        this.audience = audience;
        this.humanClientId = humanClientId;
    }

    AuthenticatedSession authenticate(String bearerToken) {
        return authenticateWithEvidence(bearerToken).session();
    }

    /** For an already SDK-validated browser session only; no browser path may use the legacy unsigned lab mode. */
    Authentication authenticateBrowserWithEvidence(String accessToken, String expectedIssuer, String expectedSubject,
                                                   String expectedSid, Instant expectedExpiry) {
        var authentication = bindBrowserAccess(accessToken, expectedIssuer, expectedSubject, expectedSid);
        if (!authentication.expiry().equals(expectedExpiry)) throw new Failure(AUTH_REQUIRED);
        return authentication;
    }

    Authentication bindBrowserAccess(String accessToken, String expectedIssuer, String expectedSubject, String expectedSid) {
        if (signedVerifier.isEmpty() || !issuer.equals(expectedIssuer) || !isText(expectedSubject) || !isText(expectedSid)) {
            throw new Failure(AUTH_REQUIRED);
        }
        var authentication = authenticateWithEvidence(accessToken);
        if (!expectedSubject.equals(authentication.session().human().subject()) || !expectedSid.equals(authentication.providerSid())) {
            throw new Failure(AUTH_REQUIRED);
        }
        return authentication;
    }

    /** Request-local evidence, not an action decision and not returned to the browser. */
    Authentication authenticateWithEvidence(String bearerToken) {
        if (bearerToken == null || bearerToken.length() > 16_384 || !BEARER_VALUE.matcher(bearerToken).matches()) {
            throw new Failure(AUTH_REQUIRED);
        }
        var startedAt = clock.instant();
        var signed = signedVerifier.map(verifier -> verifier.verify(bearerToken));
        var verified = signed.map(claims -> signedIdentity(claims, startedAt));
        var claims = introspect(bearerToken); // Same raw bearer, one live check. No fallback after a failed signature.
        var observedAt = clock.instant();
        if (observedAt.isBefore(startedAt) || !Boolean.TRUE.equals(claims.get("active"))) throw new Failure(AUTH_REQUIRED);
        var active = identity(claims, observedAt);
        if (verified.isPresent() && !verified.get().equals(active)) throw new Failure(AUTH_REQUIRED);

        // Tenant, appointment and permissions come from the OA directory, not from provider claims/authorities.
        var session = new AuthenticatedSession(new VerifiedHuman(issuer, active.subject()), sessionKey(issuer, active.subject(), active.sid()));
        var mfa = signed.flatMap(token -> Pm01MfaEvidencePolicy
                .selectFromVerifiedSignedAccessTokenAndLiveIntrospection(token, claims, observedAt));
        return new Authentication(session, mfa, active.sid(), active.expiry());
    }

    private TokenIdentity signedIdentity(Map<String, Object> claims, Instant now) {
        if (!"Bearer".equals(claims.get("typ")) || !(claims.get("iat") instanceof Instant issued)
                || issued.isAfter(now) || (claims.containsKey("nbf")
                && (!(claims.get("nbf") instanceof Instant notBefore) || notBefore.isAfter(now)))) {
            throw new Failure(AUTH_REQUIRED);
        }
        var identity = identity(claims, now);
        if (!issued.isBefore(identity.expiry())) throw new Failure(AUTH_REQUIRED);
        return identity;
    }

    private TokenIdentity identity(Map<String, Object> claims, Instant now) {
        var audiences = audienceSet(claims.get("aud"));
        if (!issuer.equals(claims.get("iss")) || !audiences.contains(audience) || !matchesHumanClient(claims)
                || !(claims.get("exp") instanceof Instant expiry) || !expiry.isAfter(now)
                || !(claims.get("sub") instanceof String subject) || !isText(subject) || subject.length() > MAX_IDENTITY_LENGTH
                || !(claims.get("sid") instanceof String sid) || !isText(sid) || sid.length() > MAX_IDENTITY_LENGTH) {
            throw new Failure(AUTH_REQUIRED);
        }
        return new TokenIdentity(subject, sid, audiences, expiry);
    }

    /** Startup requirement for governed routes that cannot use the legacy unsigned loopback mode. */
    boolean usesSignedAccessTokens() {
        return signedVerifier.isPresent();
    }

    record Authentication(AuthenticatedSession session, Optional<Pm01MfaEvidencePolicy.VerifiedEvidence> mfa,
                          String providerSid, Instant expiry) {
        @Override public String toString() { return "PM-01 authentication evidence (protected)"; }
    }
    private record TokenIdentity(String subject, String sid, Set<String> audiences, Instant expiry) {}

    private Map<String, Object> introspect(String bearerToken) {
        final Map<String, Object> claims;
        try {
            var principal = introspector.introspect(bearerToken);
            claims = principal == null ? null : principal.getAttributes();
        } catch (BadOpaqueTokenException ex) {
            throw new Failure(AUTH_REQUIRED);
        } catch (RuntimeException ex) {
            // Spring can throw both OAuth2IntrospectionException and unchecked response-conversion failures.
            // Do not propagate messages or causes: the provider/transport may include credentials.
            throw new Failure(DEPENDENCY_UNAVAILABLE);
        }
        if (claims == null) {
            throw new Failure(DEPENDENCY_UNAVAILABLE);
        }
        return claims;
    }

    private static Set<String> audienceSet(Object claim) {
        if (claim instanceof String value) return isText(value) ? Set.of(value) : Set.of();
        if (!(claim instanceof List<?> values) || values.size() > 32) return Set.of();
        var audiences = new HashSet<String>();
        for (Object value : values) {
            if (!(value instanceof String text) || !isText(text) || !audiences.add(text)) return Set.of();
        }
        return Set.copyOf(audiences);
    }

    private boolean matchesHumanClient(Map<String, Object> claims) {
        boolean hasAzp = claims.containsKey("azp");
        boolean hasClientId = claims.containsKey("client_id");
        return (hasAzp || hasClientId)
                && (!hasAzp || humanClientId.equals(claims.get("azp")))
                && (!hasClientId || humanClientId.equals(claims.get("client_id")));
    }

    private static boolean isText(String value) {
        // Unpaired surrogates would be replaced during UTF-8 encoding, making different inputs hash alike.
        return value != null && !value.isBlank() && value.codePoints().noneMatch(codePoint ->
                Character.isISOControl(codePoint)
                        || (codePoint >= Character.MIN_SURROGATE && codePoint <= Character.MAX_SURROGATE));
    }

    private static UUID sessionKey(String issuer, String subject, String sid) {
        final MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
        addPart(digest, SESSION_DOMAIN);
        addPart(digest, issuer);
        addPart(digest, subject);
        addPart(digest, sid);
        byte[] bytes = digest.digest();
        bytes[6] = (byte) ((bytes[6] & 0x0f) | 0x80); // RFC 9562 version 8 (application-defined).
        bytes[8] = (byte) ((bytes[8] & 0x3f) | 0x80); // RFC variant.
        var uuid = ByteBuffer.wrap(bytes);
        return new UUID(uuid.getLong(), uuid.getLong());
    }

    private static void addPart(MessageDigest digest, String part) {
        byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
        digest.update(bytes);
    }
}
