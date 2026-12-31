package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import internal.intelligentoa.common.ApiProtocol.Failure;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Verifies the pinned access-token signature. Not an authenticator: pair with live introspection of the same token. */
final class Pm01SignedAccessToken {
    private static final int MAX_TOKEN_LENGTH = 16 * 1024;
    private static final int MAX_SPKI_BYTES = 1024; // Plenty for a 4096-bit RSA public key and its SPKI wrapper.
    private static final int MAX_SPKI_BASE64_LENGTH = ((MAX_SPKI_BYTES + 2) / 3) * 4;
    private static final Pattern KEY_ID = Pattern.compile("[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}");
    private static final Pattern COMPACT = Pattern.compile("[A-Za-z0-9_-]++\\.[A-Za-z0-9_-]++\\.[A-Za-z0-9_-]++");
    private static final Set<String> HEADER_NAMES = Set.of("alg", "kid", "typ");
    private static final Set<String> CLAIM_NAMES = Set.of("iss", "sub", "sid", "aud", "azp", "client_id", "typ",
            "exp", "iat", "nbf", "acr", "amr", "auth_time");
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .build();

    private final String keyId;
    private final RSASSAVerifier verifier;

    Pm01SignedAccessToken(RSAPublicKey key, String keyId) {
        try {
            if (!validKeyId(keyId) || key == null || !"RSA".equals(key.getAlgorithm()) || key.getParams() != null
                    || key.getModulus().signum() <= 0 || key.getModulus().bitLength() < 2048
                    || key.getModulus().bitLength() > 4096) {
                throw invalidConfiguration();
            }
            this.verifier = new RSASSAVerifier(key);
        } catch (RuntimeException ignored) {
            throw invalidConfiguration();
        }
        this.keyId = keyId;
    }

    static Pm01SignedAccessToken fromSpki(String base64, String keyId) {
        if (!validKeyId(keyId) || base64 == null || base64.isEmpty() || base64.length() > MAX_SPKI_BASE64_LENGTH) {
            throw invalidConfiguration();
        }
        try {
            byte[] der = Base64.getDecoder().decode(base64);
            if (der.length > MAX_SPKI_BYTES || !Base64.getEncoder().encodeToString(der).equals(base64)) {
                throw invalidConfiguration();
            }
            var key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
            if (!(key instanceof RSAPublicKey rsaKey) || !Arrays.equals(der, rsaKey.getEncoded())) {
                throw invalidConfiguration();
            }
            return new Pm01SignedAccessToken(rsaKey, keyId);
        } catch (GeneralSecurityException | RuntimeException ignored) {
            throw invalidConfiguration();
        }
    }

    /** Returns only the signed claim projection. Issuer, client, token kind, session and freshness are caller policy. */
    Map<String, Object> verify(String token) {
        try {
            if (token == null || token.length() > MAX_TOKEN_LENGTH || !COMPACT.matcher(token).matches()) {
                throw rejected();
            }
            String[] parts = token.split("\\.");
            var header = readObject(decodeSegment(parts[0]));
            if (!HEADER_NAMES.containsAll(header.propertyNames()) || !isText(header.get("alg"), "RS256")
                    || !isText(header.get("kid"), keyId) || header.has("typ") && !isText(header.get("typ"), "JWT")) {
                throw rejected();
            }
            decodeSegment(parts[2]);
            var jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm()) || !keyId.equals(jwt.getHeader().getKeyID())
                    || !jwt.verify(verifier)) {
                throw rejected();
            }
            // Do not use JWTClaimsSet or a JWT decoder: only strict JSON and exact NumericDates are evidence.
            return extractClaims(readObject(decodeSegment(parts[1])));
        } catch (ParseException | JOSEException | CharacterCodingException | RuntimeException ignored) {
            throw rejected();
        }
    }

    private static boolean validKeyId(String keyId) {
        return keyId != null && KEY_ID.matcher(keyId).matches();
    }

    private static IllegalArgumentException invalidConfiguration() {
        return new IllegalArgumentException("Invalid PM-01 signed access token configuration");
    }

    private static Failure rejected() {
        return new Failure(AUTH_REQUIRED);
    }

    private static byte[] decodeSegment(String encoded) {
        byte[] bytes = Base64.getUrlDecoder().decode(encoded);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(encoded)) {
            throw rejected();
        }
        return bytes;
    }

    private static JsonNode readObject(byte[] bytes) throws CharacterCodingException {
        // JWT JSON is UTF-8. Reject malformed sequences and do not auto-detect a different byte encoding.
        var root = JSON.readTree(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString());
        if (root == null || !root.isObject()) {
            throw rejected();
        }
        return root;
    }

    private static boolean isText(JsonNode value, String expected) {
        return value != null && value.isString() && expected.equals(value.stringValue());
    }

    private static Map<String, Object> extractClaims(JsonNode payload) {
        var claims = new LinkedHashMap<String, Object>();
        for (String name : CLAIM_NAMES) {
            var value = payload.get(name);
            if (value != null) {
                claims.put(name, switch (name) {
                    case "exp", "iat", "nbf" -> numericDate(value);
                    case "auth_time" -> authenticationTime(value);
                    default -> rawValue(value);
                });
            }
        }
        return Collections.unmodifiableMap(claims); // Preserve explicit nulls and do not expose mutable JSON nodes.
    }

    private static Instant numericDate(JsonNode value) {
        if (!value.isIntegralNumber() || !value.canConvertToLong()) {
            throw rejected();
        }
        return Instant.ofEpochSecond(value.longValue());
    }

    private static Object authenticationTime(JsonNode value) {
        if (value.isIntegralNumber() && value.canConvertToLong()) {
            try {
                return numericDate(value);
            } catch (DateTimeException ignored) {
                // Keep invalid optional evidence invalid; the MFA policy will not accept an out-of-range timestamp.
            }
        }
        return rawValue(value);
    }

    private static Object rawValue(JsonNode node) {
        return switch (node.getNodeType()) {
            case NULL -> null;
            case STRING -> node.stringValue();
            case BOOLEAN -> node.booleanValue();
            case NUMBER -> node.numberValue();
            case ARRAY -> {
                var elements = new ArrayList<Object>(node.size());
                for (var element : node) {
                    elements.add(rawValue(element));
                }
                yield Collections.unmodifiableList(elements);
            }
            case OBJECT -> {
                var fields = new LinkedHashMap<String, Object>();
                node.forEachEntry((name, value) -> fields.put(name, rawValue(value)));
                yield Collections.unmodifiableMap(fields);
            }
            default -> throw rejected();
        };
    }
}
