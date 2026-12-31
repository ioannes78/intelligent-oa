package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import internal.intelligentoa.common.ApiProtocol.Failure;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

final class Pm01SignedAccessTokenTest {
    private static final String KID = "_pm01-synthetic";
    private static final String HEADER = "{\"alg\":\"RS256\",\"kid\":\"" + KID + "\",\"typ\":\"JWT\"}";
    private static final String PAYLOAD = "{\"exp\":1700000100}";
    private static final String B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static KeyPair pinned;
    private static KeyPair other;
    private static Pm01SignedAccessToken verifier;

    @BeforeAll static void generateSyntheticKeys() throws GeneralSecurityException {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        pinned = generator.generateKeyPair();
        other = generator.generateKeyPair();
        verifier = new Pm01SignedAccessToken((RSAPublicKey) pinned.getPublic(), KID);
    }

    @Test void returnsOnlyPinnedSignedClaimsWithoutJwtClaimCoercion() throws GeneralSecurityException {
        var token = sign(HEADER, """
                {"iss":"https://identity.example.invalid/realms/synthetic","sub":"synthetic-person","sid":"synthetic-sid",
                 "aud":"oa-pm01-api","azp":"oa-pm01-human","client_id":"oa-pm01-human","typ":"Bearer",
                 "exp":1700000100,"iat":1700000000,"nbf":2147483648,"auth_time":1699999990,
                 "acr":"urn:synthetic:mfa","amr":["pwd","otp"],"active":true,"role":"admin","tenant":"ignored"}
                """);
        var spki = Base64.getEncoder().encodeToString(pinned.getPublic().getEncoded());
        var claims = Pm01SignedAccessToken.fromSpki(spki, KID).verify(token);
        assertEquals(Map.ofEntries(
                Map.entry("iss", "https://identity.example.invalid/realms/synthetic"),
                Map.entry("sub", "synthetic-person"), Map.entry("sid", "synthetic-sid"),
                Map.entry("aud", "oa-pm01-api"), Map.entry("azp", "oa-pm01-human"),
                Map.entry("client_id", "oa-pm01-human"), Map.entry("typ", "Bearer"),
                Map.entry("exp", Instant.ofEpochSecond(1700000100)),
                Map.entry("iat", Instant.ofEpochSecond(1700000000)),
                Map.entry("nbf", Instant.ofEpochSecond(2147483648L)),
                Map.entry("auth_time", Instant.ofEpochSecond(1699999990)),
                Map.entry("acr", "urn:synthetic:mfa"), Map.entry("amr", List.of("pwd", "otp"))), claims);
        assertThrows(UnsupportedOperationException.class, () -> claims.put("active", true));
        assertThrows(UnsupportedOperationException.class, () -> ((List<?>) claims.get("amr")).clear());
        assertEquals(List.of("oa-pm01-api", "account"), verifier.verify(sign(
                "{\"alg\":\"RS256\",\"kid\":\"" + KID + "\"}", "{\"aud\":[\"oa-pm01-api\",\"account\"]}")).get("aud"));
    }

    @Test void rejectsAnotherKeyOrModifiedPayloadDespiteTheExpectedKid() throws GeneralSecurityException {
        reject(sign(HEADER, PAYLOAD.getBytes(StandardCharsets.UTF_8), other));
        assertThrows(Failure.class, () -> new Pm01SignedAccessToken((RSAPublicKey) other.getPublic(), KID)
                .verify(sign(HEADER, PAYLOAD)));
        var segments = sign(HEADER, PAYLOAD).split("\\.");
        reject(segments[0] + "." + encoded("{\"exp\":1700000200}".getBytes(StandardCharsets.UTF_8)) + "." + segments[2]);
    }

    @Test void rejectsAnythingOutsideThePinnedJoseHeader() throws GeneralSecurityException {
        for (String alg : List.of("none", "HS256", "PS256", "rs256")) {
            reject(sign(HEADER.replace("RS256", alg), PAYLOAD));
        }
        for (String header : List.of("{\"alg\":\"RS256\"}", HEADER.replace(KID, "another-key"),
                HEADER.replace("\"JWT\"", "\"at+jwt\""), HEADER.replace("\"JWT\"", "null"),
                HEADER.replace("\"JWT\"", "[\"JWT\"]"), "[]", HEADER + "{}",
                withHeader(",\"kid\":\"" + KID + "\""), withHeader(",\"typ\":\"JWT\""),
                withHeader(",\"jku\":\"https://keys.example.invalid/jwks\""), withHeader(",\"jwk\":{}"),
                withHeader(",\"x5u\":\"https://keys.example.invalid/cert\""), withHeader(",\"x5c\":[]"),
                withHeader(",\"crit\":[\"b64\"],\"b64\":false"), withHeader(",\"custom\":true"))) {
            reject(sign(header, PAYLOAD));
        }
    }

    @Test void rejectsNoncanonicalCompactAndOversizedTokens() throws GeneralSecurityException {
        var token = sign(HEADER, PAYLOAD);
        var segments = token.split("\\.");
        // The 2048-bit signature ends in a partial encoding unit. Changing unused bits keeps the decoded bytes.
        int last = token.length() - 1;
        var aliasedSignature = token.substring(0, last) + B64URL_ALPHABET.charAt(B64URL_ALPHABET.indexOf(token.charAt(last)) ^ 1);
        for (String candidate : Arrays.asList(null, "", "a.b", "a..b", "a.b.c.d", "Bearer " + token, token + "\n",
                token + "=", "+" + token, segments[0] + "=.." + segments[2], aliasedSignature)) {
            reject(candidate);
        }
        var oversized = sign(HEADER, "{\"ignored\":\"" + "a".repeat(16 * 1024) + "\"}");
        reject(oversized);
    }

    @Test void rejectsMalformedUtf8NonObjectTrailingAndDuplicatePayload() throws GeneralSecurityException {
        for (String badPayload : List.of("{", "null", "[]", PAYLOAD + "{}", "{\"exp\":1,\"exp\":1}",
                "{\"ignored\":{\"duplicate\":1,\"duplicate\":1}}")) {
            reject(sign(HEADER, badPayload));
        }
        reject(sign(HEADER, PAYLOAD.getBytes(StandardCharsets.UTF_16LE), pinned));
        byte[] bytes = "{\"sub\":\"X\"}".getBytes(StandardCharsets.UTF_8);
        bytes[8] = (byte) 0xff;
        reject(sign(HEADER, bytes, pinned));
    }

    @Test void rejectsMalformedCoreDatesButDoesNotRepairMfaEvidence() throws GeneralSecurityException {
        for (String claim : List.of("exp", "iat", "nbf")) {
            for (String wrongType : List.of("null", "true", "\"10\"", "10.0", "1e1", "[]", "{}",
                    "9223372036854775808", "9223372036854775807")) {
                reject(sign(HEADER, "{\"" + claim + "\":" + wrongType + "}"));
            }
        }
        var claims = verifier.verify(sign(HEADER, "{\"acr\":7,\"amr\":[\"pwd\",null,4],\"auth_time\":\"10\"}"));
        assertEquals(7, claims.get("acr"));
        assertEquals(Arrays.asList("pwd", null, 4), claims.get("amr"));
        assertEquals("10", claims.get("auth_time"));
        for (String wrongDate : List.of("10.0", "1e1", "9223372036854775808", "9223372036854775807")) {
            var projected = verifier.verify(sign(HEADER, "{\"auth_time\":" + wrongDate + "}"));
            assertTrue(projected.get("auth_time") instanceof Number);
            assertFalse(projected.get("auth_time") instanceof Instant);
        }
        var explicitNulls = verifier.verify(sign(HEADER, "{\"auth_time\":null,\"azp\":null}"));
        assertTrue(explicitNulls.containsKey("auth_time"));
        assertNull(explicitNulls.get("auth_time"));
        assertTrue(explicitNulls.containsKey("azp"));
        assertFalse(explicitNulls.containsKey("client_id"));
    }

    @Test void rejectsNoncanonicalWrongAlgorithmAndUndersizedSpkiSafely() throws GeneralSecurityException {
        var encoder = Base64.getEncoder();
        var der = pinned.getPublic().getEncoded();
        var spki = encoder.encodeToString(der);
        var ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        var smallRsa = KeyPairGenerator.getInstance("RSA");
        smallRsa.initialize(1024);
        for (String invalid : Arrays.asList(null, "", spki + "\n", spki + "=", "-___", "A".repeat(1400),
                encoder.encodeToString(Arrays.copyOf(der, der.length + 1)),
                encoder.encodeToString(pinned.getPrivate().getEncoded()),
                encoder.encodeToString(ec.generateKeyPair().getPublic().getEncoded()),
                encoder.encodeToString(smallRsa.generateKeyPair().getPublic().getEncoded()))) {
            rejectConfiguration(() -> Pm01SignedAccessToken.fromSpki(invalid, KID));
        }
        for (String invalidKid : Arrays.asList(null, "", "contains whitespace", "bad/kid", "\n", "a".repeat(129))) {
            rejectConfiguration(() -> Pm01SignedAccessToken.fromSpki(spki, invalidKid));
            rejectConfiguration(() -> new Pm01SignedAccessToken((RSAPublicKey) pinned.getPublic(), invalidKid));
        }
        rejectConfiguration(() -> new Pm01SignedAccessToken(null, KID));
    }

    private static void reject(String token) {
        var failure = assertThrows(Failure.class, () -> verifier.verify(token));
        assertEquals(AUTH_REQUIRED, failure.code());
        assertEquals(AUTH_REQUIRED.name(), failure.getMessage());
        assertNull(failure.getCause());
    }

    private static void rejectConfiguration(Runnable configure) {
        var failure = assertThrows(IllegalArgumentException.class, configure::run);
        assertEquals("Invalid PM-01 signed access token configuration", failure.getMessage());
        assertNull(failure.getCause());
    }

    private static String withHeader(String extension) {
        return HEADER.substring(0, HEADER.length() - 1) + extension + "}";
    }

    private static String sign(String header, String payload) throws GeneralSecurityException {
        return sign(header, payload.getBytes(StandardCharsets.UTF_8), pinned);
    }

    private static String sign(String header, byte[] payload, KeyPair signer) throws GeneralSecurityException {
        var input = encoded(header.getBytes(StandardCharsets.UTF_8)) + "." + encoded(payload);
        var signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(signer.getPrivate());
        signature.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + encoded(signature.sign());
    }

    private static String encoded(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }
}
