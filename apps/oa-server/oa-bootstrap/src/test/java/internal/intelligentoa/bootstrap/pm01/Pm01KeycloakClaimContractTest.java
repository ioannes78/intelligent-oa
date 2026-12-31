package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** Synthetic response contract, not a live Keycloak session or configuration import. */
final class Pm01KeycloakClaimContractTest {
    private static final String ISSUER = "https://identity.example.invalid/realms/pm01-synthetic";
    private static final String API = "oa-pm01-api";
    private static final String HUMAN = "oa-pm01-human";
    private static final String INTROSPECTION = "oa-pm01-introspect";
    private static final String BEARER = "synthetic.claim.contract";
    private static final String AUDIENCES = "[\"" + API + "\",\"" + INTROSPECTION + "\"]";

    @Test void acceptsAResourceAudienceAlongsideTheIntrospectionRecipient() {
        var json = active(AUDIENCES, HUMAN, HUMAN, "Bearer", Instant.now().plusSeconds(300));
        var result = from(json).authenticate(BEARER);
        assertEquals(new VerifiedHuman(ISSUER, "synthetic-person"), result.human());
    }

    @Test void introspectionRecipientIsNotAReplacementForTheOaApiAudience() {
        bad(AUTH_REQUIRED, from(active("[\"" + INTROSPECTION + "\"]", HUMAN, HUMAN,
                "Bearer", Instant.now().plusSeconds(300))));
    }

    @Test void separateClientsAndBearerKindAreRequired() {
        var future = Instant.now().plusSeconds(300);
        bad(AUTH_REQUIRED, from(active(AUDIENCES, INTROSPECTION, INTROSPECTION, "Bearer", future)));
        bad(AUTH_REQUIRED, from(active(AUDIENCES, HUMAN, INTROSPECTION, "Bearer", future)));
        bad(AUTH_REQUIRED, from(active(AUDIENCES, HUMAN, HUMAN, "ID", future)));
        bad(AUTH_REQUIRED, from(active(AUDIENCES, HUMAN, HUMAN, "Refresh", future)));
    }

    @Test void providerInactiveAfterSuccessIsNotCachedOrMaskedByAnExistingSession() {
        var json = new AtomicReference<>(active(AUDIENCES, HUMAN, HUMAN, "Bearer", Instant.now().plusSeconds(300)));
        var requests = new AtomicInteger();
        var auth = new Pm01Authentication(token -> {
            assertEquals(BEARER, token);
            requests.incrementAndGet();
            return FixedIssuerIntrospector.decode(json.get().getBytes(StandardCharsets.UTF_8));
        }, ISSUER, API, HUMAN);
        auth.authenticate(BEARER);
        json.set("{\"active\":false}");
        bad(AUTH_REQUIRED, auth);
        assertEquals(2, requests.get());
    }

    @Test void expiredOrMalformedProviderEvidenceCannotEstablishASession() {
        bad(AUTH_REQUIRED, from(active(AUDIENCES, HUMAN, HUMAN, "Bearer", Instant.now().minusSeconds(300))));
        var json = active(AUDIENCES, HUMAN, HUMAN, "Bearer", Instant.now().plusSeconds(300));
        bad(DEPENDENCY_UNAVAILABLE, from(json.replaceFirst("\"active\":true", "\"active\":false,\"active\":true")));
        bad(DEPENDENCY_UNAVAILABLE, from(json + "{}"));
    }

    private static Pm01Authentication from(String json) {
        return new Pm01Authentication(token -> FixedIssuerIntrospector.decode(json.getBytes(StandardCharsets.UTF_8)),
                ISSUER, API, HUMAN);
    }

    private static void bad(ErrorCode expected, Pm01Authentication auth) {
        var failure = assertThrows(Failure.class, () -> auth.authenticate(BEARER));
        assertEquals(expected, failure.code());
        assertEquals(expected.name(), failure.getMessage());
        assertNull(failure.getCause());
    }

    private static String active(String audiences, String azp, String client, String kind, Instant expiry) {
        return """
                {"active":true,"typ":"%s","exp":%d,"iss":"%s","sub":"synthetic-person","sid":"synthetic-sid",
                 "aud":%s,"azp":"%s","client_id":"%s"}
                """.formatted(kind, expiry.getEpochSecond(), ISSUER, audiences, azp, client);
    }
}
