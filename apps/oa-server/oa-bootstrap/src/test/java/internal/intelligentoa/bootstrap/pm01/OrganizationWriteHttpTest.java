package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static internal.intelligentoa.organization.OrganizationCommands.Action.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.organization.OrganizationCommands.Action;
import internal.intelligentoa.organization.OrganizationCommands.Command;
import internal.intelligentoa.organization.OrganizationCommands.Effect;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

final class OrganizationWriteHttpTest {
    private static final String ISSUER = "https://issuer.example.invalid/realms/synthetic";
    private static final Instant NOW = Instant.parse("2026-05-01T00:00:00Z");
    private static final UUID ID = UUID.fromString("11111111-2222-4333-8444-5555555555ab");
    private static final UUID CREATED = new UUID(0, 7);
    private static final String ORGS = "/api/v1/orgs", PEOPLE = "/api/v1/people";
    private static final String ACCOUNTS = "/api/v1/accounts", APPOINTMENTS = "/api/v1/appointments";
    private static final String KEY = "synthetic-private-key", TOKEN = "synthetic-private-bearer";
    private static final String PERSON = "{\"personNo\":\"SYN-01\",\"name\":\"synthetic-private-name\"}";
    private static final String ACCOUNT = "{\"accountState\":\"DISABLED\",\"expectedRowVersion\":7}";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test void onlyTheTestHarnessRegistersTheSevenFrozenRoutesAndSerializesSafeSuccess() throws Exception {
        var scanner = new ClassPathScanningCandidateComponentProvider(true);
        assertFalse(scanner.findCandidateComponents("internal.intelligentoa.bootstrap").stream()
                .anyMatch(bean -> OrganizationWriteHttp.class.getName().equals(bean.getBeanClassName())));
        var f = new Fixture();
        var mvc = MockMvcBuilders.standaloneSetup(new Harness(f.http)).build();
        String org = "{\"kind\":\"COMPANY\",\"code\":\"ORG\",\"name\":\"synthetic-private-name\"}";
        String update = org.substring(0, org.length() - 1) + ",\"parentId\":null,\"expectedRowVersion\":7}";
        String ids = "\":\"" + ID + "\"";
        String appointment = "{\"personId" + ids + ",\"companyId" + ids + ",\"departmentId" + ids + ",\"positionId" + ids
                + ",\"primary\":true,\"validFrom\":\"2026-01-01T00:00:00Z\"}";
        for (var sample : List.of(
                new Sample(HttpMethod.POST, ORGS, org, ORG_CREATE, true),
                new Sample(HttpMethod.PATCH, ORGS + "/" + ID, update, ORG_UPDATE, false),
                new Sample(HttpMethod.POST, ORGS + "/" + ID + "/deactivate", "{\"kind\":\"COMPANY\",\"expectedRowVersion\":7}", ORG_DEACTIVATE, false),
                new Sample(HttpMethod.POST, PEOPLE, PERSON, PERSON_CREATE, true),
                new Sample(HttpMethod.PATCH, ACCOUNTS + "/" + ID, ACCOUNT, ACCOUNT_UPDATE, false),
                new Sample(HttpMethod.POST, APPOINTMENTS, appointment, APPOINTMENT_CREATE, true),
                new Sample(HttpMethod.POST, APPOINTMENTS + "/" + ID + "/end", "{\"endAt\":\"2026-02-01T00:00:00Z\",\"expectedRowVersion\":7}", APPOINTMENT_END, false))) {
            var response = mvc.perform(request(sample.method(), sample.path()).contentType(MediaType.APPLICATION_JSON)
                    .content(sample.body().getBytes(StandardCharsets.UTF_8)).header(HttpHeaders.AUTHORIZATION, "Bearer " + TOKEN)
                    .header("Idempotency-Key", KEY).header("X-Request-Id", "synthetic-r1")
                    .header("X-Trace-Id", "synthetic-private-trace").header("X-Role", "synthetic-admin"))
                    .andReturn().getResponse();
            assertEquals(sample.create() ? 201 : 200, response.getStatus(), sample.path());
            assertEquals("no-store", response.getHeader(HttpHeaders.CACHE_CONTROL));
            assertEquals("application/json", response.getContentType());
            assertNull(response.getHeader(HttpHeaders.LOCATION));
            assertNull(response.getHeader(HttpHeaders.ETAG));
            var json = JSON.readTree(response.getContentAsByteArray());
            assertSafeEnvelope(json, "synthetic-r1");
            assertExactEffect(json.get("data"), sample.create() ? CREATED : ID, sample.create() ? 0 : 8);
            assertFalse(json.has("error"));
            assertEquals(sample.action(), f.command.action());
            assertEquals(sample.create() ? null : ID, f.command.target());
            assertEquals(KEY, f.key);
            assertEquals(json.get("traceId").stringValue(), f.ids.traceId());
            assertEquals(json.get("requestId").stringValue(), f.ids.requestId());
            assertEquals(ISSUER, f.who.human().issuer());
            assertEquals("synthetic-private-subject", f.who.human().subject());
        }
        assertEquals(7, f.introspections);
        assertEquals(7, f.calls);
    }

    @Test void bindsActorOnlyToPm01HumanAndNeverUsesHeadersOrServletPrincipal() {
        var f = new Fixture();
        for (var value : List.of("Basic " + TOKEN, "Bearer ", "Bearer " + TOKEN + ", Bearer " + TOKEN,
                "Bearer " + "a".repeat(16_385), " Bearer " + TOKEN)) {
            var r = person(); r.removeHeader(HttpHeaders.AUTHORIZATION); r.addHeader(HttpHeaders.AUTHORIZATION, value);
            assertRejected(f.http.createPerson(r), AUTH_REQUIRED);
        }
        var duplicate = person(); duplicate.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + TOKEN);
        assertRejected(f.http.createPerson(duplicate), AUTH_REQUIRED);
        var spoofed = person(); spoofed.removeHeader(HttpHeaders.AUTHORIZATION);
        spoofed.addHeader(HttpHeaders.COOKIE, "session=synthetic-private-cookie");
        spoofed.addHeader("X-Forwarded-User", "synthetic-private-actor");
        spoofed.addHeader("X-Tenant-Id", ID);
        spoofed.setUserPrincipal(() -> "synthetic-private-principal");
        spoofed.setContent("not-json".getBytes(StandardCharsets.UTF_8));
        assertRejected(f.http.createPerson(spoofed), AUTH_REQUIRED);
        assertEquals(0, f.introspections);
        for (var token : List.of("other-client", "other-issuer", "inactive", "expired", "unknown")) {
            assertRejected(f.http.createPerson(person(token)), AUTH_REQUIRED);
        }
        assertRejected(f.http.createPerson(person("provider-down")), DEPENDENCY_UNAVAILABLE);
        assertEquals(0, f.calls);
        var authenticated = person(); authenticated.addHeader("X-Forwarded-User", "synthetic-private-actor");
        authenticated.addHeader("X-Selected-Appointment", ID);
        authenticated.setUserPrincipal(() -> "synthetic-private-principal");
        var first = f.http.createPerson(authenticated);
        assertEquals(201, first.getStatusCode().value());
        var who = f.who;
        assertEquals("synthetic-private-subject", who.human().subject());
        var sameHuman = person(); sameHuman.removeHeader(HttpHeaders.AUTHORIZATION);
        sameHuman.addHeader(HttpHeaders.AUTHORIZATION, "bEaReR " + TOKEN);
        f.http.createPerson(sameHuman);
        assertEquals(who, f.who);
        assertNotEquals(ID, f.who.key());
        assertEquals(8, f.introspections);
        assertEquals(2, f.calls);
    }

    @Test void onlyExactVerbPathAndCanonicalUuidShapeCanReachThePort() {
        var f = new Fixture();
        for (var method : List.of("GET", "POST", "patch", "DELETE")) {
            assertRejected(f.http.updateAccount(mock(method, ACCOUNTS + "/" + ID, ACCOUNT, TOKEN)), INVALID_REQUEST);
        }
        for (var path : List.of(ACCOUNTS, ORGS + "/" + ID, ACCOUNTS + "/" + ID + "/", ACCOUNTS + "//" + ID,
                ACCOUNTS + "/" + ID + ";ignored", "/api/v1/%61ccounts/" + ID, ACCOUNTS + "/" + new UUID(0, 0),
                ACCOUNTS + "/" + "1".repeat(36), ACCOUNTS + "/" + ID + "?tenant=x")) {
            assertRejected(f.http.updateAccount(mock("PATCH", path, ACCOUNT, TOKEN)), INVALID_REQUEST);
        }
        assertRejected(f.http.deactivateOrganization(mock("POST", ORGS + "/" + ID + "/end", ACCOUNT, TOKEN)), INVALID_REQUEST);
        assertRejected(f.http.endAppointment(mock("POST", APPOINTMENTS + "/" + ID + "/END", ACCOUNT, TOKEN)), INVALID_REQUEST);
        assertRejected(f.http.createPerson(mock("POST", PEOPLE + "/", PERSON, TOKEN)), INVALID_REQUEST);
        assertEquals(0, f.calls);
        var withContext = mock("PATCH", "/oa" + ACCOUNTS + "/" + ID.toString().toUpperCase(java.util.Locale.ROOT), ACCOUNT, TOKEN);
        withContext.setContextPath("/oa");
        assertEquals(200, f.http.updateAccount(withContext).getStatusCode().value());
        assertEquals(ID, f.command.target());
        assertEquals(1, f.calls);
    }

    @Test void transportAndBodyFailuresHaveSafeCorrelationAndNeverReachCommandPort() {
        var f = new Fixture();
        for (var body : List.of(PERSON + " {}", "{\"personNo\":\"SYN-01\",\"name\":\"one\",\"name\":\"two\"}",
                PERSON.substring(0, PERSON.length() - 1) + ",\"tenantId\":\"" + ID + "\"}",
                PERSON.substring(0, PERSON.length() - 1) + ",\"actorId\":\"" + ID + "\"}", "[\"synthetic-private-body\"]")) {
            var response = f.http.createPerson(mock("POST", PEOPLE, body, TOKEN));
            assertRejected(response, INVALID_REQUEST);
            assertEquals("synthetic-r1", JSON.valueToTree(response.getBody()).get("requestId").stringValue());
        }
        var query = person(); query.setQueryString("");
        assertRejected(f.http.createPerson(query), INVALID_REQUEST);
        var noKey = person(); noKey.removeHeader("Idempotency-Key");
        assertRejected(f.http.createPerson(noKey), INVALID_REQUEST);
        var duplicate = person(); duplicate.addHeader("X-Request-Id", "synthetic-private-request");
        var rejection = f.http.createPerson(duplicate);
        assertRejected(rejection, INVALID_REQUEST);
        assertDoesNotThrow(() -> UUID.fromString(JSON.valueToTree(rejection.getBody()).get("requestId").stringValue()));
        var oddId = person(); oddId.removeHeader("X-Request-Id"); oddId.addHeader("X-Request-Id", "synthetic-private request");
        oddId.setContent("[]".getBytes(StandardCharsets.UTF_8));
        var replaced = f.http.createPerson(oddId);
        assertRejected(replaced, INVALID_REQUEST);
        assertDoesNotThrow(() -> UUID.fromString(JSON.valueToTree(replaced.getBody()).get("requestId").stringValue()));
        assertEquals(0, f.calls);
    }

    @Test void writePolicyFailuresAreOnlyDeclaredCodesAndNeverLeakExistenceOrCauses() {
        var f = new Fixture();
        for (var code : ErrorCode.values()) {
            f.failure = new Failure(code);
            f.failure.initCause(new IllegalStateException("synthetic-private-cause"));
            var response = f.http.createPerson(person());
            assertRejected(response, switch (code) {
                case RESOURCE_NOT_FOUND -> ACCESS_DENIED;
                case SOD_VIOLATION, RATE_LIMITED -> DEPENDENCY_UNAVAILABLE;
                default -> code;
            });
            var wire = JSON.valueToTree(response.getBody());
            assertEquals(f.ids.traceId(), wire.get("traceId").stringValue());
            assertEquals(f.ids.requestId(), wire.get("requestId").stringValue());
        }
        f.failure = new IllegalStateException("synthetic-private-db-detail");
        assertRejected(f.http.createPerson(person()), DEPENDENCY_UNAVAILABLE);
        assertEquals(ErrorCode.values().length + 1, f.calls);
    }

    @Test void malformedEffectsCannotLeakIdsOrProduceSuccessAndMaxOutputVersionIsExact() {
        var f = new Fixture();
        f.effect = command -> null;
        assertRejected(f.http.createPerson(person()), DEPENDENCY_UNAVAILABLE);
        for (var effect : List.of(new Effect(new UUID(0, 0), 0), new Effect(CREATED, 1))) {
            f.effect = command -> effect;
            assertRejected(f.http.createPerson(person()), DEPENDENCY_UNAVAILABLE);
        }
        for (var effect : List.of(new Effect(CREATED, 8), new Effect(ID, 0), new Effect(ID, 9))) {
            f.effect = command -> effect;
            var response = f.http.updateAccount(mock("PATCH", ACCOUNTS + "/" + ID, ACCOUNT, TOKEN));
            assertRejected(response, DEPENDENCY_UNAVAILABLE);
            assertFalse(response.getBody().toString().contains(effect.resource().toString()));
        }
        String max = "{\"accountState\":\"ACTIVE\",\"expectedRowVersion\":9007199254740990}";
        f.effect = OrganizationWriteHttpTest::matchingEffect;
        var response = f.http.updateAccount(mock("PATCH", ACCOUNTS + "/" + ID, max, TOKEN));
        assertEquals(200, response.getStatusCode().value());
        assertExactEffect(JSON.valueToTree(response.getBody()).get("data"), ID, 9_007_199_254_740_991L);
        var exhausted = max.replace("9007199254740990", "9007199254740991");
        assertRejected(f.http.updateAccount(mock("PATCH", ACCOUNTS + "/" + ID, exhausted, TOKEN)), VERSION_CONFLICT);
        var excess = max.replace("9007199254740990", "9007199254740992");
        assertRejected(f.http.updateAccount(mock("PATCH", ACCOUNTS + "/" + ID, excess, TOKEN)), INVALID_REQUEST);
        assertEquals(7, f.calls);
    }

    @Test void repeatRequestsGoBackThroughAuthenticationAndPortWithoutASpecialReplayProjection() {
        var f = new Fixture();
        var first = f.http.createPerson(person());
        // Simulate the port returning the original authorized effect, not an HTTP replay decision.
        var repeat = f.http.createPerson(person());
        assertEquals(201, first.getStatusCode().value());
        assertEquals(first.getStatusCode(), repeat.getStatusCode());
        var firstJson = JSON.valueToTree(first.getBody());
        var repeatJson = JSON.valueToTree(repeat.getBody());
        assertSafeEnvelope(repeatJson, "synthetic-r1");
        assertEquals(firstJson.get("data"), repeatJson.get("data"));
        assertNotEquals(firstJson.get("traceId"), repeatJson.get("traceId"));
        assertEquals(2, f.calls);
        assertEquals(2, f.introspections);
        f.failure = new Failure(ACCESS_DENIED);
        assertRejected(f.http.createPerson(person()), ACCESS_DENIED);
        assertEquals(3, f.calls);
        assertEquals(3, f.introspections);
    }

    private static void assertSafeEnvelope(JsonNode json, String requestId) {
        assertEquals(3, json.size());
        var returned = json.get("requestId").stringValue();
        assertNotNull(returned);
        if (requestId != null) assertEquals(requestId, returned);
        assertDoesNotThrow(() -> UUID.fromString(json.get("traceId").stringValue()));
        assertFalse(json.toString().contains("synthetic-private"));
    }

    private static void assertExactEffect(JsonNode data, UUID result, long version) {
        assertEquals(2, data.size());
        assertEquals(result.toString(), data.get("resourceId").stringValue());
        assertTrue(data.get("rowVersion").isIntegralNumber());
        assertEquals(version, data.get("rowVersion").longValue());
    }

    private static void assertRejected(ResponseEntity<?> response, ErrorCode code) {
        assertEquals(code.status(), response.getStatusCode().value());
        assertEquals(MediaType.APPLICATION_JSON, response.getHeaders().getContentType());
        assertEquals("no-store", response.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL));
        assertEquals(code == AUTH_REQUIRED ? "Bearer" : null, response.getHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE));
        var json = JSON.valueToTree(response.getBody());
        assertSafeEnvelope(json, null);
        assertFalse(json.has("data"));
        var error = json.get("error");
        assertEquals(3, error.size());
        assertEquals(code.name(), error.get("code").stringValue());
        assertFalse(error.get("safeMessage").stringValue().isBlank());
        assertEquals(code == DEPENDENCY_UNAVAILABLE || code == AUDIT_UNAVAILABLE, error.get("retryable").booleanValue());
    }

    private static MockHttpServletRequest person() { return person(TOKEN); }
    private static MockHttpServletRequest person(String token) { return mock("POST", PEOPLE, PERSON, token); }

    private static MockHttpServletRequest mock(String method, String path, String body, String token) {
        var request = new MockHttpServletRequest(method, path);
        request.setContentType("application/json");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        request.addHeader("Idempotency-Key", KEY);
        request.addHeader("X-Request-Id", "synthetic-r1");
        request.addHeader("X-Trace-Id", "synthetic-private-trace");
        return request;
    }

    private static Effect matchingEffect(Command command) {
        return new Effect(command.target() == null ? CREATED : command.target(), command.version() == null ? 0 : command.version() + 1);
    }

    private record Sample(HttpMethod method, String path, String body, Action action, boolean create) {}

    @RestController
    private record Harness(OrganizationWriteHttp http) {
        @PostMapping(ORGS) public ResponseEntity<?> createOrg(HttpServletRequest request) { return http.createOrganization(request); }
        @PatchMapping(ORGS + "/{id}") public ResponseEntity<?> updateOrg(HttpServletRequest request) { return http.updateOrganization(request); }
        @PostMapping(ORGS + "/{id}/deactivate") public ResponseEntity<?> deactivate(HttpServletRequest request) { return http.deactivateOrganization(request); }
        @PostMapping(PEOPLE) public ResponseEntity<?> createPerson(HttpServletRequest request) { return http.createPerson(request); }
        @PatchMapping(ACCOUNTS + "/{id}") public ResponseEntity<?> updateAccount(HttpServletRequest request) { return http.updateAccount(request); }
        @PostMapping(APPOINTMENTS) public ResponseEntity<?> createAppointment(HttpServletRequest request) { return http.createAppointment(request); }
        @PostMapping(APPOINTMENTS + "/{id}/end") public ResponseEntity<?> endAppointment(HttpServletRequest request) { return http.endAppointment(request); }
    }

    private static final class Fixture implements OrganizationWriteHttp.Operations {
        int calls, introspections;
        AuthenticatedSession who;
        Command command;
        String key;
        RequestIds ids;
        RuntimeException failure;
        Function<Command, Effect> effect = OrganizationWriteHttpTest::matchingEffect;
        final OrganizationWriteHttp http = new OrganizationWriteHttp(new Pm01Authentication(token -> {
            introspections++;
            if (token.equals("provider-down")) throw new OAuth2IntrospectionException("synthetic-private-provider");
            if (token.equals("unknown")) throw new BadOpaqueTokenException("synthetic-private-token");
            return new DefaultOAuth2AuthenticatedPrincipal("synthetic", Map.of("active", !token.equals("inactive"),
                    "iss", token.equals("other-issuer") ? "https://other.example.invalid" : ISSUER,
                    "sub", "synthetic-private-subject", "sid", "synthetic-private-session",
                    "azp", token.equals("other-client") ? "oa-service" : "oa-web", "aud", List.of("oa-api"),
                    "exp", token.equals("expired") ? NOW : NOW.plusSeconds(60), "tenantId", ID, "appointmentId", ID), List.of());
        }, ISSUER, "oa-api", "oa-web", Optional.empty(), Clock.fixed(NOW, ZoneOffset.UTC)), this);

        @Override public Effect execute(AuthenticatedSession who, Command command, String key, RequestIds ids) {
            calls++; this.who = who; this.command = command; this.key = key; this.ids = ids;
            if (failure != null) throw failure;
            return effect.apply(command);
        }
    }
}
