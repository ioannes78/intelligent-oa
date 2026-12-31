package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import internal.intelligentoa.authorization.GrantReviewWorkflow.Action;
import internal.intelligentoa.bootstrap.pm01.GrantWriteHttp.DecisionInput;
import internal.intelligentoa.bootstrap.pm01.GrantWriteHttp.DraftInput;
import internal.intelligentoa.bootstrap.pm01.GrantWriteHttp.Effect;
import internal.intelligentoa.bootstrap.pm01.GrantWriteHttp.ExecutionInput;
import internal.intelligentoa.bootstrap.pm01.GrantWriteHttp.GrantState;
import internal.intelligentoa.bootstrap.pm01.GrantWriteHttp.Operations;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class GrantWriteHttpTest {
    private static final UUID REQUEST = UUID.fromString("11111111-bbbb-4000-8000-000000000001");
    private static final UUID GRANT = new UUID(0, 42), APPROVAL = new UUID(0, 43), RESULT = new UUID(0, 44), ZERO = new UUID(0, 0);
    private static final String ROLE = "/api/v1/roles/drafts", POLICY = "/api/v1/policies/drafts";
    private static final String APPROVE = "/api/v1/grant-requests/" + REQUEST + "/approve";
    private static final String REJECT = "/api/v1/grant-requests/" + REQUEST + "/reject";
    private static final String ACTIVATE = "/api/v1/grants/" + GRANT + "/activate", REVOKE = "/api/v1/grants/" + GRANT + "/revoke";
    private static final String KEY = "synthetic-key", PRIVATE = "synthetic-private-rationale";
    private static final String ISSUER = "https://issuer.example.invalid/realms/synthetic";
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final String DRAFT = """
            {"code":"OPS_DRAFT","actions":["person.create","org.update"],"scope":"COMPANY",
             "conditions":{"purpose":"ops:review","validFrom":"2026-01-01T01:00:00.123456+01:00","validTo":"2026-01-02T00:00:00Z"}}
            """;
    private static final String APPROVE_BODY = "{\"expectedRowVersion\":0}";
    private static final String REJECT_BODY = "{\"expectedRowVersion\":0,\"reason\":\"" + PRIVATE + "\"}";
    private static final String ACTIVATE_BODY = "{\"approvalRef\":\"" + APPROVAL + "\",\"reason\":\"" + PRIVATE + "\"}";
    private static final String REVOKE_BODY = ACTIVATE_BODY.replace("}", ",\"expectedRowVersion\":0}");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test void standaloneRoleDraftSerializesOnlyAnAuthorizedDraftReference() throws Exception {
        var scan = new ClassPathScanningCandidateComponentProvider(true);
        assertFalse(scan.findCandidateComponents("internal.intelligentoa.bootstrap.pm01").stream()
                .anyMatch(b -> GrantWriteHttp.class.getName().equals(b.getBeanClassName())));
        var f = new Fake();
        var mvc = MockMvcBuilders.standaloneSetup(new Harness(f.http)).build();
        var result = mvc.perform(post(ROLE).secure(true).contentType("application/json;charset=UTF-8").content(DRAFT)
                .header("Authorization", "Bearer synthetic-active").header("Idempotency-Key", KEY)
                .header("X-Request-Id", "synthetic-request").header("X-Trace-Id", "not-trusted")
                .header("X-Company-Id", "not-trusted").header("X-Forwarded-User", "not-trusted")).andReturn().getResponse();
        assertEquals(201, result.getStatus());
        assertEquals("no-store", result.getHeader("Cache-Control"));
        assertNull(result.getHeader("Location"));
        var data = envelope(JSON.readTree(result.getContentAsByteArray()), f);
        assertEquals(Set.of("draftId"), keys(data));
        assertEquals(RESULT.toString(), data.get("draftId").stringValue());
        assertEquals("synthetic-request", f.ids.requestId());
        assertEquals(KEY, f.key);
        assertEquals(1, f.calls);
        assertEquals(new DraftInput("OPS_DRAFT", List.of("person.create", "org.update"), "ops:review",
                NOW.plusNanos(123_456_000), NOW.plusSeconds(86_400)), f.draft);
        assertEquals(ISSUER, f.who.human().issuer());
        assertEquals("synthetic-human", f.who.human().subject());
        assertNotNull(f.who.key());
    }

    @Test void policyDraftShapeIsCheckedButNoSubtypeOrWriterIsChosen() {
        var f = new Fake();
        reject(f.http.handle(request(POLICY, DRAFT)), DEPENDENCY_UNAVAILABLE);
        var withKind = DRAFT.replace("\"code\":", "\"kind\":\"DENY_POLICY\",\"code\":");
        reject(f.http.handle(request(POLICY, withKind)), INVALID_REQUEST);
        var withVersion = request(POLICY, DRAFT); withVersion.addHeader("If-Match", "\"0\"");
        reject(f.http.handle(withVersion), INVALID_REQUEST);
        var anonymous = request(POLICY, DRAFT); anonymous.removeHeader("Authorization");
        reject(f.http.handle(anonymous), AUTH_REQUIRED);
        assertEquals(0, f.calls);
    }

    @Test void decisionRoutesAndHeaderOrBodyPreconditionMapToOneTypedLookup() {
        var f = new Fake();
        var headerOnly = request(APPROVE.replace(REQUEST.toString(), REQUEST.toString().toUpperCase(java.util.Locale.ROOT)), "{}");
        headerOnly.addHeader("If-Match", "\"0\"");
        decision(f.http.handle(headerOnly), f, new DecisionInput(Action.APPROVE, REQUEST, 0, null));
        var firstTrace = f.ids.traceId();
        decision(f.http.handle(request(APPROVE, APPROVE_BODY)), f, new DecisionInput(Action.APPROVE, REQUEST, 0, null));
        assertNotEquals(firstTrace, f.ids.traceId());
        var reject = request(REJECT, REJECT_BODY); reject.addHeader("If-Match", "\"0\"");
        decision(f.http.handle(reject), f, new DecisionInput(Action.REJECT, REQUEST, 0, PRIVATE));
        assertFalse(f.decision.toString().contains(PRIVATE));
        decision(f.http.handle(request(APPROVE, REJECT_BODY)), f, new DecisionInput(Action.APPROVE, REQUEST, 0, PRIVATE));
        assertEquals(4, f.calls);
    }

    @Test void executionSeparatesGrantLookupApprovalLookupAndTextAndNeverProjectsOtherData() {
        var f = new Fake();
        var response = f.http.handle(request(ACTIVATE, ACTIVATE_BODY));
        effect(response, f, "ACTIVE", 0);
        assertEquals(new ExecutionInput(Action.ACTIVATE, GRANT, APPROVAL, null, PRIVATE), f.execution);
        assertFalse(f.execution.toString().contains(PRIVATE));
        f.effect = new Effect(GRANT, 1, GrantState.REVOKED);
        response = f.http.handle(request(REVOKE, REVOKE_BODY));
        effect(response, f, "REVOKED", 1);
        assertEquals(new ExecutionInput(Action.REVOKE, GRANT, APPROVAL, 0L, PRIVATE), f.execution);
        var withHeader = request(REVOKE, ACTIVATE_BODY); withHeader.addHeader("If-Match", "\"0\"");
        effect(f.http.handle(withHeader), f, "REVOKED", 1);
        assertEquals(new ExecutionInput(Action.REVOKE, GRANT, APPROVAL, 0L, PRIVATE), f.execution);
        assertEquals(3, f.calls);
    }

    @Test void exactPostPathsRejectAliasesQueriesAndDirectInsecureTransport() {
        var f = new Fake();
        for (var path : List.of(ROLE + "/", ROLE + ";suffix", "/API" + ROLE.substring(4), "//" + ROLE.substring(1),
                "/api/v1/roles/%64rafts", APPROVE.replace(REQUEST.toString(), ZERO.toString()),
                APPROVE.replace(REQUEST.toString(), "1-2-3-4-5"), APPROVE.replace("/approve", "/approve/"),
                APPROVE.replace("/approve", "//approve"), APPROVE.replace("/grant-requests/", "/grants/"),
                ACTIVATE.replace("/grants/", "/grant-requests/"), ACTIVATE + "?trail=1")) {
            reject(f.http.handle(request(path, DRAFT)), INVALID_REQUEST);
        }
        var wrongMethod = request(ROLE, DRAFT); wrongMethod.setMethod("GET");
        reject(f.http.handle(wrongMethod), INVALID_REQUEST);
        var emptyQuery = request(ROLE, DRAFT); emptyQuery.setQueryString("");
        reject(f.http.handle(emptyQuery), INVALID_REQUEST);
        var query = request(ROLE, DRAFT); query.setQueryString("ignored=1");
        reject(f.http.handle(query), INVALID_REQUEST);
        var insecure = request(ROLE, DRAFT); insecure.setSecure(false); insecure.addHeader("X-Forwarded-Proto", "https");
        reject(f.http.handle(insecure), INVALID_REQUEST);
        assertEquals(0, f.calls);
        var context = request("/oa" + ROLE, DRAFT); context.setContextPath("/oa");
        assertEquals(201, f.http.handle(context).getStatusCode().value());
    }

    @Test void verifiedHumanIsRequiredAndTransportIgnoresClientIdentity() {
        var f = new Fake();
        var missing = request(ROLE, DRAFT); missing.removeHeader("Authorization");
        missing.addHeader("Cookie", PRIVATE); missing.addHeader("X-Forwarded-User", PRIVATE);
        reject(f.http.handle(missing), AUTH_REQUIRED);
        var duplicate = request(ROLE, DRAFT); duplicate.addHeader("Authorization", "Bearer synthetic-active");
        reject(f.http.handle(duplicate), AUTH_REQUIRED);
        for (var value : List.of("Basic synthetic-active", "Bearer synthetic-active, Bearer synthetic-active",
                "Bearer synthetic-service", "Bearer synthetic-expired", "Bearer synthetic-inactive", "Bearer unknown", "Bearer " + "a".repeat(16_385))) {
            var request = request(ROLE, DRAFT); request.removeHeader("Authorization"); request.addHeader("Authorization", value);
            reject(f.http.handle(request), AUTH_REQUIRED);
        }
        var badProvider = request(ROLE, DRAFT); badProvider.removeHeader("Authorization");
        badProvider.addHeader("Authorization", "Bearer synthetic-provider-error");
        reject(f.http.handle(badProvider), DEPENDENCY_UNAVAILABLE);
        assertEquals(0, f.calls);
    }

    @Test void strictUtf8BoundAndFramingRejectMalformedRequestsBeforeAnyPortCall() {
        var f = new Fake();
        for (var input : List.of("", " ", "null", "[]", DRAFT + "{}", DRAFT + " trailing", DRAFT + " ".repeat(4096),
                DRAFT.replace("\"code\":", "\"code\":\"SYNTHETIC\",\"code\":"),
                DRAFT.replace("\"purpose\":", "\"purpose\":\"synthetic\",\"purpose\":"))) {
            reject(f.http.handle(request(ROLE, input)), INVALID_REQUEST);
        }
        var bytes = request(ROLE, DRAFT); bytes.setContent(new byte[]{(byte) 0xc3, 0x28});
        reject(f.http.handle(bytes), INVALID_REQUEST);
        for (var header : List.of("Content-Encoding", "Transfer-Encoding", "Content-Length", "Content-Type", "Idempotency-Key", "X-Request-Id")) {
            var framed = request(ROLE, DRAFT); framed.addHeader(header, "1");
            reject(f.http.handle(framed), INVALID_REQUEST);
        }
        var twoIds = request(ROLE, DRAFT); twoIds.addHeader("X-Request-Id", "duplicate");
        assertDoesNotThrow(() -> UUID.fromString(reject(f.http.handle(twoIds), INVALID_REQUEST).get("requestId").stringValue()));
        var missingKey = request(ROLE, DRAFT); missingKey.removeHeader("Idempotency-Key");
        reject(f.http.handle(missingKey), INVALID_REQUEST);
        var badType = request(ROLE, DRAFT); badType.setContentType("application/json;charset=UTF-16");
        reject(f.http.handle(badType), INVALID_REQUEST);
        assertEquals(0, f.calls);
        var atLimit = request(ROLE, DRAFT + " ".repeat(4096 - DRAFT.getBytes(UTF_8).length));
        assertEquals(201, f.http.handle(atLimit).getStatusCode().value());
        assertEquals(1, f.calls);
    }

    @Test void rejectsUnexpectedAuthorityAndBusinessFieldsAndMalformedProposalOrReason() {
        var f = new Fake();
        for (var input : List.of(DRAFT.replace("\"code\":", "\"tenantId\":\"synthetic\",\"code\":"),
                DRAFT.replace("\"purpose\":", "\"delegation\":\"synthetic\",\"purpose\":"),
                DRAFT.replace("\"COMPANY\"", "\"GROUP\""), DRAFT.replace("\"OPS_DRAFT\"", "\"not allowed\""),
                DRAFT.replace("\"person.create\",\"org.update\"", "\"org.update\",\"org.update\""),
                DRAFT.replace("\"person.create\",\"org.update\"", "\"grant.activate\""),
                DRAFT.replace("\"person.create\",\"org.update\"", ""), DRAFT.replace("2026-01-02", "2026-02-30"),
                DRAFT.replace(".123456", ".1234567"), DRAFT.replace("00:00:00Z", "00:00:60Z"),
                DRAFT.replace("00:00:00Z", "24:00:00Z"), DRAFT.replace("+01:00", "-00:00"), DRAFT.replace("2026-01-02", "0000-01-02"))) {
            reject(f.http.handle(request(ROLE, input)), INVALID_REQUEST);
        }
        reject(f.http.handle(request(ROLE, DRAFT.replace("2026-01-02", "2025-12-31"))), VALIDATION_FAILED);
        for (var input : List.of(ACTIVATE_BODY.replace("\"approvalRef\":", "\"reasonRef\":\"synthetic\",\"approvalRef\":"),
                ACTIVATE_BODY.replace("\"approvalRef\":", "\"grantId\":\"synthetic\",\"approvalRef\":"),
                ACTIVATE_BODY.replace("\"approvalRef\":", "\"actor\":\"synthetic\",\"approvalRef\":"),
                ACTIVATE_BODY.replace("\"approvalRef\":", "\"traceId\":\"synthetic\",\"approvalRef\":"),
                ACTIVATE_BODY.replace(APPROVAL.toString(), ZERO.toString()),
                ACTIVATE_BODY.replace(PRIVATE, "   "), ACTIVATE_BODY.replace(PRIVATE, "\\t"),
                ACTIVATE_BODY.replace(PRIVATE, "\\" + "uD800"), ACTIVATE_BODY.replace("\"" + PRIVATE + "\"", "null"))) {
            reject(f.http.handle(request(ACTIVATE, input)), INVALID_REQUEST);
        }
        reject(f.http.handle(request(REJECT, APPROVE_BODY)), INVALID_REQUEST);
        reject(f.http.handle(request(APPROVE, "{\"reason\":null,\"expectedRowVersion\":0}")), INVALID_REQUEST);
        assertEquals(0, f.calls);
    }

    @Test void versionSyntaxIsStrictAndWellFormedStaleVersionsReachOnlyTheTrustedBoundary() {
        var f = new Fake();
        for (var path : List.of(APPROVE, REJECT, REVOKE)) {
            var body = path.equals(APPROVE) ? APPROVE_BODY : path.equals(REJECT) ? REJECT_BODY : REVOKE_BODY;
            for (var token : List.of("-1", "9007199254740992", "9223372036854775808", "0.0", "0e0", "null", "\"0\"", "00")) {
                reject(f.http.handle(request(path, body.replace("\"expectedRowVersion\":0", "\"expectedRowVersion\":" + token))), INVALID_REQUEST);
            }
            for (var match : List.of("0", "*", "W/\"0\"", "\"0\", \"1\"", "\"00\"", "\"1\"", "\"9007199254740992\"")) {
                var request = request(path, body); request.addHeader("If-Match", match);
                reject(f.http.handle(request), INVALID_REQUEST);
            }
            var duplicate = request(path, body); duplicate.addHeader("If-Match", "\"0\""); duplicate.addHeader("If-Match", "\"0\"");
            reject(f.http.handle(duplicate), INVALID_REQUEST);
        }
        reject(f.http.handle(request(APPROVE, "{}")), INVALID_REQUEST);
        reject(f.http.handle(request(REVOKE, ACTIVATE_BODY)), INVALID_REQUEST);
        for (var path : List.of(ROLE, ACTIVATE)) {
            var body = path.equals(ROLE) ? DRAFT : ACTIVATE_BODY;
            var withHeader = request(path, body); withHeader.addHeader("If-Match", "\"0\"");
            reject(f.http.handle(withHeader), INVALID_REQUEST);
            reject(f.http.handle(request(path, body.replaceFirst("\\{", "{\"expectedRowVersion\":0,"))), INVALID_REQUEST);
        }
        assertEquals(0, f.calls);
        f.failure = new Failure(VERSION_CONFLICT); // Fixture represents a conflict AFTER authorization, not a route check.
        reject(f.http.handle(request(APPROVE, "{\"expectedRowVersion\":9007199254740991}")), VERSION_CONFLICT);
        assertEquals(9_007_199_254_740_991L, f.decision.expectedReviewSequence());
        f.failure = new Failure(ACCESS_DENIED);
        reject(f.http.handle(request(APPROVE, "{\"expectedRowVersion\":1}")), ACCESS_DENIED);
        assertEquals(1, f.decision.expectedReviewSequence());
        var request = request(REVOKE, ACTIVATE_BODY); request.addHeader("If-Match", "\"1\"");
        reject(f.http.handle(request), ACCESS_DENIED);
        assertEquals(Long.valueOf(1), f.execution.expectedGrantVersion());
        f.failure = new Failure(VERSION_CONFLICT);
        var authorized = request(REVOKE, ACTIVATE_BODY); authorized.addHeader("If-Match", "\"1\"");
        reject(f.http.handle(authorized), VERSION_CONFLICT);
    }

    @Test void hidesMissingResourcesAndInternalFailuresAndRefusesInconsistentEffects() {
        var f = new Fake();
        for (var code : List.of(ACCESS_DENIED, CONTEXT_INVALID, VERSION_CONFLICT, POLICY_CONFLICT,
                SOD_VIOLATION, IDEMPOTENCY_CONFLICT, AUDIT_UNAVAILABLE)) {
            f.failure = new Failure(code);
            reject(f.http.handle(request(ACTIVATE, ACTIVATE_BODY)), code);
        }
        f.failure = new Failure(RESOURCE_NOT_FOUND); reject(f.http.handle(request(ACTIVATE, ACTIVATE_BODY)), ACCESS_DENIED);
        f.failure = new Failure(RATE_LIMITED); reject(f.http.handle(request(ACTIVATE, ACTIVATE_BODY)), DEPENDENCY_UNAVAILABLE);
        f.failure = new SQLException(PRIVATE); reject(f.http.handle(request(ACTIVATE, ACTIVATE_BODY)), DEPENDENCY_UNAVAILABLE);
        f.failure = new IllegalStateException(PRIVATE); reject(f.http.handle(request(ACTIVATE, ACTIVATE_BODY)), DEPENDENCY_UNAVAILABLE);
        f.failure = null;
        f.reference = ZERO; reject(f.http.handle(request(ROLE, DRAFT)), DEPENDENCY_UNAVAILABLE);
        f.reference = null; reject(f.http.handle(request(APPROVE, APPROVE_BODY)), DEPENDENCY_UNAVAILABLE);
        f.effect = null; reject(f.http.handle(request(ACTIVATE, ACTIVATE_BODY)), DEPENDENCY_UNAVAILABLE);
        for (var bad : List.of(new Effect(REQUEST, 0, GrantState.ACTIVE), new Effect(GRANT, 1, GrantState.ACTIVE),
                new Effect(GRANT, 0, GrantState.REVOKED), new Effect(GRANT, 0, null))) {
            f.effect = bad; reject(f.http.handle(request(ACTIVATE, ACTIVATE_BODY)), DEPENDENCY_UNAVAILABLE);
        }
        f.effect = new Effect(GRANT, 1, GrantState.REVOKED);
        reject(f.http.handle(request(REVOKE, REVOKE_BODY.replace("Version\":0", "Version\":1"))), DEPENDENCY_UNAVAILABLE);
    }

    @Test void replayProjectionDoesNotSupplyAuthorityOrRevealAReceiptWhenPortDenies() {
        var f = new Fake();
        var first = f.http.handle(request(ACTIVATE, ACTIVATE_BODY));
        var original = effect(first, f, "ACTIVE", 0);
        var firstTrace = f.ids.traceId();
        var command = f.execution;
        var replay = f.http.handle(request(ACTIVATE, ACTIVATE_BODY));
        assertEquals(original, effect(replay, f, "ACTIVE", 0));
        assertEquals(command, f.execution);
        assertEquals(KEY, f.key);
        assertNotEquals(firstTrace, f.ids.traceId());
        // Current visibility/evidence is a port decision every time, never a cached transport success.
        f.failure = new Failure(ACCESS_DENIED);
        reject(f.http.handle(request(ACTIVATE, ACTIVATE_BODY)), ACCESS_DENIED);
        assertEquals(3, f.calls);
    }

    private static void decision(ResponseEntity<?> response, Fake f, DecisionInput expected) {
        assertEquals(200, response.getStatusCode().value());
        var data = envelope(JSON.valueToTree(response.getBody()), f);
        assertEquals(Set.of("decisionRef"), keys(data));
        assertEquals(RESULT.toString(), data.get("decisionRef").stringValue());
        assertEquals(expected, f.decision);
    }
    private static JsonNode effect(ResponseEntity<?> response, Fake f, String state, long version) {
        assertEquals(200, response.getStatusCode().value());
        var data = envelope(JSON.valueToTree(response.getBody()), f);
        assertEquals(Set.of("grantId", "rowVersion", "grantState"), keys(data));
        assertEquals(GRANT.toString(), data.get("grantId").stringValue());
        assertEquals(state, data.get("grantState").stringValue());
        assertEquals(version, data.get("rowVersion").longValue());
        return data;
    }
    private static JsonNode envelope(JsonNode json, Fake f) {
        assertEquals(Set.of("requestId", "traceId", "data"), keys(json));
        assertEquals(f.ids.requestId(), json.get("requestId").stringValue());
        assertEquals(f.ids.traceId(), json.get("traceId").stringValue());
        assertDoesNotThrow(() -> UUID.fromString(f.ids.traceId()));
        assertFalse(json.toString().contains(PRIVATE));
        return json.get("data");
    }
    private static JsonNode reject(ResponseEntity<?> response, ErrorCode code) {
        assertEquals(code.status(), response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getFirst("Cache-Control"));
        assertEquals(code == AUTH_REQUIRED ? "Bearer" : null, response.getHeaders().getFirst("WWW-Authenticate"));
        var json = JSON.<JsonNode>valueToTree(response.getBody());
        assertEquals(Set.of("requestId", "traceId", "error"), keys(json));
        assertEquals(Set.of("code", "safeMessage", "retryable"), keys(json.get("error")));
        assertEquals(code.name(), json.get("error").get("code").stringValue());
        assertFalse(json.toString().contains(PRIVATE));
        return json;
    }
    private static Set<String> keys(JsonNode node) { return new HashSet<>(node.propertyNames()); }

    private static MockHttpServletRequest request(String uri, String body) {
        var request = new MockHttpServletRequest("POST", uri);
        request.setSecure(true);
        request.addHeader("Authorization", "Bearer synthetic-active");
        request.addHeader("Idempotency-Key", KEY);
        request.addHeader("X-Request-Id", "synthetic-request");
        request.setContentType("application/json");
        request.setContent(body.getBytes(UTF_8));
        return request;
    }

    @RestController
    private record Harness(GrantWriteHttp http) {
        @PostMapping({ROLE, POLICY, "/api/v1/grant-requests/{id}/approve", "/api/v1/grant-requests/{id}/reject",
                "/api/v1/grants/{id}/activate", "/api/v1/grants/{id}/revoke"})
        public ResponseEntity<?> writes(HttpServletRequest request) { return http.handle(request); }
    }

    private static final class Fake implements Operations {
        UUID reference = RESULT;
        Effect effect = new Effect(GRANT, 0, GrantState.ACTIVE);
        DraftInput draft;
        DecisionInput decision;
        ExecutionInput execution;
        AuthenticatedSession who;
        RequestIds ids;
        String key;
        int calls;
        Exception failure;
        final GrantWriteHttp http = new GrantWriteHttp(new Pm01Authentication(token -> {
            if (token.equals("synthetic-provider-error")) throw new IllegalStateException(PRIVATE);
            if (!Set.of("synthetic-active", "synthetic-service", "synthetic-inactive", "synthetic-expired").contains(token)) {
                throw new BadOpaqueTokenException(PRIVATE);
            }
            return new DefaultOAuth2AuthenticatedPrincipal("synthetic", Map.of("active", !token.equals("synthetic-inactive"), "iss", ISSUER,
                    "sub", "synthetic-human", "sid", "synthetic-session", "azp", token.equals("synthetic-service") ? "oa-worker" : "oa-web",
                    "aud", List.of("oa-api"), "exp", token.equals("synthetic-expired") ? NOW : NOW.plusSeconds(90)), List.of());
        }, ISSUER, "oa-api", "oa-web", java.util.Optional.empty(), Clock.fixed(NOW, ZoneOffset.UTC)), this);

        @Override public UUID createRoleDraft(AuthenticatedSession actor, DraftInput input, String idem, RequestIds correlation) throws SQLException {
            draft = input; call(actor, idem, correlation); return reference;
        }
        @Override public UUID decide(AuthenticatedSession actor, DecisionInput input, String idem, RequestIds correlation) throws SQLException {
            decision = input; call(actor, idem, correlation); return reference;
        }
        @Override public Effect execute(AuthenticatedSession actor, ExecutionInput input, String idem, RequestIds correlation) throws SQLException {
            execution = input; call(actor, idem, correlation); return effect;
        }
        private void call(AuthenticatedSession actor, String idem, RequestIds correlation) throws SQLException {
            calls++; who = actor; key = idem; ids = correlation;
            if (failure instanceof SQLException ex) throw ex;
            if (failure instanceof RuntimeException ex) throw ex;
        }
    }
}
