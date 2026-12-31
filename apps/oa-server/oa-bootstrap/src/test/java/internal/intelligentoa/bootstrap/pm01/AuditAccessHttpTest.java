package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import internal.intelligentoa.bootstrap.pm01.AuditAccessHttp.Entry;
import internal.intelligentoa.bootstrap.pm01.AuditAccessHttp.Operations;
import internal.intelligentoa.bootstrap.pm01.AuditAccessHttp.Page;
import internal.intelligentoa.bootstrap.pm01.AuditAccessHttp.Window;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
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
import tools.jackson.databind.json.JsonMapper;

class AuditAccessHttpTest {
    private static final String AUDIT = "/api/v1/audit", EXPORTS = AUDIT + "/exports";
    private static final String FROM = "2026-01-01T00:00:00Z", TO = "2026-02-01T00:00:00Z";
    private static final String QUERY = "scope=CURRENT_COMPANY&from=" + FROM + "&to=" + TO;
    private static final UUID REF = new UUID(0, 42), JOB = new UUID(0, 43);
    private static final String BODY = """
            {"scope":"CURRENT_COMPANY","criteria":{"from":"%s","to":"%s"},"approvalRef":"%s"}
            """.formatted(FROM, TO, REF);
    private static final String CURSOR = "b".repeat(32), ISSUER = "https://issuer.example.invalid/realms/synthetic";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Instant START = Instant.parse(FROM), END = Instant.parse(TO);
    private static final Entry ENTRY = new Entry(new UUID(0, 1), "grant.activate", "ALLOW", START);

    @Test void readAppliesAProtocolOnlyProjectionAndNeverPassesCallerScopeIdentity() {
        var f = new Fake();
        f.page = new Page(List.of(ENTRY), CURSOR);
        var request = read(QUERY.replace(":", "%3A") + "&pageSize=1&cursor=" + CURSOR);
        request.addHeader("X-Forwarded-User", "not-the-human");
        request.addHeader("X-Company-Id", "not-the-company");
        var response = f.http.read(request);
        assertEquals(200, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getFirst("Cache-Control"));
        var json = JSON.valueToTree(response.getBody());
        assertEquals(4, json.size());
        assertEquals(4, json.get("data").get(0).size());
        assertEquals(FROM, json.get("data").get(0).get("occurredAt").stringValue());
        assertEquals(f.ids.traceId(), json.get("traceId").stringValue());
        assertEquals(CURSOR, json.get("meta").get("cursor").stringValue());
        assertEquals(new Window(START, END), f.window);
        assertEquals("synthetic-human", f.human.human().subject());
        assertEquals(1, f.size); assertEquals(CURSOR, f.cursor); assertEquals(1, f.reads); assertEquals(0, f.queues);
        f.page = new Page(List.of(), null);
        var empty = JSON.valueToTree(f.http.read(read(QUERY)).getBody());
        assertTrue(empty.get("meta").get("cursor").isNull());
        assertEquals(20, f.size);
    }

    @Test void queueIsUnregisteredAndTestHarnessSerializesOnlyAJobReference() throws Exception {
        var scan = new ClassPathScanningCandidateComponentProvider(true);
        assertFalse(scan.findCandidateComponents("internal.intelligentoa.bootstrap.pm01").stream()
                .anyMatch(b -> AuditAccessHttp.class.getName().equals(b.getBeanClassName())));
        var f = new Fake();
        var mvc = MockMvcBuilders.standaloneSetup(new Harness(f.http)).build();
        var result = mvc.perform(post(EXPORTS).contentType("application/json;charset=UTF-8").content(BODY)
                .header("Authorization", "Bearer synthetic-active").header("Idempotency-Key", "synthetic-queue")
                .header("X-Request-Id", "synthetic-request").header("X-Trace-Id", "untrusted")).andReturn().getResponse();
        assertEquals(202, result.getStatus()); assertEquals("no-store", result.getHeader("Cache-Control"));
        assertNull(result.getHeader("Location"));
        var json = JSON.readTree(result.getContentAsByteArray());
        assertEquals(3, json.size()); assertEquals(1, json.get("data").size());
        assertEquals(JOB.toString(), json.get("data").get("jobId").stringValue());
        assertEquals("synthetic-request", json.get("requestId").stringValue());
        assertDoesNotThrow(() -> UUID.fromString(json.get("traceId").stringValue()));
        assertEquals(f.ids.traceId(), json.get("traceId").stringValue());
        assertEquals(REF, f.approval); assertEquals("synthetic-queue", f.key);
        assertEquals(new Window(START, END), f.window); assertEquals(0, f.reads); assertEquals(1, f.queues);
    }

    @Test void queryRejectsDuplicatesExtraFieldsBadCalendarAndNonCanonicalParameters() {
        var f = new Fake();
        for (var query : List.of("", "scope=CURRENT_COMPANY", QUERY + "&scope=CURRENT_COMPANY", QUERY + "&companyId=x",
                QUERY + "&outcome=ALLOW", QUERY + "&cursor=bad", QUERY + "&pageSize=01", QUERY + "&pageSize=101", QUERY + "&",
                QUERY.replace(FROM, "2026-01-01T24:00:00Z"), QUERY.replace(FROM, "2026-01-01T00:00:60Z"),
                QUERY.replace(FROM, "2026-01-01T00:00:00.1234567Z"), QUERY.replace(FROM, "0000-01-01T00:00:00Z"),
                QUERY.replace(TO, "2026-02-30T00:00:00Z"), QUERY.replace(TO, "2026-02-01T00:00:00.000001Z"),
                QUERY.replace(TO, FROM), QUERY.replace(TO, "2026-02-01T00:00:00+00:00"), QUERY.replace("from", "%66rom"))) {
            reject(f.http.read(read(query)), INVALID_REQUEST);
        }
        assertEquals(0, f.reads);
    }

    @Test void exportRejectsUnknownDuplicatedNestedFieldsAndNonUtf8OrOversizeBodies() {
        var f = new Fake();
        for (var body : List.of("", "{}", "null", BODY + "{}", BODY.replace("\"scope\":", "\"scope\":\"OTHER\",\"scope\":"),
                BODY.replace("\"from\":", "\"from\":\"" + FROM + "\",\"from\":"), BODY.replace("\"from\":", "\"tenantId\":\"x\",\"from\":"),
                BODY.replace("\"approvalRef\":", "\"approvalRevision\":1,\"approvalRef\":"),
                BODY.replace(REF.toString(), new UUID(0, 0).toString()), BODY.replace(TO, "2026-02-02T00:00:00Z"), BODY + " ".repeat(4096))) {
            reject(f.http.queueExport(export(body)), INVALID_REQUEST);
        }
        var bytes = export(BODY); bytes.setContent(new byte[]{(byte) 0xc3, 0x28});
        reject(f.http.queueExport(bytes), INVALID_REQUEST);
        var wrongContentType = export(BODY); wrongContentType.removeHeader("Content-Type");
        wrongContentType.setContentType("application/json;charset=UTF-16");
        reject(f.http.queueExport(wrongContentType), INVALID_REQUEST);
        assertEquals(0, f.queues);
    }

    @Test void authMethodBodyAndFramingFailuresDoNotEnterEitherOperation() {
        var f = new Fake();
        var request = read(QUERY); request.removeHeader("Authorization"); request.addHeader("Cookie", "synthetic-private");
        reject(f.http.read(request), AUTH_REQUIRED);
        request = read(QUERY); request.addHeader("Authorization", "Bearer synthetic-active");
        reject(f.http.read(request), AUTH_REQUIRED);
        request = read(QUERY); request.removeHeader("Authorization"); request.addHeader("Authorization", "Bearer invalid");
        reject(f.http.read(request), AUTH_REQUIRED);
        request = read(QUERY); request.setContent(new byte[]{1}); reject(f.http.read(request), INVALID_REQUEST);
        request = read(QUERY); request.setRequestURI(AUDIT + "/"); reject(f.http.read(request), INVALID_REQUEST);
        request = export(BODY); request.setMethod("GET"); reject(f.http.queueExport(request), INVALID_REQUEST);
        request = export(BODY); request.setQueryString(QUERY); reject(f.http.queueExport(request), INVALID_REQUEST);
        request = export(BODY); request.removeHeader("Idempotency-Key"); reject(f.http.queueExport(request), INVALID_REQUEST);
        request = export(BODY); request.addHeader("Idempotency-Key", "again"); reject(f.http.queueExport(request), INVALID_REQUEST);
        for (var header : List.of("If-Match", "Content-Encoding", "Transfer-Encoding", "Content-Length")) {
            var framed = export(BODY); framed.addHeader(header, "1"); reject(f.http.queueExport(framed), INVALID_REQUEST);
        }
        assertEquals(0, f.queues); assertEquals(0, f.reads);
    }

    @Test void rejectsInvalidResponseRowsAndEffectsWithoutAnyPartialData() {
        var f = new Fake();
        for (var row : List.of(new Entry(new UUID(0, 2), "grant.issue", "ALLOW", START),
                new Entry(new UUID(0, 2), "grant.revoke", "DENY", START), new Entry(new UUID(0, 2), "grant.revoke", "ALLOW", END),
                new Entry(new UUID(0, 2), "grant.revoke", "ALLOW", START.plusNanos(1)))) {
            f.page = new Page(List.of(ENTRY, row), null);
            reject(f.http.read(read(QUERY)), DEPENDENCY_UNAVAILABLE);
        }
        f.page = new Page(List.of(ENTRY, ENTRY), null); reject(f.http.read(read(QUERY)), DEPENDENCY_UNAVAILABLE);
        f.page = new Page(List.of(ENTRY), CURSOR); reject(f.http.read(read(QUERY)), DEPENDENCY_UNAVAILABLE);
        f.job = new UUID(0, 0); reject(f.http.queueExport(export(BODY)), DEPENDENCY_UNAVAILABLE);
    }

    @Test void mapsOnlyContractErrorsAndNeverEchoesTheOriginalJobOnConflict() {
        var f = new Fake();
        f.failure = new Failure(ACCESS_DENIED); reject(f.http.queueExport(export(BODY)), ACCESS_DENIED);
        f.failure = new Failure(AUDIT_UNAVAILABLE); reject(f.http.queueExport(export(BODY)), AUDIT_UNAVAILABLE);
        f.failure = new Failure(IDEMPOTENCY_CONFLICT); reject(f.http.queueExport(export(BODY)), IDEMPOTENCY_CONFLICT);
        reject(f.http.read(read(QUERY)), DEPENDENCY_UNAVAILABLE);
        f.failure = new IllegalStateException("synthetic-private"); reject(f.http.queueExport(export(BODY)), DEPENDENCY_UNAVAILABLE);
    }

    private static void reject(ResponseEntity<?> response, ErrorCode code) {
        assertEquals(code.status(), response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getFirst("Cache-Control"));
        if (code == AUTH_REQUIRED) assertEquals("Bearer", response.getHeaders().getFirst("WWW-Authenticate"));
        var json = JSON.valueToTree(response.getBody());
        assertEquals(3, json.size()); assertEquals(code.name(), json.get("error").get("code").stringValue());
        assertFalse(json.has("data")); assertFalse(json.toString().contains("synthetic-private"));
    }

    private static MockHttpServletRequest read(String query) {
        var r = new MockHttpServletRequest("GET", AUDIT);
        r.addHeader("Authorization", "Bearer synthetic-active"); r.setQueryString(query);
        return r;
    }

    private static MockHttpServletRequest export(String body) {
        var r = new MockHttpServletRequest("POST", EXPORTS);
        r.addHeader("Authorization", "Bearer synthetic-active"); r.addHeader("Idempotency-Key", "synthetic-queue");
        r.setContentType("application/json"); r.setContent(body.getBytes(StandardCharsets.UTF_8));
        return r;
    }

    @RestController
    private record Harness(AuditAccessHttp http) {
        @PostMapping(EXPORTS) public ResponseEntity<?> queue(HttpServletRequest request) { return http.queueExport(request); }
    }

    private static final class Fake implements Operations {
        Page page = new Page(List.of(), null);
        UUID job = JOB, approval;
        Window window;
        int size, reads, queues;
        String cursor, key;
        AuthenticatedSession human;
        RequestIds ids;
        RuntimeException failure;
        final AuditAccessHttp http = new AuditAccessHttp(new Pm01Authentication(token -> {
            if (!token.equals("synthetic-active")) throw new BadOpaqueTokenException("synthetic-private");
            return new DefaultOAuth2AuthenticatedPrincipal("synthetic", Map.of("active", true, "iss", ISSUER,
                    "sub", "synthetic-human", "sid", "synthetic-session", "azp", "oa-web",
                    "aud", List.of("oa-api"), "exp", Instant.now().plusSeconds(90)), List.of());
        }, ISSUER, "oa-api", "oa-web"), this);

        @Override public Page read(AuthenticatedSession who, Window time, int n, String after, RequestIds correlation) {
            reads++; human = who; window = time; size = n; cursor = after; ids = correlation;
            if (failure != null) throw failure;
            return page;
        }

        @Override public UUID queue(AuthenticatedSession who, Window time, UUID ref, String idem, RequestIds correlation) {
            queues++; human = who; window = time; approval = ref; key = idem; ids = correlation;
            if (failure != null) throw failure;
            return job;
        }
    }
}
