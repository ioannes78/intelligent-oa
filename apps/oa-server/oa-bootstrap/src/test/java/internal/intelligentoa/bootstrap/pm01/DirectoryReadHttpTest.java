package internal.intelligentoa.bootstrap.pm01;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.organization.DirectoryReadPort;
import internal.intelligentoa.organization.DirectoryReadPort.Entry;
import internal.intelligentoa.organization.DirectoryReadPort.Kind;
import internal.intelligentoa.organization.DirectoryReadPort.Page;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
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
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

class DirectoryReadHttpTest {
    private static final String ORGS = "/api/v1/orgs", PEOPLE = "/api/v1/people";
    private static final String CURSOR = "a".repeat(32);
    private static final String ISSUER = "https://issuer.example.invalid/realms/synthetic";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test void onlyTheExplicitTestHarnessRegistersRoutesAndSerializesTheAllowlist() throws Exception {
        var scanner = new ClassPathScanningCandidateComponentProvider(true);
        assertFalse(scanner.findCandidateComponents("internal.intelligentoa.bootstrap.pm01").stream()
                .anyMatch(bean -> DirectoryReadHttp.class.getName().equals(bean.getBeanClassName())));
        var f = new Fixture();
        var mvc = MockMvcBuilders.standaloneSetup(new Harness(f.http)).build();
        var person = id(3);
        f.page = new Page(List.of(new Entry(Kind.PERSON, person, null)), CURSOR);
        var result = mvc.perform(get(PEOPLE + "?pageSize=1").header("Authorization", "Bearer synthetic-active")
                .header("X-Request-Id", "synthetic-r1").header("X-Trace-Id", "not-authoritative")).andReturn().getResponse();
        assertEquals(200, result.getStatus());
        assertEquals("no-store", result.getHeader("Cache-Control"));
        var wire = JSON.readTree(result.getContentAsByteArray());
        assertEquals(4, wire.size());
        assertEquals("synthetic-r1", wire.get("requestId").stringValue());
        assertDoesNotThrow(() -> UUID.fromString(wire.get("traceId").stringValue()));
        assertEquals(person.toString(), wire.get("data").get(0).get("id").stringValue());
        assertEquals(2, wire.get("data").get(0).size());
        assertFalse(wire.get("data").get(0).has("name"));
        assertEquals(1, wire.get("meta").size());
        assertEquals(CURSOR, wire.get("meta").get("cursor").stringValue());
        assertEquals("synthetic-human", f.human.human().subject());
        assertEquals(1, f.size);
        assertNull(f.cursor);
        assertEquals(1, f.introspections);
        assertEquals(1, f.calls);
    }

    @Test void routesRemainSeparateAndContinuationAndDefaultsReachOnlyTheReadPort() {
        var f = new Fixture();
        f.page = new Page(List.of(new Entry(Kind.COMPANY, id(5), "Synthetic company"),
                new Entry(Kind.DEPARTMENT, id(5), "Synthetic department")), null);
        var orgs = f.http.organizations(request(ORGS, "cursor=" + CURSOR));
        assertEquals(200, orgs.getStatusCode().value());
        assertEquals(20, f.size);
        assertEquals(CURSOR, f.cursor);
        assertEquals(ORGS, f.called);
        var wire = JSON.valueToTree(orgs.getBody());
        assertEquals(2, wire.get("data").size());
        assertTrue(wire.get("meta").get("cursor").isNull());
        f.page = new Page(List.of(), null);
        assertEquals(200, f.http.people(request(PEOPLE, "cursor=" + CURSOR + "&pageSize=100")).getStatusCode().value());
        assertEquals(PEOPLE, f.called);
        assertEquals(100, f.size);
        assertEquals(2, f.calls);
    }

    @Test void malformedOrAmbiguousQueriesNeverReachDirectory() {
        var f = new Fixture();
        for (String query : List.of("", "pageSize=", "pageSize=0", "pageSize=01", "pageSize=101", "pageSize=%31",
                "pageSize=1&pageSize=2", "cursor=" + CURSOR + "&cursor=" + CURSOR, "cursor=" + CURSOR.toUpperCase(java.util.Locale.ROOT),
                "pageSize=1&", "&pageSize=1", "pageSize=1;cursor=" + CURSOR, "sort=name", "tenantId=x", "companyId=x",
                "appointmentId=x", "role=R04", "cursor=" + "a".repeat(80))) {
            assertRejection(f.http.people(request(PEOPLE, query)), 400, "INVALID_REQUEST");
        }
        assertEquals(0, f.calls);
    }

    @Test void disallowsWrongMethodNonExactPathAndBodyFraming() {
        var f = new Fixture();
        var wrong = request(PEOPLE, null); wrong.setMethod("HEAD");
        assertRejection(f.http.people(wrong), 400, "INVALID_REQUEST");
        for (String path : List.of(ORGS, PEOPLE + "/", PEOPLE + ";ignored", "/api/v1/%70eople")) {
            assertRejection(f.http.people(request(path, null)), 400, "INVALID_REQUEST");
        }
        for (String name : List.of("Content-Length", "Transfer-Encoding", "Content-Encoding")) {
            var framed = request(PEOPLE, null); framed.addHeader(name, "1");
            assertRejection(f.http.people(framed), 400, "INVALID_REQUEST");
        }
        var duplicate = request(PEOPLE, null); duplicate.addHeader("Content-Length", "0"); duplicate.addHeader("Content-Length", "0");
        assertRejection(f.http.people(duplicate), 400, "INVALID_REQUEST");
        var body = request(PEOPLE, null); body.setContent("synthetic".getBytes(StandardCharsets.UTF_8));
        assertRejection(f.http.people(body), 400, "INVALID_REQUEST");
        assertEquals(0, f.calls);
    }

    @Test void onlyVerifiedBearerReachesBusinessAndProviderErrorsHaveNoDetails() {
        var f = new Fixture();
        var missing = new MockHttpServletRequest("GET", PEOPLE);
        missing.addHeader("X-Tenant", "synthetic-tenant");
        missing.addHeader("X-Forwarded-User", "synthetic-claim");
        missing.addHeader("Cookie", "session=synthetic-cookie");
        var result = f.http.people(missing);
        assertRejection(result, 401, "AUTH_REQUIRED");
        assertEquals("Bearer", result.getHeaders().getFirst("WWW-Authenticate"));
        var duplicate = request(PEOPLE, null); duplicate.addHeader("Authorization", "Bearer synthetic-active");
        assertRejection(f.http.people(duplicate), 401, "AUTH_REQUIRED");
        assertEquals(0, f.introspections);
        var invalid = new MockHttpServletRequest("GET", PEOPLE); invalid.addHeader("Authorization", "Bearer synthetic-invalid");
        assertRejection(f.http.people(invalid), 401, "AUTH_REQUIRED");
        var unavailable = new MockHttpServletRequest("GET", PEOPLE); unavailable.addHeader("Authorization", "Bearer provider-down");
        assertRejection(f.http.people(unavailable), 503, "DEPENDENCY_UNAVAILABLE");
        assertEquals(0, f.calls);
    }

    @Test void rejectsMalformedProjectionsWithoutReturningAnEarlierRow() {
        var f = new Fixture();
        var valid = new Entry(Kind.PERSON, id(1), "synthetic-private");
        for (Page bad : List.of(new Page(List.of(valid, valid), null), new Page(List.of(valid), CURSOR),
                new Page(List.of(valid), "synthetic-private"), new Page(List.of(valid, new Entry(Kind.DEPARTMENT, id(4), "dept")), null),
                new Page(List.of(valid, new Entry(Kind.PERSON, id(0), "bad")), null),
                new Page(List.of(valid, new Entry(Kind.PERSON, id(2), "bad\nname")), null))) {
            f.page = bad;
            assertRejection(f.http.people(request(PEOPLE, "pageSize=2")), 503, "DEPENDENCY_UNAVAILABLE");
        }
        f.page = new Page(List.of(new Entry(Kind.DEPARTMENT, id(2), null)), null);
        assertRejection(f.http.organizations(request(ORGS, null)), 503, "DEPENDENCY_UNAVAILABLE");
    }

    @Test void directoryFailuresUseOnlyTheDeclaredSafeEnvelope() {
        var f = new Fixture();
        f.dbFailure = new SQLException("synthetic-private");
        assertRejection(f.http.people(request(PEOPLE, null)), 503, "DEPENDENCY_UNAVAILABLE");
        f.dbFailure = null;
        f.denial = new Failure(ErrorCode.ACCESS_DENIED);
        assertRejection(f.http.people(request(PEOPLE, null)), 403, "ACCESS_DENIED");
        f.denial = new Failure(ErrorCode.INVALID_REQUEST);
        assertRejection(f.http.people(request(PEOPLE, "cursor=" + CURSOR)), 400, "INVALID_REQUEST");
        f.denial = new Failure(ErrorCode.RESOURCE_NOT_FOUND);
        assertRejection(f.http.people(request(PEOPLE, null)), 503, "DEPENDENCY_UNAVAILABLE");
    }

    private static void assertRejection(ResponseEntity<?> response, int status, String code) {
        assertEquals(status, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getFirst("Cache-Control"));
        var json = JSON.valueToTree(response.getBody());
        assertEquals(3, json.size());
        assertEquals(code, json.get("error").get("code").stringValue());
        assertFalse(json.has("data")); assertFalse(json.has("meta"));
        assertFalse(json.toString().contains("synthetic-private"));
    }

    private static MockHttpServletRequest request(String path, String query) {
        var request = new MockHttpServletRequest("GET", path);
        request.setQueryString(query);
        request.addHeader("Authorization", "Bearer synthetic-active");
        return request;
    }

    private static UUID id(long n) { return new UUID(0, n); }

    @RestController
    private record Harness(DirectoryReadHttp http) {
        @GetMapping(PEOPLE) public ResponseEntity<?> people(HttpServletRequest request) { return http.people(request); }
    }

    private static final class Fixture implements DirectoryReadPort {
        int calls, introspections, size;
        String called, cursor;
        AuthenticatedSession human;
        Page page = new Page(List.of(), null);
        SQLException dbFailure;
        Failure denial;
        final DirectoryReadHttp http = new DirectoryReadHttp(new Pm01Authentication(token -> {
            introspections++;
            if (token.equals("provider-down")) throw new OAuth2IntrospectionException("synthetic-private");
            if (!token.equals("synthetic-active")) throw new BadOpaqueTokenException("synthetic-private");
            return new DefaultOAuth2AuthenticatedPrincipal("synthetic", Map.of("active", true, "iss", ISSUER,
                    "sub", "synthetic-human", "sid", "synthetic-session", "azp", "oa-web",
                    "aud", List.of("oa-api"), "exp", Instant.now().plusSeconds(90)), List.of());
        }, ISSUER, "oa-api", "oa-web"), this);

        @Override public Page readOrganizations(AuthenticatedSession who, int n, String after) throws SQLException {
            return read(ORGS, who, n, after);
        }

        @Override public Page readPeople(AuthenticatedSession who, int n, String after) throws SQLException {
            return read(PEOPLE, who, n, after);
        }

        private Page read(String action, AuthenticatedSession who, int n, String after) throws SQLException {
            calls++; called = action; human = who; size = n; cursor = after;
            if (dbFailure != null) throw dbFailure;
            if (denial != null) throw denial;
            return page;
        }
    }
}
