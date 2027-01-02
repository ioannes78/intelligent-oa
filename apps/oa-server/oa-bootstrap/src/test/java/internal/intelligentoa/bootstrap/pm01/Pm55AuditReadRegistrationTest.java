package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.audit.Pm55AuditReadFixture.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import internal.intelligentoa.audit.Pm55AuditReadFixture;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.UnsatisfiedDependencyException;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class Pm55AuditReadRegistrationTest {
    private static final String AUDIT = "/api/v1/audit";
    private static final String FLAG = "oa.pm55.audit-read.enabled";
    private static final String ISSUER = "https://issuer.example.invalid/realms/synthetic";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test void readIsNotRegisteredByDefaultEvenWhenTrustedBeansArePresent() throws Exception {
        for (var properties : List.<Map<String, Object>>of(Map.of(), Map.of(FLAG, "false"))) {
            try (var context = context(properties, TrustedAuthentication.class, SyntheticPolicy.class)) {
                context.refresh();
                assertTrue(context.getBeansOfType(Pm55AuditReadController.class).isEmpty());
                assertEquals(404, mvc(context).perform(get(query(TO))).andReturn().getResponse().getStatus());
            }
        }
    }

    @Test void missingNamedPortRejectsWithoutFallingBackToUnqualifiedBeans() throws Exception {
        try (var context = context(Map.of(FLAG, "true"), TrustedAuthentication.class, UntrustedPolicy.class)) {
            context.refresh();
            var response = mvc(context).perform(get(query(TO)).header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse();
            assertEquals(503, response.getStatus());
            assertEquals("no-store", response.getHeader("Cache-Control"));
            var body = JSON.readTree(response.getContentAsByteArray());
            assertEquals("DEPENDENCY_UNAVAILABLE", body.get("error").get("code").stringValue());
            assertFalse(body.has("data"));
        }
    }

    @Test void explicitlyEnabledRouteRequiresTheTrustedHumanAuthenticationBean() {
        try (var context = context(Map.of(FLAG, "true"), SyntheticPolicy.class)) {
            assertThrows(UnsatisfiedDependencyException.class, context::refresh);
        }
    }

    @Test void composedReadPagesAtTheSameTimeAndRechecksAuthorityBeforeQueryingRows() throws Exception {
        try (var context = context(Map.of(FLAG, "true"), TrustedAuthentication.class, SyntheticPolicy.class)) {
            context.refresh();
            var mvc = mvc(context);
            var fixture = context.getBean(Pm55AuditReadFixture.class);
            var read = List.of("borrow", "session", "authorize " + COMPANY, "prepare rows", "execute rows", "commit", "close");
            var deny = List.of("borrow", "session", "authorize " + COMPANY, "rollback", "close", "deny audit");

            var first = page(mvc.perform(get(query(TO)).header("Authorization", "Bearer alpha")
                    .header("X-Company-Id", OTHER_COMPANY.toString()).header("X-Forwarded-User", "beta")
                    .header("X-Request-Id", "synthetic-audit-read")).andReturn().getResponse(), FIRST, "grant.activate");
            assertEquals("synthetic-audit-read", first.get("requestId").stringValue());
            var cursor = first.get("meta").get("cursor").stringValue();
            assertNotNull(cursor);
            assertTrue(cursor.matches("[0-9a-f]{32}"));
            assertEquals(read, fixture.takeEvents());

            var continuation = URI.create(query(TO) + "&cursor=" + cursor);
            var second = page(mvc.perform(get(continuation).header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse(), SECOND, "grant.revoke");
            assertTrue(second.get("meta").get("cursor").isNull());
            assertEquals(read, fixture.takeEvents());

            fixture.revoke();
            denied(mvc.perform(get(continuation).header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse(), 403, "ACCESS_DENIED");
            assertEquals(deny, fixture.takeEvents());

            fixture.selectOtherCompanyWithAnExactGrant();
            denied(mvc.perform(get(continuation).header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse(), 400, "INVALID_REQUEST");
            assertEquals(List.of("borrow", "session", "authorize " + OTHER_COMPANY, "rollback", "close"), fixture.takeEvents());

            denied(mvc.perform(get(query(TO.plusSeconds(1))).header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse(), 403, "ACCESS_DENIED");
            assertEquals(List.of("borrow", "session", "authorize " + OTHER_COMPANY, "rollback", "close", "deny audit"),
                    fixture.takeEvents());
            denied(mvc.perform(get(query(TO)).header("Authorization", "Bearer beta")
                    .header("X-Tenant-Id", TENANT.toString())).andReturn().getResponse(), 403, "ACCESS_DENIED");
            assertEquals(401, mvc.perform(get(query(TO)).header("Cookie", "session=synthetic"))
                    .andReturn().getResponse().getStatus());
            assertEquals(404, mvc.perform(post(AUDIT + "/exports").header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse().getStatus());
            assertTrue(fixture.takeEvents().isEmpty());
        }
    }

    private static JsonNode page(MockHttpServletResponse response, UUID id, String action) {
        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        var body = JSON.readTree(response.getContentAsByteArray());
        assertEquals(1, body.get("data").size());
        assertEquals(JSON.valueToTree(Map.of("id", id.toString(), "action", action, "outcome", "ALLOW",
                "occurredAt", FROM.toString())), body.get("data").get(0));
        return body;
    }

    private static void denied(MockHttpServletResponse response, int status, String code) {
        assertEquals(status, response.getStatus());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        var body = JSON.readTree(response.getContentAsByteArray());
        assertEquals(code, body.get("error").get("code").stringValue());
        assertFalse(body.has("data"));
        assertFalse(body.has("meta"));
    }

    private static URI query(Instant end) {
        return URI.create(AUDIT + "?scope=CURRENT_COMPANY&from=" + FROM + "&to=" + end + "&pageSize=1");
    }

    private static AnnotationConfigWebApplicationContext context(Map<String, Object> properties, Class<?>... beans) {
        var context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("synthetic", properties));
        context.register(MvcConfiguration.class, Pm55AuditReadController.class);
        context.register(beans);
        return context;
    }

    private static MockMvc mvc(AnnotationConfigWebApplicationContext context) {
        return MockMvcBuilders.webAppContextSetup(context).build();
    }

    @EnableWebMvc
    static class MvcConfiguration {}

    static class TrustedAuthentication {
        @Bean Pm01Authentication pm01Authentication() {
            return new Pm01Authentication(token -> {
                if (!List.of("alpha", "beta").contains(token)) throw new BadOpaqueTokenException("synthetic-only");
                return new DefaultOAuth2AuthenticatedPrincipal(token, Map.of("active", true, "iss", ISSUER,
                        "sub", token, "sid", "synthetic-session", "azp", "oa-web", "aud", List.of("oa-api"),
                        "exp", TO, "tenant", TENANT.toString()), List.of());
            }, ISSUER, "oa-api", "oa-web", Optional.empty(), Clock.fixed(FROM, ZoneOffset.UTC));
        }
    }

    static class SyntheticPolicy {
        @Bean Pm55AuditReadFixture auditFixture() { return new Pm55AuditReadFixture(ISSUER); }
        @Bean(Pm55AuthorizedAuditRead.BEAN_NAME) Pm55AuthorizedAuditRead syntheticAuditRead(Pm55AuditReadFixture fixture) {
            return fixture.port();
        }
    }

    static class UntrustedPolicy {
        @Bean Pm55AuthorizedAuditRead otherAuditRead() {
            return (human, from, to, size, cursor, ids) -> fail("An unrelated bean must never be invoked");
        }
    }
}
