package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import internal.intelligentoa.common.ApiProtocol.Failure;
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
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import tools.jackson.databind.json.JsonMapper;

class Pm55AuditReadRegistrationTest {
    private static final String AUDIT = "/api/v1/audit";
    private static final String FLAG = "oa.pm55.audit-read.enabled";
    private static final String ISSUER = "https://issuer.example.invalid/realms/synthetic";
    private static final Instant FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant TO = Instant.parse("2026-01-02T00:00:00Z");
    private static final UUID TENANT = new UUID(0, 1);
    private static final UUID OTHER_TENANT = new UUID(0, 2);
    private static final UUID ROW = new UUID(0, 3);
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

    @Test void composedReadUsesTheVerifiedHumanAndExactWindowAndNeverRegistersExport() throws Exception {
        try (var context = context(Map.of(FLAG, "true"), TrustedAuthentication.class, SyntheticPolicy.class)) {
            context.refresh();
            var mvc = mvc(context);
            var allowed = mvc.perform(get(query(TO)).header("Authorization", "Bearer alpha")
                    .header("X-Company-Id", OTHER_TENANT.toString()).header("X-Forwarded-User", "beta")
                    .header("X-Request-Id", "synthetic-audit-read")).andReturn().getResponse();
            assertEquals(200, allowed.getStatus());
            assertEquals("no-store", allowed.getHeader("Cache-Control"));
            var body = JSON.readTree(allowed.getContentAsByteArray());
            assertEquals("synthetic-audit-read", body.get("requestId").stringValue());
            var row = body.get("data").get(0);
            assertEquals(4, row.size());
            assertEquals(ROW.toString(), row.get("id").stringValue());
            assertEquals("grant.revoke", row.get("action").stringValue());
            assertEquals("ALLOW", row.get("outcome").stringValue());
            assertEquals(FROM.toString(), row.get("occurredAt").stringValue());
            assertTrue(body.get("meta").get("cursor").isNull());

            var deniedTenant = mvc.perform(get(query(TO)).header("Authorization", "Bearer beta")
                    .header("X-Tenant-Id", TENANT.toString())).andReturn().getResponse();
            var deniedWindow = mvc.perform(get(query(TO.plusSeconds(1))).header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse();
            for (var denied : List.of(deniedTenant, deniedWindow)) {
                assertEquals(403, denied.getStatus());
                var denial = JSON.readTree(denied.getContentAsByteArray());
                assertEquals("ACCESS_DENIED", denial.get("error").get("code").stringValue());
                assertFalse(denial.has("data"));
            }
            assertEquals(401, mvc.perform(get(query(TO)).header("Cookie", "session=synthetic"))
                    .andReturn().getResponse().getStatus());
            assertEquals(404, mvc.perform(post(AUDIT + "/exports").header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse().getStatus());
        }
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
        @Bean(Pm55AuthorizedAuditRead.BEAN_NAME) Pm55AuthorizedAuditRead syntheticAuditRead() {
            var tenants = Map.of("alpha", TENANT, "beta", OTHER_TENANT);
            return (human, from, to, size, cursor, ids) -> {
                if (!ISSUER.equals(human.human().issuer()) || !TENANT.equals(tenants.get(human.human().subject()))
                        || !FROM.equals(from) || !TO.equals(to)) throw new Failure(ACCESS_DENIED);
                assertNotNull(human.key());
                assertNotNull(ids.traceId());
                assertEquals(1, size);
                assertNull(cursor);
                return new Pm55AuthorizedAuditRead.Page(List.of(
                        new Pm55AuthorizedAuditRead.Entry(ROW, "grant.revoke", "ALLOW", FROM)), null);
            };
        }
    }

    static class UntrustedPolicy {
        @Bean Pm55AuthorizedAuditRead otherAuditRead() {
            return (human, from, to, size, cursor, ids) -> fail("An unrelated bean must never be invoked");
        }
    }
}
