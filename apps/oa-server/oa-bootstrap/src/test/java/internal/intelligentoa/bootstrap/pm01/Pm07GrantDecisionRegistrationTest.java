package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import internal.intelligentoa.authorization.GrantReviewWorkflow.Action;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.UnsatisfiedDependencyException;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import tools.jackson.databind.json.JsonMapper;

class Pm07GrantDecisionRegistrationTest {
    private static final String ENABLED = "oa.pm07.grant-decision.enabled";
    private static final UUID REQUEST = new UUID(0, 7), APPROVAL = new UUID(0, 8), REJECTION = new UUID(0, 9);
    private static final String APPROVE = "/api/v1/grant-requests/" + REQUEST + "/approve";
    private static final String REJECT = "/api/v1/grant-requests/" + REQUEST + "/reject";
    private static final String ACTIVATE = "/api/v1/grants/" + REQUEST + "/activate";
    private static final String REVOKE = "/api/v1/grants/" + REQUEST + "/revoke";
    private static final String ISSUER = "https://issuer.example.invalid/realms/synthetic";
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final String KEY = "synthetic-key", REASON = "sensitive-synthetic-reason";
    private static final String APPROVE_BODY = "{\"expectedRowVersion\":0}";
    private static final String REJECT_BODY = "{\"reason\":\"" + REASON + "\"}";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test void defaultAndExplicitFalseDoNotRegisterEitherRouteEvenWithNamedBeans() throws Exception {
        for (var flags : List.<Map<String, Object>>of(Map.of(), Map.of(ENABLED, "false"))) {
            try (var context = context(flags, BearerConfiguration.class, RuntimeConfiguration.class)) {
                context.refresh();
                assertTrue(context.getBeansOfType(Pm07GrantDecisionController.class).isEmpty());
                var mvc = MockMvcBuilders.webAppContextSetup(context).build();
                assertEquals(404, mvc.perform(write(APPROVE, APPROVE_BODY)).andReturn().getResponse().getStatus());
                assertEquals(404, mvc.perform(write(REJECT, REJECT_BODY)).andReturn().getResponse().getStatus());
                assertTrue(context.getBean(RecordingRuntime.class).actions.isEmpty());
            }
        }
    }

    @Test void optInWithoutEitherNamedDependencyFailsClosedDespiteUnrelatedPrimaryBeans() {
        for (var present : List.of(BearerConfiguration.class, RuntimeConfiguration.class)) {
            try (var context = context(Map.of(ENABLED, "true"), present, UnrelatedConfiguration.class)) {
                assertThrows(UnsatisfiedDependencyException.class, context::refresh);
            }
        }
    }

    @Test void optInInvokesOnlyTheExactApproveAndRejectOperations() throws Exception {
        try (var context = enabledContext()) {
            var runtime = context.getBean(RecordingRuntime.class);
            var mvc = MockMvcBuilders.webAppContextSetup(context).build();
            var approved = mvc.perform(write(APPROVE, APPROVE_BODY)
                    .header("X-Tenant-Id", "spoofed-tenant").header("X-Forwarded-User", "spoofed-human")
                    .header("X-Trace-Id", "spoofed-trace")).andReturn().getResponse();
            verifyDecision(approved, APPROVAL);
            var rejected = mvc.perform(write(REJECT, REJECT_BODY).header("If-Match", "\"0\""))
                    .andReturn().getResponse();
            verifyDecision(rejected, REJECTION);

            for (var path : List.of("/api/v1/roles/drafts", "/api/v1/policies/drafts", ACTIVATE, REVOKE,
                    "/api/v1/grant-requests", "/api/v1/grant-requests/" + REQUEST + "/return")) {
                assertEquals(404, mvc.perform(write(path, APPROVE_BODY)).andReturn().getResponse().getStatus(), path);
            }
            for (var path : List.of(APPROVE, REJECT)) {
                assertEquals(405, mvc.perform(get(path).secure(true)).andReturn().getResponse().getStatus(), path);
            }
            assertEquals(List.of(Action.APPROVE, Action.REJECT), runtime.actions);
        }
    }

    @Test void preservesBearerOnlyChecksAndSafeFailures() throws Exception {
        try (var context = enabledContext()) {
            var runtime = context.getBean(RecordingRuntime.class);
            var mvc = MockMvcBuilders.webAppContextSetup(context).build();
            var anonymous = post(APPROVE).secure(true).contentType("application/json").content(APPROVE_BODY)
                    .header("Cookie", "session=synthetic").header("X-Forwarded-User", "synthetic-human")
                    .header("Idempotency-Key", KEY);
            verifyError(mvc.perform(anonymous).andReturn().getResponse(), AUTH_REQUIRED);
            verifyError(mvc.perform(write(APPROVE, APPROVE_BODY).secure(false).header("X-Forwarded-Proto", "https"))
                    .andReturn().getResponse(), INVALID_REQUEST);
            verifyError(mvc.perform(write(REJECT, APPROVE_BODY)).andReturn().getResponse(), INVALID_REQUEST);
            verifyError(mvc.perform(write(APPROVE, "{\"reasonRef\":\"client-value\",\"expectedRowVersion\":0}"))
                    .andReturn().getResponse(), INVALID_REQUEST);
            assertTrue(runtime.actions.isEmpty());

            // Resource absence stays opaque; checked/unchecked infrastructure errors never expose reason text.
            runtime.failure = new Failure(RESOURCE_NOT_FOUND);
            verifyError(mvc.perform(write(APPROVE, APPROVE_BODY)).andReturn().getResponse(), ACCESS_DENIED);
            runtime.failure = new SQLException(REASON);
            verifyError(mvc.perform(write(REJECT, REJECT_BODY).header("If-Match", "\"0\""))
                    .andReturn().getResponse(), DEPENDENCY_UNAVAILABLE);
            // A valid nonzero precondition reaches the authorized boundary before a conflict can be disclosed.
            runtime.failure = new Failure(VERSION_CONFLICT);
            verifyError(mvc.perform(write(APPROVE, "{\"expectedRowVersion\":1}")).andReturn().getResponse(), VERSION_CONFLICT);
            assertEquals(1, runtime.sequence);
            assertEquals(List.of(Action.APPROVE, Action.REJECT, Action.APPROVE), runtime.actions);
        }
    }

    @Test void mismatchedRawUriNeverInvokesTheOtherDecisionOrAnUnrelatedWriter() {
        try (var context = enabledContext()) {
            var controller = context.getBean(Pm07GrantDecisionController.class);
            var runtime = context.getBean(RecordingRuntime.class);
            var rawReject = write(REJECT, REJECT_BODY).header("If-Match", "\"0\"").buildRequest(context.getServletContext());
            assertEquals(400, controller.approve(rawReject).getStatusCode().value());
            var rawApprove = write(APPROVE, APPROVE_BODY).buildRequest(context.getServletContext());
            assertEquals(400, controller.reject(rawApprove).getStatusCode().value());
            var rawActivate = write(ACTIVATE, "{\"approvalRef\":\"" + APPROVAL + "\",\"reason\":\"" + REASON + "\"}")
                    .buildRequest(context.getServletContext());
            assertEquals(503, controller.approve(rawActivate).getStatusCode().value());
            assertTrue(runtime.actions.isEmpty());
        }
    }

    private static void verifyDecision(MockHttpServletResponse response, UUID reference) throws Exception {
        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        var body = JSON.readTree(response.getContentAsByteArray());
        assertEquals(Set.of("requestId", "traceId", "data"), Set.copyOf(body.propertyNames()));
        assertEquals(Set.of("decisionRef"), Set.copyOf(body.get("data").propertyNames()));
        assertEquals(reference.toString(), body.get("data").get("decisionRef").stringValue());
        assertDoesNotThrow(() -> UUID.fromString(body.get("traceId").stringValue()));
    }

    private static void verifyError(MockHttpServletResponse response, ErrorCode expected) throws Exception {
        assertEquals(expected.status(), response.getStatus());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        assertEquals(expected == AUTH_REQUIRED ? "Bearer" : null, response.getHeader("WWW-Authenticate"));
        var body = JSON.readTree(response.getContentAsByteArray());
        assertEquals(Set.of("requestId", "traceId", "error"), Set.copyOf(body.propertyNames()));
        assertEquals(expected.name(), body.get("error").get("code").stringValue());
        assertFalse(body.toString().contains(REASON));
    }

    private static MockHttpServletRequestBuilder write(String path, String body) {
        return post(path).secure(true).contentType("application/json").content(body)
                .header("Authorization", "Bearer synthetic-active").header("Idempotency-Key", KEY)
                .header("X-Request-Id", "synthetic-request");
    }

    private static AnnotationConfigWebApplicationContext context(Map<String, Object> properties, Class<?>... beans) {
        var context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("synthetic", properties));
        context.register(MvcConfiguration.class, Pm07GrantDecisionController.class);
        context.register(beans);
        return context;
    }

    private static AnnotationConfigWebApplicationContext enabledContext() {
        var context = context(Map.of(ENABLED, "true"), BearerConfiguration.class, RuntimeConfiguration.class,
                UnrelatedConfiguration.class);
        context.refresh();
        return context;
    }

    @EnableWebMvc
    static class MvcConfiguration {}

    static class BearerConfiguration {
        @Bean("pm01Authentication") Pm01Authentication bearer() {
            return new Pm01Authentication(token -> {
                if (!"synthetic-active".equals(token)) throw new BadOpaqueTokenException("synthetic-only");
                return new DefaultOAuth2AuthenticatedPrincipal("synthetic", Map.of("active", true, "iss", ISSUER,
                        "sub", "synthetic-human", "sid", "synthetic-session", "azp", "oa-web", "aud", List.of("oa-api"),
                        "exp", NOW.plusSeconds(60)), List.of());
            }, ISSUER, "oa-api", "oa-web", Optional.empty(), Clock.fixed(NOW, ZoneOffset.UTC));
        }
    }

    static class RuntimeConfiguration {
        @Bean(Pm07GrantDecisionRuntime.BEAN_NAME) RecordingRuntime runtime() { return new RecordingRuntime(); }
    }

    static class UnrelatedConfiguration {
        @Bean @Primary Pm01Authentication unrelatedBearer() {
            return new Pm01Authentication(token -> fail("Unrelated bearer selected"), ISSUER, "oa-api", "oa-web");
        }

        @Bean @Primary Pm07GrantDecisionRuntime unrelatedRuntime() {
            return new Pm07GrantDecisionRuntime() {
                @Override public UUID approve(AuthenticatedSession human, UUID lookup, long version, String reason,
                                              String key, RequestIds ids) { return fail("Unrelated approval selected"); }
                @Override public UUID reject(AuthenticatedSession human, UUID lookup, long version, String reason,
                                             String key, RequestIds ids) { return fail("Unrelated rejection selected"); }
            };
        }
    }

    static final class RecordingRuntime implements Pm07GrantDecisionRuntime {
        final List<Action> actions = new ArrayList<>();
        long sequence;
        Exception failure;

        @Override public UUID approve(AuthenticatedSession human, UUID lookup, long version, String reason,
                                      String key, RequestIds ids) throws SQLException {
            record(Action.APPROVE, human, lookup, version, reason, null, key, ids);
            return APPROVAL;
        }

        @Override public UUID reject(AuthenticatedSession human, UUID lookup, long version, String reason,
                                     String key, RequestIds ids) throws SQLException {
            record(Action.REJECT, human, lookup, version, reason, REASON, key, ids);
            return REJECTION;
        }

        private void record(Action action, AuthenticatedSession human, UUID lookup, long version,
                            String reason, String expectedReason, String key, RequestIds ids) throws SQLException {
            assertEquals(ISSUER, human.human().issuer());
            assertEquals("synthetic-human", human.human().subject());
            assertNotNull(human.key());
            assertEquals(REQUEST, lookup);
            assertEquals(expectedReason, reason);
            assertEquals(KEY, key);
            assertEquals("synthetic-request", ids.requestId());
            assertDoesNotThrow(() -> UUID.fromString(ids.traceId()));
            actions.add(action);
            sequence = version;
            if (failure instanceof RuntimeException error) throw error;
            if (failure instanceof SQLException error) throw error;
            assertEquals(0, version);
        }
    }
}
