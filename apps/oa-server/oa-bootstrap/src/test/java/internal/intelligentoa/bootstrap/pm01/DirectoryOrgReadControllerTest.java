package internal.intelligentoa.bootstrap.pm01;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.organization.DirectoryReadPort;
import internal.intelligentoa.organization.DirectoryReadPort.Entry;
import internal.intelligentoa.organization.DirectoryReadPort.Kind;
import internal.intelligentoa.organization.DirectoryReadPort.Page;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Test;
import org.springframework.beans.BeansException;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import tools.jackson.databind.json.JsonMapper;

class DirectoryOrgReadControllerTest {
    private static final String ORGS = "/api/v1/orgs", PEOPLE = "/api/v1/people";
    private static final String FLAG = "oa.directory.org-read.enabled";
    private static final String ISSUER = "https://issuer.example.invalid/realms/synthetic";
    private static final String KEY_ID = "pm04-fixture-rsa";
    private static final Instant NOW = Instant.parse("2026-12-30T10:15:30Z");
    private static final Instant EXPIRES = NOW.plusSeconds(90);
    private static final KeyPair SIGNING_PAIR = signingPair();
    private static final String AUTH = "Bearer " + accessToken();
    private static final String INTERNAL = "synthetic-private-diagnostic";
    private static final String CURSOR = "a".repeat(32);
    private static final UUID DEPARTMENT = new UUID(0, 1);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Test void disabledAndUnsetDoNotRegisterOrAttestEvenWithAProvider() throws Exception {
        for (Map<String, Object> properties : List.of(Map.<String, Object>of(), Map.<String, Object>of(FLAG, "false"))) {
            try (var context = context(properties)) {
                singleton(context, "testRuntime", (DirectoryOrgReadRuntime) () -> fail("Attestation called while disabled"));
                context.refresh();
                assertTrue(context.getBeansOfType(DirectoryOrgReadController.class).isEmpty());
                var mvc = MockMvcBuilders.webAppContextSetup(context).build();
                assertEquals(404, mvc.perform(get(ORGS)).andReturn().getResponse().getStatus());
                assertEquals(404, mvc.perform(get(PEOPLE)).andReturn().getResponse().getStatus());
            }
        }
    }

    @Test void optInRequiresBothTheVerifiedAuthenticationBeanAndExplicitAttestation() {
        try (var context = enabled()) {
            singleton(context, "testAuthentication", authentication());
            // Even a public read-port bean must not be auto-discovered as an attested deployment.
            singleton(context, "unqualifiedReadPort", new DirectoryReadPort() {
                @Override public Page readOrganizations(AuthenticatedSession who, int size, String cursor) {
                    return fail("Unexpected org read");
                }
                @Override public Page readPeople(AuthenticatedSession who, int size, String cursor) {
                    return fail("Unexpected person read");
                }
            });
            var error = assertThrows(BeansException.class, context::refresh);
            assertTrue(error.getMessage().contains("DirectoryOrgReadRuntime"));
        }
        try (var context = enabled()) {
            singleton(context, "testRuntime", (DirectoryOrgReadRuntime) () -> fail("Missing authentication"));
            var error = assertThrows(BeansException.class, context::refresh);
            assertTrue(error.getMessage().contains("Pm01Authentication"));
        }
    }

    @Test void absentOrFailedAttestationAbortsStartupWithoutDisclosingItsCause() {
        for (DirectoryOrgReadRuntime runtime : List.<DirectoryOrgReadRuntime>of(
                () -> null, () -> { throw new IllegalStateException(INTERNAL); })) {
            try (var context = enabled()) {
                singleton(context, "testAuthentication", authentication());
                singleton(context, "testRuntime", runtime);
                var error = assertThrows(BeansException.class, context::refresh);
                var rootCause = error.getMostSpecificCause();
                assertEquals("PM-04 directory runtime is not attested", rootCause.getMessage());
                assertNull(rootCause.getCause());
                assertFalse(error.getMessage().contains(INTERNAL));
            }
        }
    }

    @Test void unsignedLoopbackAuthenticationFailsBeforeRuntimeAttestation() {
        try (var context = enabled()) {
            singleton(context, "testAuthentication", new Pm01Authentication(
                    token -> fail("Authentication during startup"), ISSUER, "oa-api", "oa-web"));
            singleton(context, "testRuntime", (DirectoryOrgReadRuntime) () -> fail("Attestation for unsigned route"));
            var failure = assertThrows(BeansException.class, context::refresh).getMostSpecificCause();
            assertEquals("PM-04 requires signed access token verification", failure.getMessage());
        }
    }

    @Test void unsignedOrMismatchedBearerNeverReachesTheDirectoryReader() throws Exception {
        try (var context = enabled()) {
            singleton(context, "testAuthentication", authentication("mismatched-live-subject"));
            singleton(context, "testRuntime", (DirectoryOrgReadRuntime) () ->
                    (who, size, cursor) -> fail("Unverified bearer reached directory"));
            context.refresh();
            var mvc = MockMvcBuilders.webAppContextSetup(context).build();
            for (var authorization : List.of("Bearer synthetic-active", AUTH)) {
                var response = mvc.perform(get(ORGS + "?pageSize=1&cursor=" + CURSOR)
                        .header("Authorization", authorization)).andReturn().getResponse();
                assertEquals(401, response.getStatus());
                assertRejection(response, "AUTH_REQUIRED");
            }
        }
    }

    @Test void registersOnlyOrgGetAndDelegatesTheFixedBearerAndPageContract() throws Exception {
        var attestations = new AtomicInteger();
        var reads = new AtomicInteger();
        try (var context = enabled()) {
            singleton(context, "testAuthentication", authentication());
            singleton(context, "testRuntime", (DirectoryOrgReadRuntime) () -> {
                attestations.incrementAndGet();
                return (who, size, cursor) -> {
                    reads.incrementAndGet();
                    assertEquals(ISSUER, who.human().issuer());
                    assertEquals("synthetic-human", who.human().subject());
                    assertNotNull(who.key());
                    assertEquals(1, size);
                    assertEquals(CURSOR, cursor);
                    return new Page(List.of(new Entry(Kind.DEPARTMENT, DEPARTMENT, "Synthetic department")), null);
                };
            });
            context.refresh();
            assertEquals(1, attestations.get());
            var mvc = MockMvcBuilders.webAppContextSetup(context).build();
            assertEquals(404, mvc.perform(get(PEOPLE).header("Authorization", AUTH)).andReturn().getResponse().getStatus());
            assertEquals(405, mvc.perform(post(ORGS).header("Authorization", AUTH)).andReturn().getResponse().getStatus());
            assertEquals(400, mvc.perform(head(ORGS).header("Authorization", AUTH)).andReturn().getResponse().getStatus());
            var missing = mvc.perform(get(ORGS).header("Cookie", "session=synthetic"))
                    .andReturn().getResponse();
            assertEquals(401, missing.getStatus());
            assertEquals("Bearer", missing.getHeader("WWW-Authenticate"));
            assertRejection(missing, "AUTH_REQUIRED");
            for (var injectedScope : List.of("companyId", "tenantId")) {
                var injection = mvc.perform(get(ORGS + "?pageSize=1&" + injectedScope + "=" + DEPARTMENT)
                        .header("Authorization", AUTH)).andReturn().getResponse();
                assertEquals(400, injection.getStatus());
                assertRejection(injection, "INVALID_REQUEST");
                assertEquals(0, reads.get());
            }

            var result = mvc.perform(get(ORGS + "?pageSize=1&cursor=" + CURSOR).header("Authorization", AUTH)
                    .header("X-Request-Id", "synthetic-r1")).andReturn().getResponse();
            assertEquals(200, result.getStatus());
            assertEquals("no-store", result.getHeader("Cache-Control"));
            var body = JSON.readTree(result.getContentAsByteArray());
            assertEquals(4, body.size());
            assertEquals("synthetic-r1", body.get("requestId").stringValue());
            assertDoesNotThrow(() -> UUID.fromString(body.get("traceId").stringValue()));
            assertEquals(1, body.get("data").size());
            var row = body.get("data").get(0);
            assertEquals(3, row.size());
            assertEquals("DEPARTMENT", row.get("kind").stringValue());
            assertEquals(DEPARTMENT.toString(), row.get("id").stringValue());
            assertEquals("Synthetic department", row.get("name").stringValue());
            assertEquals(1, body.get("meta").size());
            assertTrue(body.get("meta").get("cursor").isNull());
            assertEquals(1, reads.get());
            assertEquals(1, attestations.get());
        }
    }

    @Test void currentDenialAndRuntimeFailureNeverReturnDataOrDiagnostic() throws Exception {
        try (var context = enabled()) {
            singleton(context, "testAuthentication", authentication());
            singleton(context, "testRuntime", (DirectoryOrgReadRuntime) () -> (who, size, cursor) -> {
                if (cursor != null) throw new Failure(ErrorCode.ACCESS_DENIED);
                throw new SQLException(INTERNAL);
            });
            context.refresh();
            var mvc = MockMvcBuilders.webAppContextSetup(context).build();
            var denied = mvc.perform(get(ORGS + "?cursor=" + CURSOR).header("Authorization", AUTH)).andReturn().getResponse();
            assertEquals(403, denied.getStatus());
            assertRejection(denied, "ACCESS_DENIED");
            var failed = mvc.perform(get(ORGS).header("Authorization", AUTH)).andReturn().getResponse();
            assertEquals(503, failed.getStatus());
            assertRejection(failed, "DEPENDENCY_UNAVAILABLE");
        }
    }

    @Test void aPreviouslyUsableCursorCannotReachTheDirectoryAfterLiveSessionRevocation() throws Exception {
        var active = new AtomicBoolean(true);
        var reads = new AtomicInteger();
        try (var context = enabled()) {
            singleton(context, "testAuthentication", authentication("synthetic-human", active::get));
            singleton(context, "testRuntime", (DirectoryOrgReadRuntime) () -> (who, size, cursor) -> {
                reads.incrementAndGet();
                assertEquals(1, size);
                if (cursor == null) {
                    return new Page(List.of(new Entry(Kind.DEPARTMENT, DEPARTMENT, "Synthetic department")), CURSOR);
                }
                assertEquals(CURSOR, cursor);
                return new Page(List.of(new Entry(Kind.COMPANY, new UUID(0, 2), "Synthetic company")), null);
            });
            context.refresh();
            var mvc = MockMvcBuilders.webAppContextSetup(context).build();
            var first = mvc.perform(get(ORGS + "?pageSize=1").header("Authorization", AUTH)).andReturn().getResponse();
            assertEquals(200, first.getStatus());
            var cursor = JSON.readTree(first.getContentAsByteArray()).get("meta").get("cursor").stringValue();
            assertEquals(CURSOR, cursor);

            var continuation = ORGS + "?pageSize=1&cursor=" + cursor;
            var allowed = mvc.perform(get(continuation).header("Authorization", AUTH)).andReturn().getResponse();
            assertEquals(200, allowed.getStatus());
            assertEquals(2, reads.get());

            active.set(false);
            var revoked = mvc.perform(get(continuation).header("Authorization", AUTH)).andReturn().getResponse();
            assertEquals(401, revoked.getStatus());
            assertRejection(revoked, "AUTH_REQUIRED");
            assertEquals(2, reads.get());
        }
    }

    @Test void continuationIsRejectedWhenBearerExpiresDuringActiveIntrospection() throws Exception {
        var clock = new FixtureClock(EXPIRES.minusNanos(1));
        var introspections = new AtomicInteger();
        var reads = new AtomicInteger();
        var session = new AtomicReference<AuthenticatedSession>();
        var refreshedExpiry = EXPIRES.plusSeconds(90);
        var refreshedToken = accessToken(EXPIRES, refreshedExpiry);
        var authentication = new Pm01Authentication(token -> {
            int call = introspections.incrementAndGet();
            assertEquals(call < 3 ? AUTH.substring(7) : refreshedToken, token);
            // The provider still reports active even though the old bearer expires while we await its answer.
            if (call == 2) clock.at = EXPIRES;
            return livePrincipal("synthetic-human", true, call < 3 ? EXPIRES : refreshedExpiry);
        }, ISSUER, "oa-api", "oa-web",
                Optional.of(new Pm01SignedAccessToken((RSAPublicKey) SIGNING_PAIR.getPublic(), KEY_ID)), clock);
        try (var context = enabled()) {
            singleton(context, "testAuthentication", authentication);
            singleton(context, "testRuntime", (DirectoryOrgReadRuntime) () -> (who, size, cursor) -> {
                assertEquals(1, size);
                if (reads.incrementAndGet() == 1) {
                    assertNull(cursor);
                    session.set(who);
                    return new Page(List.of(new Entry(Kind.COMPANY, new UUID(0, 2), "Synthetic company")), CURSOR);
                }
                assertEquals(session.get(), who);
                assertEquals(CURSOR, cursor);
                return new Page(List.of(new Entry(Kind.DEPARTMENT, DEPARTMENT, "Synthetic department")), null);
            });
            context.refresh();
            var mvc = MockMvcBuilders.webAppContextSetup(context).build();
            var first = mvc.perform(get(ORGS + "?pageSize=1").header("Authorization", AUTH)).andReturn().getResponse();
            assertEquals(200, first.getStatus());
            String cursor = JSON.readTree(first.getContentAsByteArray()).get("meta").get("cursor").stringValue();
            assertEquals(CURSOR, cursor);
            assertEquals(1, introspections.get());
            assertEquals(1, reads.get());

            String continuation = ORGS + "?pageSize=1&cursor=" + cursor;
            var expired = mvc.perform(get(continuation).header("Authorization", AUTH)).andReturn().getResponse();
            assertEquals(401, expired.getStatus());
            assertEquals("Bearer", expired.getHeader("WWW-Authenticate"));
            assertRejection(expired, "AUTH_REQUIRED");
            assertEquals(EXPIRES, clock.instant());
            assertEquals(2, introspections.get());
            assertEquals(1, reads.get(), "expiry at the provider response must stop before the organization read port");

            var refreshed = mvc.perform(get(continuation).header("Authorization", "Bearer " + refreshedToken))
                    .andReturn().getResponse();
            assertEquals(200, refreshed.getStatus());
            var body = JSON.readTree(refreshed.getContentAsByteArray());
            assertEquals(DEPARTMENT.toString(), body.get("data").get(0).get("id").stringValue());
            assertTrue(body.get("meta").get("cursor").isNull());
            assertEquals(3, introspections.get());
            assertEquals(2, reads.get());
        }
    }

    private static void assertRejection(MockHttpServletResponse response, String code) {
        assertEquals("no-store", response.getHeader("Cache-Control"));
        var body = JSON.readTree(response.getContentAsByteArray());
        assertEquals(3, body.size());
        assertEquals(code, body.get("error").get("code").stringValue());
        assertFalse(body.has("data"));
        assertFalse(body.has("meta"));
        assertFalse(body.toString().contains(INTERNAL));
    }

    private static AnnotationConfigWebApplicationContext enabled() {
        return context(Map.of(FLAG, "true"));
    }

    private static AnnotationConfigWebApplicationContext context(Map<String, Object> properties) {
        var context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("syntheticProperties", properties));
        context.register(Mvc.class);
        return context;
    }

    private static void singleton(AnnotationConfigWebApplicationContext context, String name, Object bean) {
        context.addBeanFactoryPostProcessor(factory -> factory.registerSingleton(name, bean));
    }

    private static Pm01Authentication authentication() {
        return authentication("synthetic-human");
    }

    private static Pm01Authentication authentication(String liveSubject) {
        return authentication(liveSubject, () -> true);
    }

    private static Pm01Authentication authentication(String liveSubject, BooleanSupplier active) {
        return new Pm01Authentication(token -> livePrincipal(liveSubject, active.getAsBoolean(), EXPIRES),
                ISSUER, "oa-api", "oa-web",
                Optional.of(new Pm01SignedAccessToken((RSAPublicKey) SIGNING_PAIR.getPublic(), KEY_ID)),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static DefaultOAuth2AuthenticatedPrincipal livePrincipal(String subject, boolean active, Instant expires) {
        return new DefaultOAuth2AuthenticatedPrincipal("synthetic", Map.of("active", active, "iss", ISSUER,
                "sub", subject, "sid", "synthetic-session", "azp", "oa-web",
                "aud", List.of("oa-api"), "exp", expires), List.of());
    }

    private static final class FixtureClock extends Clock {
        private Instant at;
        FixtureClock(Instant at) { this.at = at; }
        @Override public Instant instant() { return at; }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) {
            if (!ZoneOffset.UTC.equals(zone)) throw new UnsupportedOperationException("This fixture only supports UTC");
            return this;
        }
    }

    private static KeyPair signingPair() {
        try {
            var generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException(failure);
        }
    }

    private static String accessToken() { return accessToken(NOW, EXPIRES); }

    private static String accessToken(Instant issued, Instant expires) {
        var header = """
                {"alg":"RS256","typ":"JWT","kid":"%s"}
                """.formatted(KEY_ID);
        var payload = """
                {"iss":"%s","sub":"synthetic-human","sid":"synthetic-session","aud":"oa-api",
                 "azp":"oa-web","typ":"Bearer","iat":%d,"exp":%d}
                """.formatted(ISSUER, issued.getEpochSecond(), expires.getEpochSecond());
        try {
            var encoding = Base64.getUrlEncoder().withoutPadding();
            var input = encoding.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                    + encoding.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
            var signer = Signature.getInstance("SHA256withRSA");
            signer.initSign(SIGNING_PAIR.getPrivate());
            signer.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + encoding.encodeToString(signer.sign());
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException(failure);
        }
    }

    @EnableWebMvc
    @ComponentScan(basePackageClasses = DirectoryOrgReadController.class, useDefaultFilters = false,
            includeFilters = @ComponentScan.Filter(type = FilterType.ASSIGNABLE_TYPE, classes = DirectoryOrgReadController.class))
    static class Mvc {}
}
