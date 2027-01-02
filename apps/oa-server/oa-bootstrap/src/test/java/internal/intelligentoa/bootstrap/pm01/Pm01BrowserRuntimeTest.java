package internal.intelligentoa.bootstrap.pm01;

import static org.junit.jupiter.api.Assertions.*;

import jakarta.servlet.Filter;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import org.junit.jupiter.api.Test;
import org.springframework.beans.BeansException;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

final class Pm01BrowserRuntimeTest {
    private static final String ORIGIN = "https://oa.example.invalid:8443";
    private static final String ISSUER = "https://identity.example.invalid/realms/synthetic";
    static final String LOOPBACK_ORIGIN = "https://127.0.0.1:8443";
    static final String LOOPBACK_ISSUER = "https://127.0.0.1:9443/realms/synthetic";
    private static final String PROFILE_MFA = "oa.pm01.web.profile-mfa.";

    @Test void defaultOffAndExplicitEnableWithoutSettingsOrSdkFailsClosed() {
        try (var context = new AnnotationConfigApplicationContext(Pm01BrowserRuntime.class, Pm01BrowserController.class)) {
            assertTrue(context.getBeansOfType(Pm01BrowserRuntime.class).isEmpty());
            assertTrue(context.getBeansOfType(Pm01BrowserController.class).isEmpty());
            assertFalse(context.containsBean("pm01BrowserLoginFilter"));
            assertFalse(org.springframework.util.ClassUtils.isPresent(
                    "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration",
                    context.getClassLoader()));
        }
        try (var context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("synthetic", Map.of("oa.pm01.web.enabled", "true")));
            context.register(Pm01BrowserRuntime.class, Pm01BrowserController.class);
            assertThrows(BeansException.class, context::refresh);
        }
    }

    @Test void explicitEnableWithVerifiedSdkAndNamedPm01PortsAssemblesWithoutStartingServletContainer() throws Exception {
        try (var context = new AnnotationConfigApplicationContext()) {
            var mock = env().withProperty("oa.pm01.web.enabled", "true");
            context.getEnvironment().getPropertySources().addFirst(mock.getPropertySources().get("mockProperties"));
            context.getBeanFactory().registerSingleton("pm01Settings", signed());
            context.getBeanFactory().registerSingleton("pm01Authentication", new Pm01Authentication(t -> fail("no outbound request"),
                    ISSUER, "synthetic-audience", "synthetic-human"));
            context.getBeanFactory().registerSingleton("pm01Operations", new EmptyOperations());
            context.register(Pm01BrowserRuntime.class, Pm01BrowserController.class, Pm01ProviderLogoutController.class);
            context.refresh();
            var local = context.getBean(Pm01BrowserController.class);
            assertNotNull(local);
            assertTrue(context.getBeansOfType(Pm01ProviderLogoutController.class).isEmpty());
            assertTrue(context.getBeansOfType(Pm01LogoutTransactions.class).isEmpty());
            var mvc = MockMvcBuilders.standaloneSetup(local).build();
            assertEquals(404, mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                    .post(Pm01ProviderLogoutController.START)).andReturn().getResponse().getStatus());
            assertEquals(404, mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                    .get(Pm01ProviderLogoutController.RETURN)).andReturn().getResponse().getStatus());
            var registration = context.getBean("pm01BrowserLoginFilter", org.springframework.boot.web.servlet.FilterRegistrationBean.class);
            assertEquals(Set.of(Pm01BrowserRuntime.LOGIN, Pm01BrowserRuntime.CALLBACK), Set.copyOf(registration.getUrlPatterns()));
        }
    }

    @Test void providerLogoutNeedsBothOptInsAndRejectsUnsafeRequestLogging() throws Exception {
        try (var off = new AnnotationConfigApplicationContext()) {
            off.getEnvironment().getPropertySources().addFirst(new MapPropertySource("synthetic", Map.of(
                    "oa.pm01.web.provider-logout.enabled", "true")));
            off.register(Pm01BrowserRuntime.class, Pm01ProviderLogoutController.class);
            off.refresh();
            assertTrue(off.getBeansOfType(Pm01ProviderLogoutController.class).isEmpty());
            assertTrue(off.getBeansOfType(Pm01LogoutTransactions.class).isEmpty());
        }
        for (var log : Set.of("server.tomcat.accesslog.enabled", "spring.mvc.log-request-details")) {
            try (var context = providerContext(env().withProperty(log, "true"))) {
                assertThrows(BeansException.class, context::refresh);
            }
        }
        try (var context = providerContext(env())) {
            context.refresh();
            var mvc = MockMvcBuilders.standaloneSetup(context.getBean(Pm01ProviderLogoutController.class)).build();
            assertNotNull(context.getBean(Pm01LogoutTransactions.class));
            assertEquals(403, mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                    .post(Pm01ProviderLogoutController.START)).andReturn().getResponse().getStatus());
            assertEquals(400, mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                    .get(Pm01ProviderLogoutController.RETURN)).andReturn().getResponse().getStatus());
        }
    }

    @Test void browserProfileMfaOptInAssemblesOnlyWithCompleteLoopbackSettings() throws Exception {
        var valid = profileMfaEnv().withProperty("oa.pm01.web.enabled", "true");
        var pm01 = signed(LOOPBACK_ISSUER);
        try (var context = browserContext(valid, pm01)) {
            context.refresh();
            assertNotNull(context.getBean(Pm01BrowserController.class));
        }
        for (var change : Map.of(
                PROFILE_MFA + "enabled", "tru",
                PROFILE_MFA + "method-families", "pwd=knowledge,pwd=possession",
                PROFILE_MFA + "trusted-acrs", "",
                PROFILE_MFA + "required-families", "knowledge,knowledge",
                PROFILE_MFA + "max-authentication-age-seconds", "0",
                PROFILE_MFA + "max-introspection-age-seconds", "-1",
                "server.address", "0.0.0.0", "oa.pm01.web.origin", ORIGIN).entrySet()) {
            try (var context = browserContext(profileMfaEnv().withProperty("oa.pm01.web.enabled", "true")
                    .withProperty(change.getKey(), change.getValue()), pm01)) {
                var failure = assertThrows(BeansException.class, context::refresh);
                assertEquals("Invalid PM-01 browser profile MFA setup", failure.getMostSpecificCause().getMessage());
            }
        }
        try (var context = browserContext(profileMfaEnv().withProperty("oa.pm01.web.enabled", "true"), signed())) {
            var failure = assertThrows(BeansException.class, context::refresh);
            assertEquals("Invalid PM-01 browser profile MFA setup", failure.getMostSpecificCause().getMessage());
        }
        var incomplete = env().withProperty("oa.pm01.web.enabled", "true").withProperty("server.address", "127.0.0.1")
                .withProperty("oa.pm01.web.origin", LOOPBACK_ORIGIN).withProperty(PROFILE_MFA + "enabled", "true");
        try (var context = browserContext(incomplete, pm01)) {
            var failure = assertThrows(BeansException.class, context::refresh);
            assertEquals("Invalid PM-01 browser profile MFA setup", failure.getMostSpecificCause().getMessage());
        }
    }

    @Test void stepUpIsOffByDefaultAndRequiresMfaTrustedAcrAndSeparateCookieHosts() throws Exception {
        var pm01 = signed(LOOPBACK_ISSUER);
        var toggle = "oa.pm01.web.step-up.enabled";
        var acr = "oa.pm01.web.step-up.acr";
        for (var changes : java.util.List.of(Map.of(), Map.of("oa.pm01.web.origin", LOOPBACK_ORIGIN),
                Map.of(acr, "unknown"), Map.of(PROFILE_MFA + "enabled", "false"),
                Map.of("server.tomcat.accesslog.enabled", "true"))) {
            var settings = profileMfaEnv().withProperty("oa.pm01.web.enabled", "true")
                    .withProperty("oa.pm01.web.origin", "https://localhost:8443")
                    .withProperty(toggle, "true").withProperty(acr, "synthetic-strong");
            for (var change : changes.entrySet()) settings.withProperty((String) change.getKey(), (String) change.getValue());
            try (var context = browserContext(settings, pm01)) {
                if (changes.isEmpty()) {
                    context.refresh();
                    var filter = context.getBean("pm01BrowserLoginFilter", org.springframework.boot.web.servlet.FilterRegistrationBean.class);
                    assertTrue(filter.getUrlPatterns().contains(Pm01SpringOidcLogin.STEP_UP));
                } else {
                    var failure = assertThrows(BeansException.class, context::refresh);
                    assertEquals("Invalid PM-01 browser step-up setup", failure.getMostSpecificCause().getMessage());
                }
            }
        }
    }

    private static AnnotationConfigApplicationContext browserContext(MockEnvironment setup, Pm01Configuration.Settings pm01) {
        var context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getPropertySources().addFirst(setup.getPropertySources().get("mockProperties"));
        context.getBeanFactory().registerSingleton("pm01Settings", pm01);
        context.getBeanFactory().registerSingleton("pm01Authentication", new Pm01Authentication(t -> fail("no outbound request"),
                pm01.issuer().toString(), "synthetic-audience", "synthetic-human"));
        context.getBeanFactory().registerSingleton("pm01Operations", new EmptyOperations());
        context.register(Pm01BrowserRuntime.class, Pm01BrowserController.class);
        return context;
    }

    static MockEnvironment profileMfaEnv() {
        return env().withProperty("server.address", "127.0.0.1").withProperty("oa.pm01.web.origin", LOOPBACK_ORIGIN)
                .withProperty(PROFILE_MFA + "enabled", "true")
                .withProperty(PROFILE_MFA + "trusted-acrs", "synthetic-strong")
                .withProperty(PROFILE_MFA + "method-families", "pwd=knowledge,otp=possession")
                .withProperty(PROFILE_MFA + "required-families", "knowledge,possession")
                .withProperty(PROFILE_MFA + "max-authentication-age-seconds", "300")
                .withProperty(PROFILE_MFA + "max-introspection-age-seconds", "10");
    }

    private static AnnotationConfigApplicationContext providerContext(MockEnvironment setup) throws Exception {
        var context = new AnnotationConfigApplicationContext();
        setup.withProperty("oa.pm01.web.enabled", "true").withProperty("oa.pm01.web.provider-logout.enabled", "true");
        context.getEnvironment().getPropertySources().addFirst(setup.getPropertySources().get("mockProperties"));
        context.getBeanFactory().registerSingleton("pm01Settings", signed());
        context.getBeanFactory().registerSingleton("pm01Authentication", new Pm01Authentication(t -> fail("no outbound request"),
                ISSUER, "synthetic-audience", "synthetic-human"));
        context.getBeanFactory().registerSingleton("pm01Operations", new EmptyOperations());
        context.register(Pm01BrowserRuntime.class, Pm01BrowserController.class, Pm01ProviderLogoutController.class);
        return context;
    }

    @Test void strictCookieAndDirectHttpsConditionsAreRequired() throws Exception {
        var base = env(); var pm01 = signed();
        var web = Pm01BrowserRuntime.settings(base, pm01);
        assertEquals(ORIGIN, web.origin().toString());
        assertEquals(ISSUER, web.issuer());
        for (var state : Map.of("server.forward-headers-strategy", "native", "server.servlet.session.tracking-modes", "url",
                "server.servlet.session.cookie.http-only", "false", "server.servlet.session.cookie.secure", "false",
                "server.servlet.session.cookie.same-site", "none", "server.servlet.session.cookie.path", "/other",
                "server.servlet.session.cookie.domain", "example.invalid", "server.ssl.enabled", "false",
                "oa.pm01.web.session-ttl-seconds", "3601", "oa.pm01.web.origin", "http://oa.example.invalid").entrySet()) {
            var changed = env().withProperty(state.getKey(), state.getValue());
            assertEquals("Invalid PM-01 browser setup", assertThrows(IllegalArgumentException.class,
                    () -> Pm01BrowserRuntime.settings(changed, pm01)).getMessage());
        }
    }

    @Test void filterIsScopedToTwoEntryPathsAndCannotAttachOnBadOriginOrIssuer() throws Exception {
        var web = Pm01BrowserRuntime.settings(env(), signed());
        var clock = Clock.fixed(Instant.parse("2026-12-31T14:00:00Z"), ZoneOffset.UTC);
        var fixture = new Pm01WebSessionBoundary(new Pm01Authentication(t -> { fail("must fail before token use"); return null; },
                ISSUER, "synthetic-audience", "synthetic-human"), new EmptyOperations(), clock);
        var store = new Pm01ServletWebSessions(fixture, clock);
        Filter expected = (a, b, c) -> c.doFilter(a, b);
        var filter = Pm01BrowserRuntime.loginFilter((issuer, origin, human, attach) -> {
            assertEquals(ISSUER, issuer); assertEquals(ORIGIN, origin); assertEquals("synthetic-human", human);
            var req = new MockHttpServletRequest("GET", Pm01BrowserRuntime.CALLBACK);
            assertFalse(attach.attach(req, issuer, "synthetic-sub", "sid", "token", clock.instant().plusSeconds(5)));
            req.setSecure(true); req.setScheme("https"); req.setServerName("oa.example.invalid"); req.setServerPort(8443);
            assertFalse(attach.attach(req, issuer + "/changed", "synthetic-sub", "sid", "token", clock.instant().plusSeconds(5)));
            return expected;
        }, store, web, clock);
        assertSame(expected, filter.getFilter());
        assertEquals(Set.of(Pm01BrowserRuntime.LOGIN, Pm01BrowserRuntime.CALLBACK), Set.copyOf(filter.getUrlPatterns()));
        assertFalse(filter.isAsyncSupported());
    }

    @Test void controllerExposesOnlyFourTechnicalRoutesAndRefusesWrongAuthority() throws Exception {
        var web = Pm01BrowserRuntime.settings(env(), signed());
        // Bad origin must be denied before ever invoking the bridge.
        var mvc = MockMvcBuilders.standaloneSetup(new Pm01BrowserController(null, web)).build();
        for (var path : Set.of(Pm01WebSessionHttp.METADATA_PATH, Pm01WebSessionBoundary.PROFILE_PATH)) {
            var req = org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(path).secure(false);
            assertEquals(403, mvc.perform(req).andReturn().getResponse().getStatus());
        }
        for (var path : Set.of(Pm01WebSessionHttp.LOGOUT_PATH, Pm01WebSessionBoundary.CONTEXT_PATH)) {
            var req = org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(path).secure(false);
            assertEquals(403, mvc.perform(req).andReturn().getResponse().getStatus());
        }
        var bearer = org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/api/v1/me");
        assertEquals(404, mvc.perform(bearer).andReturn().getResponse().getStatus());
    }

    private static MockEnvironment env() {
        return new MockEnvironment().withProperty("oa.pm01.enabled", "true").withProperty("server.ssl.enabled", "true")
                .withProperty("server.forward-headers-strategy", "none")
                .withProperty("server.servlet.session.tracking-modes", "cookie").withProperty("server.servlet.session.cookie.http-only", "true")
                .withProperty("server.servlet.session.cookie.secure", "true").withProperty("server.servlet.session.cookie.same-site", "lax")
                .withProperty("server.servlet.session.cookie.path", "/").withProperty("server.servlet.session.cookie.name", "__Host-OA_PM01")
                .withProperty("oa.pm01.web.origin", ORIGIN)
                .withProperty("oa.pm01.web.session-ttl-seconds", "300");
    }

    private static Pm01Configuration.Settings signed() throws Exception {
        return signed(ISSUER);
    }

    private static Pm01Configuration.Settings signed(String issuer) throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var ver = new Pm01SignedAccessToken((RSAPublicKey) generator.generateKeyPair().getPublic(), "synthetic");
        return new Pm01Configuration.Settings(URI.create(issuer), "synthetic-audience", "synthetic-human", "synthetic-introspection",
                "unused", UUID.fromString("aaaaaaaa-0000-4000-8000-000000000001"), "db.example.invalid", 5432, "synthetic", "unused", false, Optional.of(ver));
    }

    private static final class EmptyOperations implements Pm01Controller.Operations {
        public internal.intelligentoa.identity.IdentityContextService.ProfileView profile(
                internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession s, internal.intelligentoa.common.ApiProtocol.RequestIds ids) {
            return fail("no business call");
        }
        public internal.intelligentoa.identity.IdentityContextService.ContextView select(
                internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession s, UUID a, long v, String k,
                internal.intelligentoa.common.ApiProtocol.RequestIds ids) { return fail("no business call"); }
    }
}
