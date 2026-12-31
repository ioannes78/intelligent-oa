package internal.intelligentoa.bootstrap.pm01;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityContextService.ContextView;
import internal.intelligentoa.identity.IdentityContextService.ProfileView;
import internal.intelligentoa.identity.IdentityDirectory.Appointment;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class Pm01ControllerTest {
    private static final String PROFILE = "/api/v1/me";
    private static final String SWITCH = PROFILE + "/context";
    private static final String ISSUER = "https://id.example.invalid/realms/synthetic";
    private static final UUID ID = UUID.fromString("11111111-0000-4000-8000-000000000061");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Appointment APPOINTMENT = new Appointment(ID, UUID.randomUUID(), "Synthetic company",
            UUID.randomUUID(), "Synthetic department", UUID.randomUUID(), "Synthetic position", false);
    private MockMvc mvc;
    private FakeOps ops;

    @BeforeEach
    void setup() {
        var authentication = new Pm01Authentication(token -> {
            if (token.equals("provider-down")) throw new OAuth2IntrospectionException("private test message");
            if (!token.equals("synthetic-active")) throw new BadOpaqueTokenException("private test message");
            return new DefaultOAuth2AuthenticatedPrincipal("syn", Map.of("active", true, "iss", ISSUER,
                    "sub", "synthetic-person", "sid", "session-one", "azp", "oa-web",
                    "aud", List.of("oa-api"), "exp", Instant.now().plusSeconds(90)), List.of());
        }, ISSUER, "oa-api", "oa-web");
        ops = new FakeOps();
        mvc = MockMvcBuilders.standaloneSetup(new Pm01Controller(authentication, ops)).build();
    }

    @Test
    void disabledByDefaultAndNoAuthorityBean() {
        try (var context = new AnnotationConfigApplicationContext(Pm01Controller.class, Pm01Configuration.class)) {
            assertTrue(context.getBeansOfType(Pm01Controller.class).isEmpty());
            assertTrue(context.getBeansOfType(Pm01Controller.Operations.class).isEmpty());
            assertTrue(context.getBeansOfType(internal.intelligentoa.identity.IdentityContextService.SelfServicePolicy.class).isEmpty());
        }
    }

    @Test
    void enablingWithoutTrustedConfigurationFailsClosed() {
        try (var context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("synthetic",
                    Map.of("oa.pm01.enabled", "true")));
            context.register(Pm01Controller.class, Pm01Configuration.class);
            assertThrows(org.springframework.beans.BeansException.class, context::refresh);
        }
    }

    @Test
    void authorizedConfigurationWiresJdbcAuthorityWithoutOpeningDatabaseConnection() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var key = Base64.getEncoder().encodeToString(generator.generateKeyPair().getPublic().getEncoded());
        try (var context = new AnnotationConfigApplicationContext()) {
            var properties = validProperties();
            properties.put("oa.pm01.signature.key-id", "synthetic-key");
            properties.put("oa.pm01.signature.public-key-spki", key);
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("synthetic", properties));
            context.register(Pm01Controller.class, Pm01Configuration.class);
            context.refresh();
            assertInstanceOf(internal.intelligentoa.identity.JdbcPm01Authority.class, context.getBean(
                    internal.intelligentoa.identity.IdentityContextService.SelfServicePolicy.class));
            var pool = context.getBean(com.zaxxer.hikari.HikariDataSource.class);
            assertEquals(0, pool.getHikariPoolMXBean().getTotalConnections());
            assertTrue(context.getBean(Pm01Controller.class) != null);
            var settings = context.getBean(Pm01Configuration.Settings.class);
            assertFalse(settings.toString().contains("synthetic-secret"));
            assertFalse(settings.toString().contains("synthetic-password"));
            assertFalse(settings.toString().contains(key));
            assertTrue(settings.verifier().isPresent());
        }
    }

    @Test
    void onlyExplicitLoopbackCanRunWithoutAPinAndPartialPinAlwaysFails() {
        var props = validProperties();
        var env = new org.springframework.core.env.StandardEnvironment();
        env.getPropertySources().addFirst(new MapPropertySource("synthetic", props));
        var factory = new Pm01Configuration();
        assertThrows(IllegalArgumentException.class, () -> factory.pm01Settings(env));
        props.put("oa.pm01.loopback-lab", "true");
        props.put("oa.pm01.issuer", "http://127.0.0.1:8081/realms/synthetic");
        props.put("oa.pm01.db.host", "127.0.0.1");
        props.put("server.address", "0.0.0.0");
        assertThrows(IllegalArgumentException.class, () -> factory.pm01Settings(env));
        props.put("server.address", "127.0.0.1");
        assertTrue(factory.pm01Settings(env).verifier().isEmpty());
        props.put("oa.pm01.signature.key-id", "synthetic-key");
        assertThrows(IllegalArgumentException.class, () -> factory.pm01Settings(env));
        props.put("oa.pm01.signature.public-key-spki", "invalid-key-material");
        var invalid = assertThrows(IllegalArgumentException.class, () -> factory.pm01Settings(env));
        assertEquals("Invalid or incomplete PM-01 configuration", invalid.getMessage());
        assertNull(invalid.getCause());
    }

    private static HashMap<String, Object> validProperties() {
        return new HashMap<>(Map.ofEntries(
                Map.entry("oa.pm01.enabled", "true"), Map.entry("oa.pm01.issuer", ISSUER),
                Map.entry("oa.pm01.audience", "oa-api"), Map.entry("oa.pm01.human-client-id", "oa-web"),
                Map.entry("oa.pm01.introspection-client-id", "oa-check"),
                Map.entry("oa.pm01.introspection-client-secret", "synthetic-secret"),
                Map.entry("oa.pm01.tenant-id", ID.toString()), Map.entry("oa.pm01.db.host", "db.example.invalid"),
                Map.entry("oa.pm01.db.port", "5432"), Map.entry("oa.pm01.db.name", "synthetic"),
                Map.entry("oa.pm01.db.password", "synthetic-password")));
    }

    @Test
    void requestIdentityAndCookiesDoNotAuthenticate() throws Exception {
        var result = mvc.perform(get(PROFILE).header("X-User", "syn").header("X-Tenant-Id", ID)
                .cookie(new jakarta.servlet.http.Cookie("session", "synthetic-active"))).andReturn();
        assertEquals(401, result.getResponse().getStatus());
        assertEquals("Bearer", result.getResponse().getHeader("WWW-Authenticate"));
        assertEquals("AUTH_REQUIRED", body(result).path("error").path("code").stringValue());
        assertEquals(0, ops.calls);
    }

    @Test
    void profileReturnsAllowlistedFieldsAndNeverTrustsClientTrace() throws Exception {
        var result = mvc.perform(get(PROFILE).header("Authorization", "Bearer synthetic-active")
                .header("X-Request-Id", "client-123").header("X-Trace-Id", "fake-trace")
                .header("X-Tenant-Id", ID)).andReturn();
        assertEquals(200, result.getResponse().getStatus());
        assertEquals("no-store", result.getResponse().getHeader("Cache-Control"));
        var response = body(result);
        assertEquals("client-123", response.path("requestId").stringValue());
        assertNotEquals("fake-trace", response.path("traceId").stringValue());
        assertTrue(response.path("data").path("context").isNull());
        assertFalse(response.path("data").has("accountId"));
        assertEquals(ID.toString(), response.path("data").path("appointments").get(0).path("appointmentId").stringValue());
        assertEquals("synthetic-person", ops.session.human().subject());
    }

    @Test
    void switchPreservesReviewedCommandPreconditions() throws Exception {
        var result = mvc.perform(command("{\"appointmentId\":\""+ID+"\",\"expectedRowVersion\":3}")
                .header("If-Match", "\"3\"")).andReturn();
        assertEquals(200, result.getResponse().getStatus());
        assertEquals(4L, body(result).path("data").path("rowVersion").longValue());
        assertEquals("cmd-01", ops.key);
        assertEquals(ID, ops.requested);
        assertEquals(3L, ops.expected);
    }

    @Test
    void switchRejectsUnknownDuplicateOversizeAndConflictingInputs() throws Exception {
        String prefix = "{\"appointmentId\":\""+ID+"\"";
        for (String input : List.of(prefix+",\"tenantId\":\"other\",\"expectedRowVersion\":0}",
                prefix+",\"appointmentId\":\""+ID+"\",\"expectedRowVersion\":0}",
                prefix+",\"expectedRowVersion\":0} {}",prefix+",\"expectedRowVersion\":null}",
                prefix+",\"expectedRowVersion\":0.0}",prefix+",\"expectedRowVersion\":-1}",
                prefix+",\"expectedRowVersion\":9007199254740992}"," ".repeat(4097))) {
            var result = mvc.perform(command(input)).andReturn();
            assertEquals(400,result.getResponse().getStatus());
            assertEquals("INVALID_REQUEST",body(result).path("error").path("code").stringValue());
        }
        assertEquals(400,mvc.perform(command(prefix+",\"expectedRowVersion\":1}").header("If-Match", "\"0\""))
                .andReturn().getResponse().getStatus());
        assertEquals(400,mvc.perform(command(prefix+"}").header("If-Match", "\"0\"", "\"1\""))
                .andReturn().getResponse().getStatus());
        assertEquals(0, ops.calls);
    }

    @Test
    void domainAndProviderFailuresAreSafeAndDoNotLeakSecrets() throws Exception {
        ops.failure = ApiProtocol.ErrorCode.VERSION_CONFLICT;
        var result = mvc.perform(command("{\"appointmentId\":\""+ID+"\",\"expectedRowVersion\":0}")).andReturn();
        assertEquals(409,result.getResponse().getStatus());
        assertEquals("VERSION_CONFLICT",body(result).path("error").path("code").stringValue());
        result = mvc.perform(get(PROFILE).header("Authorization", "Bearer provider-down")).andReturn();
        assertEquals(503,result.getResponse().getStatus());
        assertFalse(result.getResponse().getContentAsString().contains("private test message"));
        assertFalse(result.getResponse().getContentAsString().contains("provider-down"));
    }

    @Test
    void wireIntrospectionRejectsInvalidTypesAndIneligibleTokenKinds() {
        String active = "\"active\":true,\"exp\":1900000000,\"typ\":\"Bearer\",\"iss\":\""+ISSUER
                +"\",\"sub\":\"human\",\"sid\":\"session\",\"aud\":\"oa-api\",\"azp\":\"oa-web\"";
        var decoded = FixedIssuerIntrospector.decode(bytes("{"+active+"}"));
        assertEquals(List.of("oa-api"), decoded.getAttribute("aud"));
        assertInstanceOf(Instant.class, decoded.getAttribute("exp"));
        assertThrows(BadOpaqueTokenException.class, () -> FixedIssuerIntrospector.decode(bytes("{\"active\":false}")));
        assertThrows(BadOpaqueTokenException.class, () -> FixedIssuerIntrospector.decode(bytes("{"+active.replace("Bearer","Refresh")+"}")));
        assertThrows(OAuth2IntrospectionException.class, () -> FixedIssuerIntrospector.decode(bytes("{"+active.replace("true","\"true\"")+"}")));
        assertThrows(OAuth2IntrospectionException.class, () -> FixedIssuerIntrospector.decode(bytes("{"+active+",\"active\":true}")));
    }

    private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder command(String input) {
        return post(SWITCH).header("Authorization", "Bearer synthetic-active").header("Idempotency-Key", "cmd-01")
                .contentType(MediaType.APPLICATION_JSON).content(input);
    }

    private static JsonNode body(MvcResult result) throws Exception { return JSON.readTree(result.getResponse().getContentAsByteArray()); }
    private static byte[] bytes(String input) { return input.getBytes(StandardCharsets.UTF_8); }

    private static final class FakeOps implements Pm01Controller.Operations {
        private AuthenticatedSession session;
        private UUID requested;
        private long expected;
        private String key;
        private int calls;
        private ApiProtocol.ErrorCode failure;
        @Override public ProfileView profile(AuthenticatedSession s, RequestIds ids) {
            ++calls;
            session = s;
            return new ProfileView(List.of(APPOINTMENT),null,0);
        }
        @Override public ContextView select(AuthenticatedSession s, UUID appointment, long version, String commandKey,
                                            RequestIds ids) {
            ++calls;
            if (failure != null) throw new ApiProtocol.Failure(failure);
            requested = appointment;
            expected = version;
            key = commandKey;
            return new ContextView(APPOINTMENT,version+1);
        }
    }
}
