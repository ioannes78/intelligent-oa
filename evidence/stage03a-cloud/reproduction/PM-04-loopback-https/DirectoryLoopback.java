package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.organization.FixedDirectoryPilot;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.MapPropertySource;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

public final class DirectoryLoopback {
    private static final String ISSUER = "https://fixture.invalid/realms/syn-one";
    private static final String OTHER_ISSUER = "https://fixture.invalid/realms/syn-two";
    private static final String SID = "pm04-http-session";
    private static final Instant NOW = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
    private static final Instant EXPIRES = NOW.plusSeconds(120);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    @Import(DirectoryOrgReadController.class)
    static class Mvc {}

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]);
        String ca = root.resolve("server.crt").toString();
        var reader = FixedDirectoryPilot.connection("pm04_reader", ca, System.getenv("PM04_FIXTURE_READER"));
        var owner = FixedDirectoryPilot.connection("oa_directory_owner", ca, System.getenv("PM04_FIXTURE_OWNER"));
        var directory = new FixedDirectoryPilot(reader);
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var keys = generator.generateKeyPair();
        var active = new AtomicBoolean(true);
        var reached = new AtomicInteger();
        var auth = new Pm01Authentication(token -> new DefaultOAuth2AuthenticatedPrincipal("synthetic",
                Map.of("active", active.get(), "iss", ISSUER, "sub", "synthetic-one", "sid", SID,
                       "azp", "oa-web", "aud", List.of("oa-api"), "exp", EXPIRES), List.of()),
                ISSUER, "oa-api", "oa-web",
                Optional.of(new Pm01SignedAccessToken((RSAPublicKey) keys.getPublic(), "pilot-rsa")),
                Clock.fixed(NOW, ZoneOffset.UTC));
        DirectoryOrgReadRuntime runtime = () -> {
            try (var connection = reader.getConnection()) {
                FixedDirectoryPilot.verifyReader(connection);
            } catch (java.sql.SQLException e) {
                throw new IllegalStateException("Fixture role check failed", e);
            }
            return (human, size, cursor) -> {
                reached.incrementAndGet();
                return directory.readOrganizations(human, size, cursor);
            };
        };
        String bearer = bearer(ISSUER, "synthetic-one", keys.getPrivate());
        String separate = bearer(OTHER_ISSUER, "synthetic-two", keys.getPrivate());
        String session = auth.authenticate(bearer).key().toString();

        var web = new AnnotationConfigWebApplicationContext();
        web.getEnvironment().getPropertySources().addFirst(new MapPropertySource("fixture",
                Map.of("oa.directory.org-read.enabled", "true")));
        web.addBeanFactoryPostProcessor(factory -> {
            factory.registerSingleton("fixtureAuthentication", auth);
            factory.registerSingleton("fixtureDirectoryRuntime", runtime);
        });
        web.register(Mvc.class);

        var tomcat = new Tomcat();
        tomcat.setBaseDir(root.resolve("tomcat").toString());
        var connector = new Connector("org.apache.coyote.http11.Http11NioProtocol");
        connector.setPort(0);
        connector.setScheme("https");
        connector.setSecure(true);
        connector.setProperty("address", "127.0.0.1");
        connector.setProperty("SSLEnabled", "true");
        var ssl = new SSLHostConfig();
        var cert = new SSLHostConfigCertificate(ssl, SSLHostConfigCertificate.Type.RSA);
        cert.setCertificateKeystoreFile(root.resolve("server.p12").toString());
        cert.setCertificateKeystoreType("PKCS12");
        cert.setCertificateKeystorePassword(System.getenv("PM04_FIXTURE_KEYSTORE"));
        ssl.addCertificate(cert);
        connector.addSslHostConfig(ssl);
        tomcat.setConnector(connector);
        var context = tomcat.addContext("", root.toString());
        var servlet = Tomcat.addServlet(context, "directory", new DispatcherServlet(web));
        servlet.setLoadOnStartup(1);
        context.addServletMappingDecoded("/", "directory");

        try {
            tomcat.start();
            check(context.getState().isAvailable(), "Servlet context did not start");
            check(connector.getLocalPort() > 0, "No HTTPS listener");
            System.out.println("PASS loopback HTTPS servlet started with attested fixture reader");
            var client = HttpClient.newBuilder().sslContext(trust(root.resolve("server.crt")))
                    .connectTimeout(Duration.ofSeconds(5)).build();
            String base = "https://127.0.0.1:" + connector.getLocalPort();
            String firstPath = "/api/v1/orgs?pageSize=1";
            String cursor = first(client, base, firstPath, bearer);
            JsonNode second = request(client, base, firstPath + "&cursor=" + cursor, bearer, 200, null);
            check(second.get("data").get(0).get("name").asString().equals("Synthetic department A")
                    && second.get("meta").get("cursor").isNull(), "wrong continuation");
            System.out.println("PASS signed HTTPS first and continuation pages reach fixed JDBC query");

            int before = reached.get();
            request(client, base, firstPath + "&cursor=" + cursor, separate, 401, "AUTH_REQUIRED");
            check(reached.get() == before, "untrusted issuer reached SQL");
            System.out.println("PASS other issuer rejected before JDBC");

            move(owner, session, "061");
            request(client, base, firstPath + "&cursor=" + cursor, bearer, 403, "ACCESS_DENIED");
            move(owner, session, "060");
            request(client, base, firstPath + "&cursor=" + cursor, bearer, 400, "INVALID_REQUEST");
            System.out.println("PASS sibling company and stale cursor after switch-back denied");

            cursor = first(client, base, firstPath, bearer);
            FixedDirectoryPilot.fixtureWrite(owner, "UPDATE pm04_fixture.pilot_grant SET valid_to=clock_timestamp(),revision=revision+1");
            request(client, base, firstPath + "&cursor=" + cursor, bearer, 403, "ACCESS_DENIED");
            System.out.println("PASS grant expiry denies continuation");

            FixedDirectoryPilot.fixtureWrite(owner, "UPDATE pm04_fixture.pilot_grant SET valid_to=now()+interval '10 minutes',revision=revision+1");
            cursor = first(client, base, firstPath, bearer);
            FixedDirectoryPilot.fixtureWrite(owner, "UPDATE pm04_fixture.pilot_grant SET allowed=false,revision=revision+1");
            request(client, base, firstPath + "&cursor=" + cursor, bearer, 403, "ACCESS_DENIED");
            System.out.println("PASS revoked grant denies continuation");

            FixedDirectoryPilot.fixtureWrite(owner, "UPDATE pm04_fixture.pilot_grant SET allowed=true, explicitly_denied=true,revision=revision+1");
            request(client, base, firstPath, bearer, 403, "ACCESS_DENIED");
            System.out.println("PASS explicit deny takes precedence over allow");

            active.set(false);
            before = reached.get();
            request(client, base, firstPath + "&cursor=" + cursor, bearer, 401, "AUTH_REQUIRED");
            check(reached.get() == before, "inactive session reached SQL");
            System.out.println("PASS inactive introspection denies continuation before JDBC");
        } finally {
            tomcat.stop();
            tomcat.destroy();
            web.close();
        }
    }

    private static String first(HttpClient client, String base, String path, String bearer) throws Exception {
        var node = request(client, base, path, bearer, 200, null);
        check(node.size() == 4 && node.get("data").size() == 1 && node.get("meta").size() == 1, "wrong page shape");
        var entry = node.get("data").get(0);
        check(entry.size() == 3 && entry.get("id").isString() && entry.get("kind").asString().equals("COMPANY")
                && entry.get("name").asString().equals("Synthetic company A"), "wrong initial projection");
        return node.get("meta").get("cursor").asString();
    }

    private static JsonNode request(HttpClient client, String base, String path, String bearer, int status, String error) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(8))
                .header("Authorization", "Bearer " + bearer).build();
        var result = client.send(request, HttpResponse.BodyHandlers.ofString());
        check(result.statusCode() == status, "Expected HTTP " + status + ", got " + result.statusCode());
        check(result.headers().firstValue("Cache-Control").orElse("").equals("no-store"), "Missing no-store");
        var node = JSON.readTree(result.body());
        if (error != null) {
            check(!node.has("data") && !node.has("meta") && node.get("error").get("code").asString().equals(error),
                    "Unexpected error response shape or code");
        }
        return node;
    }

    private static void move(org.postgresql.ds.PGSimpleDataSource owner, String session, String suffix) throws Exception {
        FixedDirectoryPilot.fixtureWrite(owner, "UPDATE iam.context_session SET appointment_id='11111111-0000-4000-8000-000000000"
                + suffix + "',row_version=row_version+1 WHERE id='" + session + "'");
    }

    private static SSLContext trust(Path path) throws Exception {
        var store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null);
        try (var pem = Files.newInputStream(path)) {
            store.setCertificateEntry("fixture", CertificateFactory.getInstance("X.509").generateCertificate(pem));
        }
        var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        managers.init(store);
        var ssl = SSLContext.getInstance("TLS");
        ssl.init(null, managers.getTrustManagers(), null);
        return ssl;
    }

    private static String bearer(String issuer, String subject, java.security.PrivateKey key) throws Exception {
        var encoder = Base64.getUrlEncoder().withoutPadding();
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"pilot-rsa\"}";
        String body = "{\"iss\":\"%s\",\"sub\":\"%s\",\"sid\":\"%s\",\"aud\":\"oa-api\",\"azp\":\"oa-web\",\"typ\":\"Bearer\",\"iat\":%d,\"exp\":%d}"
                .formatted(issuer, subject, SID, NOW.getEpochSecond(), EXPIRES.getEpochSecond());
        String signingInput = encoder.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(body.getBytes(StandardCharsets.UTF_8));
        var signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key);
        signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + encoder.encodeToString(signature.sign());
    }

    private static void check(boolean valid, String message) {
        if (!valid) throw new AssertionError(message);
    }
}
