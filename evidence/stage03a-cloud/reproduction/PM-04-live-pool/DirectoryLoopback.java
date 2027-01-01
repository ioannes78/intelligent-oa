package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.organization.FixedDirectoryPilot;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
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
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

public final class DirectoryLoopback {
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
        var config = new com.zaxxer.hikari.HikariConfig();
        config.setDataSource(reader);
        config.setMaximumPoolSize(1);
        config.setMinimumIdle(1);
        config.setConnectionTimeout(3000);
        var pool = new com.zaxxer.hikari.HikariDataSource(config);
        var directory = new FixedDirectoryPilot(pool);
        var settings = JSON.readTree(Files.readString(root.resolve("idp-fixture.json")));
        var trust = trust(root.resolve("server.crt"));
        SSLContext.setDefault(trust);
        var issuer = URI.create(settings.get("issuer").stringValue());
        var certificate = CertificateFactory.getInstance("X.509").generateCertificate(
                new java.io.ByteArrayInputStream(Base64.getDecoder().decode(settings.get("certificate").stringValue())));
        var reached = new AtomicInteger();
        var introspection = new FixedIssuerIntrospector(issuer, settings.get("introspection").stringValue(),
                settings.get("secret").stringValue());
        var auth = new Pm01Authentication(introspection, issuer.toString(), settings.get("audience").stringValue(),
                settings.get("human").stringValue(), Optional.of(new Pm01SignedAccessToken(
                (RSAPublicKey) certificate.getPublicKey(), settings.get("key_id").stringValue())), Clock.systemUTC());
        DirectoryOrgReadRuntime runtime = () -> {
            try (var connection = pool.getConnection()) {
                FixedDirectoryPilot.verifyReader(connection);
            } catch (java.sql.SQLException e) {
                throw new IllegalStateException("Fixture role check failed", e);
            }
            return (human, size, cursor) -> {
                reached.incrementAndGet();
                return directory.readOrganizations(human, size, cursor);
            };
        };
        String bearer = settings.get("bearer").stringValue();
        String session = auth.authenticate(bearer).key().toString();

        String otherBearer = settings.get("other_bearer").stringValue();
        var other = auth.authenticate(otherBearer);
        check(!session.equals(other.key().toString()), "Fixture users share a session");
        int backend = poolBackend(pool);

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
            var client = HttpClient.newBuilder().sslContext(trust)
                    .connectTimeout(Duration.ofSeconds(5)).build();
            String base = "https://127.0.0.1:" + connector.getLocalPort();
            String firstPath = "/api/v1/orgs?pageSize=1";
            String cursor = first(client, base, firstPath, bearer);
            JsonNode second = request(client, base, firstPath + "&cursor=" + cursor, bearer, 200, null);
            check(second.get("data").get(0).get("name").asString().equals("Synthetic department A")
                    && second.get("meta").get("cursor").isNull(), "wrong continuation");
            System.out.println("PASS signed HTTPS first and continuation pages reach fixed JDBC query");

            int before = reached.get();
            request(client, base, firstPath + "&cursor=" + cursor, otherBearer, 403, "ACCESS_DENIED");
            request(client, base, firstPath, otherBearer, 403, "ACCESS_DENIED");
            check(reached.get() == before + 2, "Second real tenant token did not reach fixed SQL");
            check(poolBackend(pool) == backend, "Pool did not reuse the same connection");
            System.out.println("PASS second tenant's real token reaches PostgreSQL but cannot read pilot or use its cursor");
            before = reached.get();
            request(client, base, firstPath + "&cursor=" + cursor, "synthetic-unsigned", 401, "AUTH_REQUIRED");
            check(reached.get() == before, "untrusted issuer reached SQL");
            System.out.println("PASS unsigned token rejected before JDBC");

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

            var logout = HttpRequest.newBuilder(URI.create(issuer + "/protocol/openid-connect/logout"))
                    .timeout(Duration.ofSeconds(8)).header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString("client_id=" + escape(settings.get("human").stringValue())
                            + "&refresh_token=" + escape(settings.get("refresh").stringValue()))).build();
            var loggedOut = client.send(logout, HttpResponse.BodyHandlers.discarding());
            check(loggedOut.statusCode() == 204, "Keycloak session logout did not return 204");
            check(authenticateAsInactive(introspection, bearer), "Keycloak still reports the access token active");
            before = reached.get();
            request(client, base, firstPath + "&cursor=" + cursor, bearer, 401, "AUTH_REQUIRED");
            check(reached.get() == before, "inactive session reached SQL");
            System.out.println("PASS real Keycloak logout deactivates token and HTTPS continuation stops before JDBC");
            check(poolBackend(pool) == backend, "Pool did not reuse the same connection after denials");
            System.out.println("PASS one physical connection reused; tenant context cleared after successful and denied reads");
        } finally {
            tomcat.stop();
            tomcat.destroy();
            web.close();
            pool.close();
        }
    }

    private static int poolBackend(javax.sql.DataSource pool) throws java.sql.SQLException {
        try (var connection = pool.getConnection(); var command = connection.createStatement();
             var result = command.executeQuery("SELECT pg_backend_pid(), nullif(current_setting('oa.tenant_id',true),'') IS NULL")) {
            check(result.next() && result.getBoolean(2), "Borrowed directory connection retains tenant context");
            FixedDirectoryPilot.verifyReader(connection);
            return result.getInt(1);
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

    private static String escape(String value) {
        return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static boolean authenticateAsInactive(FixedIssuerIntrospector introspection, String bearer) {
        try {
            introspection.introspect(bearer);
            return false;
        } catch (org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException inactive) {
            return "Inactive access token".equals(inactive.getMessage());
        }
    }

    private static void check(boolean valid, String message) {
        if (!valid) throw new AssertionError(message);
    }
}
