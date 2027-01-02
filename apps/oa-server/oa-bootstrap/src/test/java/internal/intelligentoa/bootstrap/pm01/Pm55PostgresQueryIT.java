package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.audit.Pm55PostgresQueryFixture.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import internal.intelligentoa.audit.Pm55PostgresQueryFixture;
import internal.intelligentoa.common.TenantTransactions;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Opt-in: the disposable PG17 cluster is created and cleaned by the independent PM55 runner. */
@EnabledIfEnvironmentVariable(named = "OA_PM55_NATIVE_QUERY", matches = "disposable-pg17-only")
class Pm55PostgresQueryIT {
    private static final String AUDIT = "/api/v1/audit";
    private static final String ISSUER = "https://fixture.invalid/pm55";
    private static final String READER = "pm55_probe_reader", RUNTIME = "oa_runtime", GOVERNOR = "pm55_probe_governor";
    private static final Instant TIE = Instant.parse("2030-02-20T11:00:00.000001Z"), TIE_END = TIE.plusNanos(1_000);
    private static final String LOW = "7fffffff-ffff-4fff-8fff-ffffffffffff", HIGH = "80000000-0000-4000-8000-000000000000";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String READ_SQL = """
            select * from ops.read_grant_audit_page(?::uuid, ?::uuid, ?::timestamptz, ?::timestamptz,
                                                    null, null, 2)
            """;

    @Test void v011AppendedHistoryTraversesTheActualQueryRoute() throws Exception {
        try (var probe = new Probe()) {
            var begin = Instant.now().truncatedTo(ChronoUnit.DAYS).minus(1, ChronoUnit.DAYS);
            var end = begin.plus(3, ChronoUnit.DAYS);
            var first = page(probe.request("history", begin, end, null), "3a110000-0000-4000-8000-000000000301", "grant.activate");
            var second = page(probe.request("history", begin, end, cursor(first)), "3a110000-0000-4000-8000-000000000302", "grant.revoke");
            var firstAt = occurredAt(first);
            var secondAt = occurredAt(second);
            assertFalse(firstAt.isBefore(begin));
            assertTrue(secondAt.isBefore(end));
            assertFalse(secondAt.isBefore(firstAt));
            assertTrue(second.get("meta").get("cursor").isNull());
            assertEquals(2, probe.fixture.projections());
        }
    }

    @Test void sameMicrosecondUsesUnsignedUuidContinuationAndExactHttpFields() throws Exception {
        try (var probe = new Probe()) {
            var first = page(probe.request("alpha", TIE, TIE_END, null), LOW, "grant.activate");
            var second = page(probe.request("alpha", TIE, TIE_END, cursor(first)), HIGH, "grant.revoke");
            assertEquals(TIE, occurredAt(first));
            assertEquals(TIE, occurredAt(second));
            assertTrue(second.get("meta").get("cursor").isNull());
            assertEquals(2, probe.fixture.decisions());
            assertEquals(2, probe.fixture.projections());
            try (var c = probe.pool.getConnection(); var q = c.createStatement(); var r = q.executeQuery("""
                    select nullif(current_setting('oa.tenant_id', true), '') is null,
                           current_user = session_user and current_user = 'pm55_probe_reader',
                           inet_server_addr() = '127.0.0.1'::inet,
                           (select ssl from pg_stat_ssl where pid = pg_backend_pid()),
                           current_setting('server_version_num')::integer = 170012
                    """)) {
                assertTrue(r.next());
                for (int i = 1; i <= 5; i++) assertTrue(r.getBoolean(i), "connection check " + i);
            }
        }
    }

    @Test void committedRevocationAndExplicitDenyRejectBeforeAnySecondProjection() throws Exception {
        try (var probe = new Probe()) {
            var initial = cursor(page(probe.request("alpha", TIE, TIE_END, null), LOW, "grant.activate"));
            var version = "10000000-0000-4000-8000-000000000002";
            try {
                setPolicy(version, false, false);
                rejected(probe.request("alpha", TIE, TIE_END, initial), 403, "ACCESS_DENIED");
                assertEquals(1, probe.fixture.projections());
                assertEquals(2, probe.fixture.decisions());
                assertEquals(1, probe.fixture.denials());
                setPolicy(version, true, true);
                rejected(probe.request("alpha", TIE, TIE_END, initial), 403, "ACCESS_DENIED");
                assertEquals(1, probe.fixture.projections());
                assertEquals(3, probe.fixture.decisions());
                assertEquals(2, probe.fixture.denials());
                setPolicy("10000000-0000-4000-8000-000000000005", true, false);
                rejected(probe.request("alpha", TIE, TIE_END, initial), 400, "INVALID_REQUEST");
                assertEquals(1, probe.fixture.projections());
                var fresh = cursor(page(probe.request("alpha", TIE, TIE_END, null), LOW, "grant.activate"));
                page(probe.request("alpha", TIE, TIE_END, fresh), HIGH, "grant.revoke");
                assertEquals(3, probe.fixture.projections());
            } finally {
                setPolicy(version, true, false);
            }
        }
    }

    @Test void changedScopeRejectsOldCursorButFreshScopeHasItsOwnRealRows() throws Exception {
        try (var probe = new Probe()) {
            var begin = TIE.minusNanos(1_000);
            var initial = cursor(page(probe.request("alpha", begin, TIE_END, null),
                    "ffffffff-ffff-4fff-8fff-ffffffffffff", "grant.activate"));
            rejected(probe.request("foreign", begin, TIE_END, initial), 400, "INVALID_REQUEST");
            assertEquals(1, probe.fixture.projections());
            var foreign = page(probe.request("foreign", begin, TIE_END, null),
                    "3a120000-0000-4000-8000-000000000006", "grant.activate");
            assertEquals(TIE, occurredAt(foreign));
            assertTrue(foreign.get("meta").get("cursor").isNull());
            probe.fixture.selectSisterCompany();
            rejected(probe.request("alpha", begin, TIE_END, initial), 400, "INVALID_REQUEST");
            assertEquals(2, probe.fixture.projections());
            var sister = page(probe.request("alpha", begin, TIE_END, null),
                    "3a120000-0000-4000-8000-000000000007", "grant.activate");
            assertTrue(sister.get("meta").get("cursor").isNull());
            assertEquals(5, probe.fixture.decisions());
            assertEquals(0, probe.fixture.denials());
            assertEquals(404, probe.mvc.perform(post(AUDIT + "/exports").header("Authorization", "Bearer alpha"))
                    .andReturn().getResponse().getStatus());
        }
    }

    @Test void postgresEnforcesProjectionTenantBindingAndIndependentRoleAcls() throws Exception {
        var reader = source(READER);
        try (var c = reader.getConnection()) {
            sqlDenied(() -> selectPage(c)); // No bound tenant.
            try (var q = c.createStatement()) {
                sqlDenied(() -> q.executeQuery("select id from ops.audit_record"));
                sqlDenied(() -> q.executeUpdate("delete from ops.audit_record where false"));
                sqlDenied(() -> q.execute("select ops.append_grant_execution_audit(null,null,null,null,null,null)"));
                sqlDenied(() -> q.executeUpdate("update pm55_fixture.exact_read set allow_read = false where false"));
                sqlDenied(() -> q.execute("set role pm55_probe_owner"));
            }
        }
        var readerTx = new TenantTransactions(reader);
        sqlDenied(() -> readerTx.run(FOREIGN_TENANT, c -> { selectPage(c); return null; }));
        assertEquals(2, readerTx.run(TENANT, Pm55PostgresQueryIT::selectPage));
        var runtimeTx = new TenantTransactions(source(RUNTIME));
        sqlDenied(() -> runtimeTx.run(TENANT, c -> { selectPage(c); return null; }));
        sqlDenied(() -> runtimeTx.run(TENANT, c -> {
            try (var q = c.createStatement()) { q.executeQuery("select id from ops.audit_record"); }
            return null;
        }));
    }

    private static int selectPage(java.sql.Connection c) throws SQLException {
        try (var q = c.prepareStatement(READ_SQL)) {
            q.setObject(1, TENANT);
            q.setObject(2, COMPANY);
            q.setObject(3, TIE.atOffset(java.time.ZoneOffset.UTC));
            q.setObject(4, TIE_END.atOffset(java.time.ZoneOffset.UTC));
            try (var r = q.executeQuery()) {
                var meta = r.getMetaData();
                assertEquals(6, meta.getColumnCount());
                assertEquals(List.of("tenant_id", "scoped_company", "id", "action_code", "outcome", "occurred_at"),
                        java.util.stream.IntStream.rangeClosed(1, 6).mapToObj(i -> label(meta, i)).toList());
                int rows = 0;
                while (r.next()) rows++;
                return rows;
            }
        }
    }

    private static String label(java.sql.ResultSetMetaData meta, int i) {
        try { return meta.getColumnLabel(i); }
        catch (SQLException e) { throw new AssertionError(e); }
    }
    private static void sqlDenied(org.junit.jupiter.api.function.Executable sql) {
        assertEquals("42501", assertThrows(SQLException.class, sql).getSQLState());
    }
    // This updates a test-only relation, not a production authority DAO or PM-07/08 workflow.
    private static void setPolicy(String version, boolean allow, boolean deny) throws Exception {
        new TenantTransactions(source(GOVERNOR)).run(TENANT, c -> {
            try (var q = c.prepareStatement("""
                    update pm55_fixture.exact_read set version = ?::uuid, allow_read = ?, explicit_deny = ?
                    where tenant_id = iam.current_tenant() and company_id = ?
                    """)) {
                q.setString(1, version);
                q.setBoolean(2, allow);
                q.setBoolean(3, deny);
                q.setObject(4, COMPANY);
                assertEquals(1, q.executeUpdate());
            }
            return null;
        });
    }
    private static JsonNode page(MvcResult result, String id, String action) {
        var body = response(result, 200);
        assertEquals(1, body.get("data").size());
        var row = body.get("data").get(0);
        assertEquals(JSON.valueToTree(Map.of("id", id, "action", action, "outcome", "ALLOW",
                "occurredAt", row.get("occurredAt").stringValue())), row);
        return body;
    }
    private static Instant occurredAt(JsonNode body) { return Instant.parse(body.get("data").get(0).get("occurredAt").stringValue()); }
    private static String cursor(JsonNode body) {
        var cursor = body.get("meta").get("cursor").stringValue();
        assertTrue(cursor != null && cursor.matches("[0-9a-f]{32}"));
        return cursor;
    }
    private static void rejected(MvcResult result, int status, String code) {
        var body = response(result, status);
        assertEquals(code, body.get("error").get("code").stringValue());
        assertFalse(body.has("data"));
        assertFalse(body.has("meta"));
    }
    private static JsonNode response(MvcResult result, int status) {
        var response = result.getResponse();
        assertEquals(status, response.getStatus());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        return JSON.readTree(response.getContentAsByteArray());
    }
    private static PGSimpleDataSource source(String role) throws Exception {
        var dir = Path.of(System.getenv("OA_PM55_PRIVATE"));
        var credentials = Files.readString(dir.resolve(role + ".secret")).strip();
        var port = Integer.parseInt(Files.readString(dir.resolve("port")).strip());
        assertTrue(port > 1024 && port != 5432 && port <= 65535);
        var pg = new PGSimpleDataSource();
        pg.setServerNames(new String[]{"127.0.0.1"});
        pg.setPortNumbers(new int[]{port});
        pg.setDatabaseName("pm55_native_fixture");
        pg.setUser(role);
        pg.setPassword(credentials);
        pg.setSslMode("verify-full");
        pg.setSslRootCert(dir.resolve("server.crt").toString());
        pg.setConnectTimeout(4);
        pg.setSocketTimeout(15);
        return pg;
    }

    private static final class Probe implements AutoCloseable {
        final HikariDataSource pool;
        final AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext();
        final Pm55PostgresQueryFixture fixture;
        final MockMvc mvc;

        Probe() throws Exception {
            var config = new HikariConfig();
            config.setDataSource(source(READER));
            config.setMaximumPoolSize(1);
            config.setConnectionTimeout(5_000);
            pool = new HikariDataSource(config);
            try {
                ctx.setServletContext(new MockServletContext());
                ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("pm55-it",
                        Map.of("oa.pm55.audit-read.enabled", "true")));
                ctx.register(Mvc.class, Pm55AuditReadController.class, Authentication.class);
                fixture = new Pm55PostgresQueryFixture(pool);
                ctx.addBeanFactoryPostProcessor(b -> b.registerSingleton(Pm55AuthorizedAuditRead.BEAN_NAME, fixture.port()));
                ctx.refresh();
                mvc = MockMvcBuilders.webAppContextSetup(ctx).build();
            } catch (RuntimeException | Error e) {
                close();
                throw e;
            }
        }
        MvcResult request(String actor, Instant from, Instant to, String cursor) throws Exception {
            var uri = AUDIT + "?scope=CURRENT_COMPANY&from=" + from + "&to=" + to + "&pageSize=1";
            if (cursor != null) uri += "&cursor=" + cursor;
            return mvc.perform(get(URI.create(uri)).header("Authorization", "Bearer " + actor)
                    .header("X-Tenant-Id", FOREIGN_TENANT.toString()).header("X-Company-Id", SISTER_COMPANY.toString()))
                    .andReturn();
        }
        @Override public void close() { try { ctx.close(); } finally { pool.close(); } }
    }
    @EnableWebMvc
    static class Mvc {}
    static class Authentication {
        @Bean Pm01Authentication pm01Authentication() {
            var now = Instant.now();
            return new Pm01Authentication(token -> {
                if (!Set.of("history", "alpha", "foreign").contains(token)) throw new BadOpaqueTokenException("synthetic-only");
                return new DefaultOAuth2AuthenticatedPrincipal(token, Map.of("active", true, "iss", ISSUER, "sub", token,
                        "sid", "synthetic-pm55-session", "azp", "oa-web", "aud", List.of("oa-api"),
                        "exp", now.plusSeconds(3600)), List.of());
            }, ISSUER, "oa-api", "oa-web", java.util.Optional.empty(), Clock.systemUTC());
        }
    }
}
