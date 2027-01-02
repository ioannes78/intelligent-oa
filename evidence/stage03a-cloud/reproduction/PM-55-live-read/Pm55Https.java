package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.audit.Pm55DisposableRead;
import internal.intelligentoa.bootstrap.LabApplication;
import internal.intelligentoa.common.OrganizationPolicyFence;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityDirectory;
import internal.intelligentoa.identity.JdbcAuditSessions;
import internal.intelligentoa.identity.JdbcCurrentHumanSession;
import internal.intelligentoa.identity.JdbcFencedHumanSession;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Disposable real Boot/Keycloak/PostgreSQL HTTPS QA entry point; no production discovery. */
public final class Pm55Https {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String PREFIX = "3a110000-0000-4000-8000-000000000";
    private static final UUID A = UUID.fromString(PREFIX + "001"), B = UUID.fromString(PREFIX + "002");
    private static final String ISSUE = PREFIX + "301", REVOKE = PREFIX + "302";
    private static final String PATH = "/api/v1/audit?scope=CURRENT_COMPANY&pageSize=1";

    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]);
        var idp = JSON.readTree(Files.readString(root.resolve("idp-fixture.json")));
        var certificates = CertificateFactory.getInstance("X.509");
        var provider = certificates.generateCertificate(new java.io.ByteArrayInputStream(Base64.getDecoder().decode(idp.get("certificate").asString())));
        var trust = KeyStore.getInstance(KeyStore.getDefaultType());
        trust.load(null);
        try (var pem = Files.newInputStream(root.resolve("server.crt"))) {
            trust.setCertificateEntry("disposable", certificates.generateCertificate(pem));
        }
        var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        managers.init(trust);
        var ssl = SSLContext.getInstance("TLS");
        ssl.init(null, managers.getTrustManagers(), null);
        SSLContext.setDefault(ssl);
        var client = HttpClient.newBuilder().sslContext(ssl).connectTimeout(Duration.ofSeconds(5)).build();
        var db = source(root, "pm55_reader", "READER");
        var governor = source(root, "pm55_governor", "GOVERNOR");
        var settings = new HashMap<>(DirectoryQaSelection.settings(idp, (RSAPublicKey) provider.getPublicKey(), db));
        settings.put("oa.pm01.db.name", db.getDatabaseName());
        settings.putAll(Map.ofEntries(Map.entry("server.address", "127.0.0.1"), Map.entry("server.port", "0"),
                Map.entry("server.ssl.enabled", true), Map.entry("server.ssl.key-store", root.resolve("server.p12").toUri().toString()),
                Map.entry("server.ssl.key-store-type", "PKCS12"), Map.entry("server.ssl.key-store-password", System.getenv("PM04_FIXTURE_KEYSTORE")),
                Map.entry("oa.pm01.enabled", true), Map.entry("oa.pm01.web.enabled", false),
                Map.entry("oa.directory.org-read.enabled", false), Map.entry("oa.pm07.grant-decision.enabled", false),
                Map.entry("oa.pm55.audit-read.enabled", true)));
        String issuer = idp.get("issuer").asString();
        String alpha = idp.get("bearer").asString(), beta = idp.get("other_bearer").asString();
        var day = Instant.now().truncatedTo(ChronoUnit.DAYS);
        String path = window(day.minus(1, ChronoUnit.DAYS), day.plus(1, ChronoUnit.DAYS));
        var origin = new TenantTransactions(governor);
        try (var pool = new com.zaxxer.hikari.HikariDataSource(Pm01Configuration.poolConfig(db, "oa-pm55-disposable", 1))) {
            var first = runtime(pool, A, issuer);
            var foreign = runtime(pool, B, issuer);
            int backend;
            try (var c=pool.getConnection()) { backend=Pm55DisposableRead.backend(c); }
            try (var app = boot(settings, A, first); var other = boot(settings, B, foreign)) {
                String base = base(app), foreignBase = base(other);
                var health = client.send(HttpRequest.newBuilder(URI.create(base + "/api/lab/health")).timeout(Duration.ofSeconds(8)).GET().build(), HttpResponse.BodyHandlers.ofString());
                require(health.statusCode()==200 && JSON.readTree(health.body()).get("component").asString().equals("oa"), "OA health");
                pass("real LabApplication over trusted HTTPS with audit-only business fixture");
                reject(client, base+path, alpha, 403, "CONTEXT_INVALID");
                require(first.projections.get()==0, "no selection reached projection");
                select(client, base, alpha, 0, "052");
                select(client, foreignBase, beta, 0, "052");
                pass("two genuine bearer users select appointments through product PM01; no selection is denied");
                var start=read(client, base+path, alpha);
                var at1=row(start, ISSUE, "grant.activate");
                String cursor=cursor(start);
                var end=read(client, base+path+"&cursor="+cursor, alpha);
                var at2=row(end, REVOKE, "grant.revoke");
                require(!at2.isBefore(at1) && end.get("meta").get("cursor").isNull(), "continuation order or extra row");
                pass("same-company V011 issue and revoke via V012 first and continuation; only four fields and no-store");
                var exact=read(client,base+window(at1,at2),alpha);
                require(at2.isAfter(at1) && at1.equals(row(exact, ISSUE, "grant.activate"))
                        && exact.get("meta").get("cursor").isNull(), "half-open history window");
                pass("actual event at lower bound included and event at upper bound excluded");
                var outside = read(client, foreignBase+path, beta);
                row(outside, ISSUE, "grant.activate"); // Same local ID, but only its own tenant has just this one event.
                require(outside.get("meta").get("cursor").isNull(), "foreign tenant saw primary continuation");
                reject(client, base+path, beta, 403, "CONTEXT_INVALID");
                reject(client, foreignBase+path+"&cursor="+cursor, beta, 400, "INVALID_REQUEST");
                pass("other tenant independently sees its own reused-ID history only; primary context and cursor rejected");
                select(client,base,alpha,1,"053");
                reject(client,base+path+"&cursor="+cursor,alpha,400,"INVALID_REQUEST");
                var sister=read(client,base+path,alpha);
                require(sister.get("data").size()==0 && sister.get("meta").get("cursor").isNull(), "sister company saw primary history");
                select(client,base,alpha,2,"052");
                reject(client,base+path+"&cursor="+cursor,alpha,400,"INVALID_REQUEST");
                cursor=cursor(read(client,base+path,alpha));
                pass("real sister-company selection sees no primary history and cursor fails before and after switch-back");
                int before=first.projections.get();
                int beforeDenials=first.unconfirmedDenials.get();
                grant(origin,false,false);
                reject(client,base+path+"&cursor="+cursor,alpha,403,"ACCESS_DENIED");
                require(first.projections.get()==before, "revoked request reached projection");
                grant(origin,true,true);
                reject(client,base+path+"&cursor="+cursor,alpha,403,"ACCESS_DENIED");
                require(first.projections.get()==before && first.unconfirmedDenials.get()==beforeDenials+2, "deny projection or unconfirmed health");
                pass("committed revocation and explicit deny reject continuation without projection; no durable denial claimed");
                grant(origin,true,false);
                reject(client,base+path+"&cursor="+cursor,alpha,400,"INVALID_REQUEST");
                require(first.projections.get()==before, "obsolete grant cursor reached projection");
                row(read(client,base+path,alpha),ISSUE,"grant.activate");
                pass("new grant revision leaves old cursor invalid and permits new first page");
                var noExport=client.send(request(base+"/api/v1/audit/exports",alpha).POST(HttpRequest.BodyPublishers.noBody()).build(),HttpResponse.BodyHandlers.discarding());
                require(noExport.statusCode()==404, "export mapping unexpectedly present");
                pass("export route remains absent");
                try (var c=pool.getConnection()) { require(backend==Pm55DisposableRead.backend(c), "physical reader connection not reused"); }
                pass("same narrow-role PostgreSQL TLS connection reused across tenants with no residual binding");
            }
        }
    }

    private static Pm55DisposableRead runtime(javax.sql.DataSource pool, UUID tenant, String issuer) {
        return new Pm55DisposableRead(pool,new JdbcAuditSessions(new JdbcFencedHumanSession(new JdbcCurrentHumanSession(new IdentityDirectory(Map.of(issuer,tenant))))));
    }
    private static ConfigurableApplicationContext boot(Map<String,Object> settings, UUID tenant, Pm55DisposableRead read) {
        var config=new HashMap<>(settings);
        config.put("oa.pm01.tenant-id",tenant.toString());
        return new SpringApplicationBuilder(LabApplication.class).initializers(app -> {
            app.getEnvironment().getPropertySources().addFirst(new MapPropertySource("disposablePm55",config));
            app.getBeanFactory().registerSingleton(Pm55AuthorizedAuditRead.BEAN_NAME, read.port());
        }).run();
    }
    private static String base(ConfigurableApplicationContext app) {
        return "https://127.0.0.1:"+((WebServerApplicationContext)app).getWebServer().getPort();
    }
    private static PGSimpleDataSource source(Path root,String role,String secret) throws Exception {
        var db=new PGSimpleDataSource();
        db.setServerNames(new String[]{"127.0.0.1"});
        db.setPortNumbers(new int[]{Integer.parseInt(Files.readString(root.resolve("pg-port")).strip())});
        db.setDatabaseName("oa_pm55_live_read"); db.setUser(role); db.setPassword(System.getenv("PM04_FIXTURE_"+secret));
        db.setSslMode("verify-full"); db.setSslRootCert(root.resolve("server.crt").toString());
        db.setConnectTimeout(3); db.setSocketTimeout(8);
        return db;
    }
    private static void grant(TenantTransactions governance, boolean allow, boolean deny) throws Exception {
        governance.run(A,c -> {
            OrganizationPolicyFence.write(c,A);
            try (var q=c.prepareStatement("update pm55_fixture.read_grant set version=gen_random_uuid(),allowed=?,explicitly_denied=? where tenant_id=iam.current_tenant() and company_id=?")) {
                q.setBoolean(1,allow); q.setBoolean(2,deny); q.setObject(3,UUID.fromString(PREFIX+"003"));
                require(q.executeUpdate()==1,"unexpected grant mutation count");
            }
            return null;
        });
    }
    private static void select(HttpClient client,String base,String bearer,int prior,String suffix) throws Exception {
        var response=client.send(request(base+"/api/v1/me/context",bearer).header("Content-Type","application/json")
                .header("Idempotency-Key","pm55-synthetic-"+prior)
                .POST(HttpRequest.BodyPublishers.ofString("{\"appointmentId\":\""+PREFIX+suffix+"\",\"expectedRowVersion\":"+prior+"}")).build(),HttpResponse.BodyHandlers.ofString());
        require(response.statusCode()==200,"selection status "+response.statusCode());
        require(JSON.readTree(response.body()).get("data").get("rowVersion").asInt()==prior+1,"selection version");
        var profile=client.send(request(base+"/api/v1/me",bearer).GET().build(),HttpResponse.BodyHandlers.ofString());
        require(profile.statusCode()==200 && (PREFIX+suffix).equals(JSON.readTree(profile.body()).get("data").get("context").get("appointmentId").asString()),"independent profile read-back");
    }
    private static HttpRequest.Builder request(String uri,String bearer) {
        return HttpRequest.newBuilder(URI.create(uri)).timeout(Duration.ofSeconds(8)).header("Authorization","Bearer "+bearer);
    }
    private static JsonNode response(HttpClient client,String uri,String bearer,int status) throws Exception {
        var res=client.send(request(uri,bearer).GET().build(),HttpResponse.BodyHandlers.ofString());
        require(res.statusCode()==status,"expected status "+status+" got "+res.statusCode()+(res.statusCode()==200 ? "" : " code "+JSON.readTree(res.body()).path("error").path("code").asString()));
        require(res.headers().firstValue("Cache-Control").orElse("").equals("no-store"),"no-store missing");
        return JSON.readTree(res.body());
    }
    private static JsonNode read(HttpClient client,String uri,String bearer) throws Exception {
        var node=response(client,uri,bearer,200);
        require(node.size()==4 && node.get("data").isArray() && node.get("meta").size()==1 && node.get("meta").has("cursor"),"page envelope");
        return node;
    }
    private static void reject(HttpClient client,String uri,String bearer,int status,String code) throws Exception {
        var node=response(client,uri,bearer,status);
        require(!node.has("data") && !node.has("meta") && code.equals(node.path("error").path("code").asString()),"unexpected rejected response");
    }
    private static Instant row(JsonNode page,String id,String action) {
        require(page.get("data").size()==1,"page row count");
        var row=page.get("data").get(0);
        require(row.size()==4 && id.equals(row.path("id").asString()) && action.equals(row.path("action").asString())
                && "ALLOW".equals(row.path("outcome").asString()) && row.path("occurredAt").isString(),"exact row projection");
        return Instant.parse(row.get("occurredAt").asString());
    }
    private static String cursor(JsonNode node) {
        var cursor=node.get("meta").get("cursor").asString();
        require(cursor!=null && cursor.matches("[0-9a-f]{32}"),"missing cursor");
        return cursor;
    }
    private static String window(Instant from,Instant to) { return PATH+"&from="+from+"&to="+to; }
    private static void require(boolean ok,String message) { if(!ok) throw new AssertionError(message); }
    private static void pass(String message) { System.out.println("PASS "+message); }
}
