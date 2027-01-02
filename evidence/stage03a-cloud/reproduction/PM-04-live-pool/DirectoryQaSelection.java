package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.organization.FixedDirectoryPilot;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import org.postgresql.ds.PGSimpleDataSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Synthetic QA only; calls the product appointment API, never pre-inserts its session. */
final class DirectoryQaSelection {
    private static final String ROOT = "11111111-0000-4000-8000-0000000000";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    static Map<String, Object> settings(JsonNode idp, RSAPublicKey key, PGSimpleDataSource db) {
        return Map.ofEntries(Map.entry("oa.pm01.issuer", idp.get("issuer").asString()),
                Map.entry("oa.pm01.introspection-client-id", idp.get("introspection").asString()),
                Map.entry("oa.pm01.introspection-client-secret", idp.get("secret").asString()),
                Map.entry("oa.pm01.human-client-id", idp.get("human").asString()),
                Map.entry("oa.pm01.audience", idp.get("audience").asString()),
                Map.entry("oa.pm01.signature.key-id", idp.get("key_id").asString()),
                Map.entry("oa.pm01.signature.public-key-spki", Base64.getEncoder().encodeToString(key.getEncoded())),
                Map.entry("oa.pm01.tenant-id", ROOT + "01"), Map.entry("oa.pm01.db.host", "127.0.0.1"),
                Map.entry("oa.pm01.db.port", String.valueOf(db.getPortNumbers()[0])),
                Map.entry("oa.pm01.db.name", "oa_pm04_fixed_pilot"),
                Map.entry("oa.pm01.db.password", System.getenv("PM04_FIXTURE_RUNTIME")));
    }

    static void select(HttpClient http, String base, String bearer, int prior, String suffix, int status) throws Exception {
        var response = http.send(request(base + "/api/v1/me/context", bearer)
                .header("Content-Type", "application/json").header("Idempotency-Key", "synthetic-qa-" + prior + "-" + suffix)
                .POST(HttpRequest.BodyPublishers.ofString("{\"appointmentId\":\"" + ROOT + String.format(java.util.Locale.ROOT, "%02d", Integer.parseInt(suffix))
                    + "\",\"expectedRowVersion\":" + prior + "}")).build(), HttpResponse.BodyHandlers.ofString());
        require(response.statusCode() == status, "Selection expected " + status + ", got " + response.statusCode());
        var body = JSON.readTree(response.body());
        if (status == 200) require(body.get("data").get("rowVersion").asInt() == prior + 1, "Selection version not advanced");
        else require(!body.has("data") && body.get("error").get("code").asString().equals("ACCESS_DENIED"), "Unexpected selection rejection");
    }

    static void profile(HttpClient http, String base, String bearer, int version, boolean current) throws Exception {
        var response = http.send(request(base + "/api/v1/me", bearer).GET().build(), HttpResponse.BodyHandlers.ofString());
        require(response.statusCode() == 200, "Profile returned " + response.statusCode());
        var data = JSON.readTree(response.body()).get("data");
        var selected = data.get("context");
        require(data.get("rowVersion").asInt() == version && (current
                ? selected != null && !selected.isNull() && (ROOT + "60").equals(selected.get("appointmentId").asString())
                : selected == null || selected.isNull()), "Unexpected independently read appointment or version");
    }

    static void advanceEpochs(PGSimpleDataSource owner) throws Exception {
        try (var connection = owner.getConnection()) {
            connection.setAutoCommit(false);
            try (var statement = connection.createStatement()) {
                statement.execute("SELECT set_config('oa.tenant_id','" + ROOT + "01',true)");
                statement.execute("SELECT tenant_id FROM iam.org_write_guard WHERE tenant_id=iam.current_tenant() FOR NO KEY UPDATE NOWAIT");
                require(statement.executeUpdate("UPDATE iam.tenant SET authz_epoch=authz_epoch+1 WHERE id=iam.current_tenant()") == 1, "Tenant epoch not advanced");
                require(statement.executeUpdate("UPDATE iam.account SET authz_epoch=authz_epoch+1 WHERE tenant_id=iam.current_tenant() AND id='" + ROOT + "50'") == 1, "Account epoch not advanced");
                connection.commit();
            } catch (Exception error) {
                connection.rollback();
                throw error;
            }
        }
    }

    private static HttpRequest.Builder request(String uri, String bearer) {
        return HttpRequest.newBuilder(URI.create(uri)).timeout(Duration.ofSeconds(8)).header("Authorization", "Bearer " + bearer);
    }

    private static void require(boolean ok, String message) { if (!ok) throw new AssertionError(message); }
}
