package internal.intelligentoa.bootstrap.pm01;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Fixed Keycloak RFC 7662 endpoint. Never performs discovery, redirects, proxy use or token caching. */
final class FixedIssuerIntrospector implements OpaqueTokenIntrospector {
    private static final int MAX_RESPONSE = 32768;
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final URI endpoint;
    private final String clientAuthorization;

    FixedIssuerIntrospector(URI issuer, String clientId, String clientSecret) {
        endpoint = URI.create(issuer + "/protocol/openid-connect/token/introspect");
        clientAuthorization = "Basic " + Base64.getEncoder().encodeToString(
                (encode(clientId) + ":" + encode(clientSecret)).getBytes(StandardCharsets.US_ASCII));
    }

    @Override
    public OAuth2AuthenticatedPrincipal introspect(String token) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) endpoint.toURL().openConnection(Proxy.NO_PROXY);
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(2000);
            connection.setReadTimeout(3000);
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setRequestProperty("Authorization", clientAuthorization);
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            connection.setRequestProperty("Accept", "application/json");
            byte[] payload = ("token=" + encode(token) + "&token_type_hint=access_token").getBytes(StandardCharsets.US_ASCII);
            connection.setFixedLengthStreamingMode(payload.length);
            try (var output = connection.getOutputStream()) {
                output.write(payload);
            }
            if (connection.getResponseCode() != 200) throw unavailable();
            try (var input = connection.getInputStream()) {
                byte[] body = input.readNBytes(MAX_RESPONSE + 1);
                if (body.length == 0 || body.length > MAX_RESPONSE) throw unavailable();
                return decode(body);
            }
        } catch (IOException ignored) {
            throw unavailable();
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    static OAuth2AuthenticatedPrincipal decode(byte[] body) {
        try {
            var root = JSON.readTree(body);
            if (root == null || !root.isObject() || !root.path("active").isBoolean()) throw unavailable();
            if (!root.path("active").booleanValue()) throw new BadOpaqueTokenException("Inactive access token");
            // Keycloak supplies the token kind in typ. The request hint alone is not a type check.
            if (!"Bearer".equals(requiredText(root, "typ"))) throw new BadOpaqueTokenException("Wrong token kind");
            var exp = root.path("exp");
            if (!exp.isIntegralNumber() || !exp.canConvertToLong()) throw unavailable();
            var attributes = new java.util.HashMap<String, Object>(Map.of(
                    "active", true, "exp", Instant.ofEpochSecond(exp.longValue()),
                    "iss", requiredText(root, "iss"), "sub", requiredText(root, "sub"),
                    "sid", requiredText(root, "sid"), "aud", audiences(root.get("aud"))));
            for (String name : List.of("azp", "client_id")) {
                if (root.has(name)) attributes.put(name, requiredText(root, name));
            }
            return new DefaultOAuth2AuthenticatedPrincipal((String) attributes.get("sub"), attributes, List.of());
        } catch (JacksonException | DateTimeException ignored) {
            throw unavailable();
        }
    }

    private static String requiredText(JsonNode root, String name) {
        var value = root.path(name);
        if (!value.isString() || value.stringValue().isBlank()) {
            throw new BadOpaqueTokenException("Missing or invalid token claim");
        }
        return value.stringValue();
    }

    private static List<String> audiences(JsonNode node) {
        if (node != null && node.isString()) return List.of(node.stringValue());
        if (node == null || !node.isArray() || node.size() > 32) throw new BadOpaqueTokenException("Invalid audience");
        var values = new ArrayList<String>();
        for (var item : node) {
            if (!item.isString()) throw new BadOpaqueTokenException("Invalid audience");
            values.add(item.stringValue());
        }
        return List.copyOf(values);
    }

    private static OAuth2IntrospectionException unavailable() {
        return new OAuth2IntrospectionException("Identity provider unavailable");
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
