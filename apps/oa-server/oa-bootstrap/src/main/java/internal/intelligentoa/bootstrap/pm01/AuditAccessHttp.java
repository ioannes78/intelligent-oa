package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;

/** Offline PM-55 transport candidate. No controller, registration or runtime port implementation. */
final class AuditAccessHttp {
    private static final String AUDIT = "/api/v1/audit";
    private static final String EXPORTS = AUDIT + "/exports";
    private static final String SCOPE = "CURRENT_COMPANY";
    private static final Set<String> QUERY_KEYS = Set.of("scope", "from", "to", "pageSize", "cursor");
    private static final Set<String> ACTIONS = Set.of("grant.activate", "grant.revoke");
    private static final Set<String> EXPORT_FIELDS = Set.of("scope", "criteria", "approvalRef");
    private static final Set<String> TIME_FIELDS = Set.of("from", "to");
    private static final Pattern UTC = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,6})?Z");
    private static final Pattern HANDLE = Pattern.compile("[0-9a-f]{32}");
    private static final Pattern PAGE_SIZE = Pattern.compile("[1-9][0-9]{0,2}");
    private static final Pattern CONTENT_LENGTH = Pattern.compile("[1-9][0-9]{0,3}");
    private static final Pattern JSON_TYPE = Pattern.compile("application/json(?:[ \\t]*;[ \\t]*charset[ \\t]*=[ \\t]*(?:UTF-8|\"UTF-8\"))?", Pattern.CASE_INSENSITIVE);
    private static final int MAX_BODY = 4096;
    private static final Instant MIN = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant MAX = Instant.parse("9999-12-31T23:59:59.999999Z");
    private static final Duration MAX_WINDOW = Duration.ofDays(31);
    private static final UUID ZERO = new UUID(0, 0);
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final Pm01Authentication authentication;
    private final Operations operations;

    AuditAccessHttp(Pm01Authentication authentication, Operations operations) {
        this.authentication = Objects.requireNonNull(authentication);
        this.operations = Objects.requireNonNull(operations);
    }

    ResponseEntity<?> read(HttpServletRequest request) { return respond(request, false); }
    ResponseEntity<?> queueExport(HttpServletRequest request) { return respond(request, true); }

    private ResponseEntity<?> respond(HttpServletRequest request, boolean export) {
        var received = request.getHeaders("X-Request-Id");
        var candidate = received.hasMoreElements() ? received.nextElement() : null;
        var ids = ApiProtocol.requestIds(received.hasMoreElements() ? null : candidate);
        try {
            if (!(export ? "POST" : "GET").equals(request.getMethod())
                    || !(request.getContextPath() + (export ? EXPORTS : AUDIT)).equals(request.getRequestURI())) throw invalid();
            var bearer = only(request, HttpHeaders.AUTHORIZATION, AUTH_REQUIRED);
            if (bearer == null || bearer.length() <= 7 || bearer.length() > 16_391
                    || !bearer.regionMatches(true, 0, "Bearer ", 0, 7)) throw new Failure(AUTH_REQUIRED);
            var who = authentication.authenticate(bearer.substring(7));
            var length = only(request, HttpHeaders.CONTENT_LENGTH, INVALID_REQUEST);
            if (request.getHeader(HttpHeaders.CONTENT_ENCODING) != null || request.getHeader(HttpHeaders.TRANSFER_ENCODING) != null
                    || request.getHeader(HttpHeaders.IF_MATCH) != null) throw invalid();
            if (export) {
                if (request.getQueryString() != null) throw invalid();
                var key = ApiProtocol.idempotencyKey(only(request, "Idempotency-Key", INVALID_REQUEST));
                var root = body(request, length);
                exactFields(root, EXPORT_FIELDS);
                var criteria = root.get("criteria");
                exactFields(criteria, TIME_FIELDS);
                var window = window(text(root, "scope"), text(criteria, "from"), text(criteria, "to"));
                var approval = ApiProtocol.parseUuid(text(root, "approvalRef"));
                if (!id(approval)) throw invalid();
                var jobId = operations.queue(who, window, approval, key, ids);
                if (!id(jobId)) throw unavailable();
                return response(202).body(ids.success(java.util.Map.of("jobId", jobId)));
            }
            if ((length != null && !"0".equals(length)) || request.getContentLengthLong() > 0
                    || request.getHeader("Idempotency-Key") != null || request.getInputStream().read() != -1) throw invalid();
            var query = query(request.getQueryString());
            return response(200).body(project(ids, operations.read(who, query.window(), query.size(), query.cursor(), ids), query));
        } catch (Failure failure) {
            return reject(ids, switch (failure.code()) {
                case INVALID_REQUEST, VALIDATION_FAILED, AUTH_REQUIRED, ACCESS_DENIED, CONTEXT_INVALID, DEPENDENCY_UNAVAILABLE -> failure.code();
                case IDEMPOTENCY_CONFLICT, AUDIT_UNAVAILABLE -> export ? failure.code() : DEPENDENCY_UNAVAILABLE;
                default -> DEPENDENCY_UNAVAILABLE;
            });
        } catch (IOException | JacksonException ignored) {
            return reject(ids, INVALID_REQUEST);
        } catch (RuntimeException ignored) {
            return reject(ids, DEPENDENCY_UNAVAILABLE);
        }
    }

    private static Query query(String raw) {
        if (raw == null || raw.isEmpty() || raw.length() > 256) throw invalid();
        var args = new HashMap<String, String>();
        for (var pair : raw.split("&", -1)) {
            var index = pair.indexOf('=');
            if (index <= 0) throw invalid();
            var key = pair.substring(0, index);
            if (!QUERY_KEYS.contains(key) || args.putIfAbsent(key, pair.substring(index + 1)) != null) throw invalid();
        }
        var size = args.get("pageSize");
        var cursor = args.get("cursor");
        if (size != null && !PAGE_SIZE.matcher(size).matches() || cursor != null && !HANDLE.matcher(cursor).matches()) throw invalid();
        // Colon is the only legal timestamp character routinely percent-encoded by query serializers.
        return new Query(window(args.get("scope"), queryTime(args.get("from")), queryTime(args.get("to"))),
                ApiProtocol.pageSize(size == null ? null : Integer.valueOf(size)), cursor);
    }

    private static String queryTime(String text) { return text == null ? null : text.replace("%3A", ":").replace("%3a", ":"); }

    private static Window window(String scope, String from, String to) {
        if (!SCOPE.equals(scope)) throw invalid();
        var start = instant(from);
        var end = instant(to);
        if (!start.isBefore(end) || Duration.between(start, end).compareTo(MAX_WINDOW) > 0) throw invalid();
        return new Window(start, end);
    }

    private static Instant instant(String text) {
        if (text == null || !UTC.matcher(text).matches()) throw invalid();
        try {
            var value = Instant.parse(text);
            if (!timestamp(value)) throw invalid();
            return value;
        } catch (DateTimeException ignored) { throw invalid(); }
    }

    private static JsonNode body(HttpServletRequest request, String rawLength) throws IOException {
        var type = only(request, HttpHeaders.CONTENT_TYPE, INVALID_REQUEST);
        var length = request.getContentLengthLong();
        if (type == null || !JSON_TYPE.matcher(type).matches() || length < -1 || length == 0 || length > MAX_BODY
                || rawLength != null && (!CONTENT_LENGTH.matcher(rawLength).matches() || Long.parseLong(rawLength) != length)) throw invalid();
        var bytes = request.getInputStream().readNBytes(MAX_BODY + 1);
        if (bytes.length == 0 || bytes.length > MAX_BODY || length >= 0 && bytes.length != length) throw invalid();
        return JSON.readTree(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString());
    }

    private static void exactFields(JsonNode node, Set<String> allowed) {
        if (node == null || !node.isObject() || node.size() != allowed.size()
                || node.properties().stream().anyMatch(property -> !allowed.contains(property.getKey()))) throw invalid();
    }

    private static String text(JsonNode node, String name) {
        var field = node.get(name);
        if (field == null || !field.isString()) throw invalid();
        return field.stringValue();
    }

    private static Object project(RequestIds ids, Page page, Query query) {
        if (page == null || page.entries().size() > query.size() || page.nextCursor() != null
                && (page.entries().size() != query.size() || !HANDLE.matcher(page.nextCursor()).matches())) throw unavailable();
        var result = JsonNodeFactory.instance.objectNode().put("requestId", ids.requestId()).put("traceId", ids.traceId());
        var data = result.putArray("data");
        var seen = new HashSet<UUID>();
        Entry previous = null;
        for (var row : page.entries()) {
            if (!id(row.id()) || !seen.add(row.id()) || row.action() == null || !ACTIONS.contains(row.action())
                    || !"ALLOW".equals(row.outcome()) || !timestamp(row.occurredAt())
                    || row.occurredAt().isBefore(query.window().from()) || !row.occurredAt().isBefore(query.window().to())
                    || previous != null && order(previous, row) >= 0) throw unavailable();
            data.addObject().put("id", row.id().toString()).put("action", row.action()).put("outcome", row.outcome())
                    .put("occurredAt", row.occurredAt().toString());
            previous = row;
        }
        var meta = result.putObject("meta");
        if (page.nextCursor() == null) meta.putNull("cursor"); else meta.put("cursor", page.nextCursor());
        return result;
    }

    private static int order(Entry left, Entry right) {
        int time = left.occurredAt().compareTo(right.occurredAt());
        if (time != 0) return time;
        int high = Long.compareUnsigned(left.id().getMostSignificantBits(), right.id().getMostSignificantBits());
        return high != 0 ? high : Long.compareUnsigned(left.id().getLeastSignificantBits(), right.id().getLeastSignificantBits());
    }

    private static boolean timestamp(Instant value) {
        return value != null && !value.isBefore(MIN) && !value.isAfter(MAX) && value.getNano() % 1_000 == 0;
    }
    private static boolean id(UUID value) { return value != null && !ZERO.equals(value); }
    private static Failure invalid() { return new Failure(INVALID_REQUEST); }
    private static Failure unavailable() { return new Failure(DEPENDENCY_UNAVAILABLE); }

    private static String only(HttpServletRequest request, String name, ErrorCode error) {
        var values = request.getHeaders(name);
        if (!values.hasMoreElements()) return null;
        var value = values.nextElement();
        if (values.hasMoreElements()) throw new Failure(error);
        return value;
    }

    private static ResponseEntity.BodyBuilder response(int status) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).header(HttpHeaders.CACHE_CONTROL, "no-store");
    }
    private static ResponseEntity<?> reject(RequestIds ids, ErrorCode error) {
        var response = response(error.status());
        if (error == AUTH_REQUIRED) response.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        return response.body(ids.reject(error));
    }

    private record Query(Window window, int size, String cursor) {}
    record Window(Instant from, Instant to) {}
    record Entry(UUID id, String action, String outcome, Instant occurredAt) {}
    record Page(List<Entry> entries, String nextCursor) { Page { entries = List.copyOf(entries); } }

    interface Operations {
        // An enabled implementation must derive the OA tenant and selected appointment from the verified human.
        Page read(AuthenticatedSession who, Window window, int pageSize, String cursor, RequestIds ids);
        // Return a job ID only after committed enqueue + critical audit, or independently authorized replay.
        UUID queue(AuthenticatedSession who, Window window, UUID approvalLookup, String key, RequestIds ids);
    }
}
