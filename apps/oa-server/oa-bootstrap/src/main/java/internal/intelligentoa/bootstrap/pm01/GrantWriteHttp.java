package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;

import internal.intelligentoa.authorization.GrantReviewWorkflow.Action;
import internal.intelligentoa.authorization.GrantReviewWorkflow.Rejected;
import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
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

/** Unregistered PM-06/07/08 transport candidate. No runtime operations, authority sources or route registration. */
final class GrantWriteHttp {
    private static final int MAX_BODY = 4096;
    private static final long MAX_VERSION = 9_007_199_254_740_991L;
    private static final Pattern LENGTH = Pattern.compile("[1-9][0-9]{0,3}");
    private static final Pattern JSON_TYPE = Pattern.compile("application/json(?:[ \\t]*;[ \\t]*charset[ \\t]*=[ \\t]*(?:UTF-8|\"UTF-8\"))?", Pattern.CASE_INSENSITIVE);
    private static final Pattern CODE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{0,63}");
    private static final Pattern PURPOSE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}");
    private static final Pattern TIME = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})");
    private static final Instant MIN_TIME = Instant.parse("0001-01-01T00:00:00Z");
    private static final Instant MAX_TIME = Instant.parse("9999-12-31T23:59:59.999999Z");
    private static final UUID ZERO = new UUID(0, 0);
    private static final Set<String> PROPOSABLE = Set.of("org.create", "org.update", "org.deactivate", "person.create",
            "account.update", "appointment.create", "appointment.end");
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final Pm01Authentication authentication;
    private final Operations operations;

    GrantWriteHttp(Pm01Authentication authentication, Operations operations) {
        this.authentication = Objects.requireNonNull(authentication);
        this.operations = Objects.requireNonNull(operations);
    }

    ResponseEntity<?> handle(HttpServletRequest request) {
        var requestHeaders = request.getHeaders("X-Request-Id");
        var requestId = requestHeaders.hasMoreElements() ? requestHeaders.nextElement() : null;
        boolean duplicateRequestId = requestHeaders.hasMoreElements();
        var ids = ApiProtocol.requestIds(duplicateRequestId ? null : requestId);
        try {
            if (duplicateRequestId || !"POST".equals(request.getMethod()) || request.getQueryString() != null
                    || !request.isSecure()) throw invalid();
            var target = target(request);
            var who = authenticate(request);
            var key = ApiProtocol.idempotencyKey(only(request, "Idempotency-Key", INVALID_REQUEST));
            var match = only(request, HttpHeaders.IF_MATCH, INVALID_REQUEST);
            var route = target.route();
            var root = body(request);
            return switch (route) {
                case ROLE_DRAFT, POLICY_DRAFT -> {
                    if (match != null) throw invalid();
                    var proposal = draft(root);
                    // DEL-11 has no reviewed way to resolve deny_policy vs scope_rule. Never default or call a writer.
                    if (route == Route.POLICY_DRAFT) throw unavailable();
                    var draftId = operations.createRoleDraft(who, proposal, key, ids);
                    yield reference(ids, 201, "draftId", draftId);
                }
                case APPROVE, REJECT -> {
                    fields(root, "reason", "expectedRowVersion");
                    var input = new DecisionInput(route.action, target.id(), version(root, match), reason(root, route == Route.REJECT));
                    var decisionRef = operations.decide(who, input, key, ids);
                    if (input.expectedReviewSequence() != 0) throw unavailable();
                    yield reference(ids, 200, "decisionRef", decisionRef);
                }
                case ACTIVATE, REVOKE -> {
                    boolean revoke = route == Route.REVOKE;
                    if (revoke) fields(root, "approvalRef", "reason", "expectedRowVersion");
                    else {
                        if (match != null) throw invalid();
                        fields(root, "approvalRef", "reason");
                    }
                    var input = new ExecutionInput(route.action, target.id(), uuid(text(root, "approvalRef")),
                            revoke ? version(root, match) : null, reason(root, true));
                    var effect = operations.execute(who, input, key, ids);
                    if (revoke && input.expectedGrantVersion() != 0) throw unavailable();
                    yield execution(ids, target.id(), revoke, effect);
                }
            };
        } catch (Failure failure) {
            return reject(ids, switch (failure.code()) {
                case INVALID_REQUEST, VALIDATION_FAILED, AUTH_REQUIRED, ACCESS_DENIED, CONTEXT_INVALID,
                        DEPENDENCY_UNAVAILABLE, AUDIT_UNAVAILABLE, VERSION_CONFLICT, IDEMPOTENCY_CONFLICT,
                        POLICY_CONFLICT, SOD_VIOLATION -> failure.code();
                case RESOURCE_NOT_FOUND -> ACCESS_DENIED;
                default -> DEPENDENCY_UNAVAILABLE;
            });
        } catch (Rejected ignored) {
            // A raw domain planning error need not have passed the current authorization gate. Do not expose variants.
            return reject(ids, ACCESS_DENIED);
        } catch (SQLException | RuntimeException ignored) {
            return reject(ids, DEPENDENCY_UNAVAILABLE);
        }
    }

    private AuthenticatedSession authenticate(HttpServletRequest request) {
        var bearer = only(request, HttpHeaders.AUTHORIZATION, AUTH_REQUIRED);
        if (bearer == null || bearer.length() <= 7 || bearer.length() > 16_391
                || !bearer.regionMatches(true, 0, "Bearer ", 0, 7)) throw new Failure(AUTH_REQUIRED);
        return authentication.authenticate(bearer.substring(7));
    }

    private static Target target(HttpServletRequest request) {
        // Use the raw servlet URI, never a decoded/mapped variable or forwarded URL. Strip only the actual context path.
        var uri = request.getRequestURI();
        var context = request.getContextPath();
        if (uri == null || context == null || !uri.startsWith(context + "/api/v1/")) throw invalid();
        var path = uri.substring(context.length());
        for (var route : Route.values()) {
            if (route.action == null) {
                if (route.prefix.equals(path)) return new Target(route, null);
            } else if (path.length() == route.prefix.length() + 36 + route.suffix.length()
                    && path.startsWith(route.prefix) && path.endsWith(route.suffix)) {
                return new Target(route, uuid(path.substring(route.prefix.length(), route.prefix.length() + 36)));
            }
        }
        throw invalid();
    }

    private static JsonNode body(HttpServletRequest request) {
        if (request.getHeader(HttpHeaders.CONTENT_ENCODING) != null || request.getHeader(HttpHeaders.TRANSFER_ENCODING) != null) throw invalid();
        var type = only(request, HttpHeaders.CONTENT_TYPE, INVALID_REQUEST);
        var rawLength = only(request, HttpHeaders.CONTENT_LENGTH, INVALID_REQUEST);
        var length = request.getContentLengthLong();
        if (type == null || !JSON_TYPE.matcher(type).matches() || length < -1 || length == 0 || length > MAX_BODY
                || rawLength != null && (!LENGTH.matcher(rawLength).matches() || Long.parseLong(rawLength) != length)) throw invalid();
        try {
            byte[] bytes = request.getInputStream().readNBytes(MAX_BODY + 1);
            if (bytes.length == 0 || bytes.length > MAX_BODY || length >= 0 && length != bytes.length) throw invalid();
            var text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            var root = JSON.readTree(text);
            if (root == null || !root.isObject()) throw invalid();
            return root;
        } catch (IOException | JacksonException ignored) {
            throw invalid();
        }
    }

    private static DraftInput draft(JsonNode root) {
        fields(root, "code", "actions", "scope", "conditions");
        String code = text(root, "code");
        if (!CODE.matcher(code).matches() || !"COMPANY".equals(text(root, "scope"))) throw invalid();
        var actions = root.path("actions");
        if (!actions.isArray() || actions.size() == 0 || actions.size() > PROPOSABLE.size()) throw invalid();
        var proposed = new ArrayList<String>(actions.size());
        var seen = new HashSet<String>();
        for (var node : actions) {
            if (!node.isString() || !PROPOSABLE.contains(node.stringValue()) || !seen.add(node.stringValue())) throw invalid();
            proposed.add(node.stringValue());
        }
        var conditions = root.path("conditions");
        fields(conditions, "purpose", "validFrom", "validTo");
        var purpose = text(conditions, "purpose");
        if (!PURPOSE.matcher(purpose).matches()) throw invalid();
        var from = instant(text(conditions, "validFrom"));
        var to = instant(text(conditions, "validTo"));
        if (!from.isBefore(to)) throw new Failure(VALIDATION_FAILED);
        return new DraftInput(code, proposed, purpose, from, to);
    }

    private static Instant instant(String text) {
        if (!TIME.matcher(text).matches() || text.startsWith("0000-") || text.endsWith("-00:00")) throw invalid();
        try {
            var value = OffsetDateTime.parse(text).toInstant();
            if (value.isBefore(MIN_TIME) || value.isAfter(MAX_TIME)) throw invalid();
            return value;
        } catch (DateTimeException ignored) { throw invalid(); }
    }

    private static long version(JsonNode root, String match) {
        var raw = root.get("expectedRowVersion");
        if (raw != null && (!raw.isIntegralNumber() || !raw.canConvertToLong()
                || raw.longValue() < 0 || raw.longValue() > MAX_VERSION)) throw invalid();
        long effective = ApiProtocol.expectedVersion(match, raw == null ? null : raw.longValue());
        if (effective > MAX_VERSION) throw invalid();
        return effective;
    }

    private static String reason(JsonNode root, boolean required) {
        if (!required && !root.has("reason")) return null;
        var text = text(root, "reason");
        if (text.isBlank() || text.codePoints().anyMatch(cp -> Character.isISOControl(cp)
                || cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE)) throw invalid();
        return text;
    }

    private static void fields(JsonNode node, String... allowed) {
        if (!node.isObject() || !Set.of(allowed).containsAll(node.propertyNames())) throw invalid();
    }
    private static String text(JsonNode node, String field) {
        var val = node.path(field);
        if (!val.isString()) throw invalid();
        return val.stringValue();
    }
    private static UUID uuid(String text) {
        var id = ApiProtocol.parseUuid(text);
        if (ZERO.equals(id)) throw invalid();
        return id;
    }
    private static String only(HttpServletRequest request, String name, ErrorCode error) {
        var headers = request.getHeaders(name);
        if (!headers.hasMoreElements()) return null;
        var first = headers.nextElement();
        if (headers.hasMoreElements()) throw new Failure(error);
        return first;
    }

    private static ResponseEntity<?> reference(RequestIds ids, int status, String field, UUID value) {
        if (value == null || ZERO.equals(value)) throw unavailable();
        return response(status).body(ids.success(Map.of(field, value.toString())));
    }
    private static ResponseEntity<?> execution(RequestIds ids, UUID target, boolean revoke, Effect effect) {
        long version = revoke ? 1 : 0;
        var state = revoke ? GrantState.REVOKED : GrantState.ACTIVE;
        if (effect == null || !target.equals(effect.grantId()) || effect.rowVersion() != version || effect.state() != state) throw unavailable();
        return response(200).body(ids.success(Map.of("grantId", target.toString(), "rowVersion", version, "grantState", state.name())));
    }
    private static ResponseEntity.BodyBuilder response(int status) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).header(HttpHeaders.CACHE_CONTROL, "no-store");
    }
    private static ResponseEntity<?> reject(RequestIds ids, ErrorCode error) {
        var response = response(error.status());
        if (error == AUTH_REQUIRED) response.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        return response.body(ids.reject(error));
    }
    private static Failure invalid() { return new Failure(INVALID_REQUEST); }
    private static Failure unavailable() { return new Failure(DEPENDENCY_UNAVAILABLE); }

    private enum Route {
        ROLE_DRAFT("/api/v1/roles/drafts", "", null), POLICY_DRAFT("/api/v1/policies/drafts", "", null),
        APPROVE("/api/v1/grant-requests/", "/approve", Action.APPROVE), REJECT("/api/v1/grant-requests/", "/reject", Action.REJECT),
        ACTIVATE("/api/v1/grants/", "/activate", Action.ACTIVATE), REVOKE("/api/v1/grants/", "/revoke", Action.REVOKE);

        private final String prefix, suffix;
        private final Action action;
        Route(String prefix, String suffix, Action action) { this.prefix = prefix; this.suffix = suffix; this.action = action; }
    }
    private record Target(Route route, UUID id) {}

    /** Only COMPANY shape is admitted. The actual scope, draft identity and delegation are resolved inside the write boundary. */
    record DraftInput(String code, List<String> actions, String purpose, Instant validFrom, Instant validTo) {
        DraftInput { actions = List.copyOf(actions); }
        @Override public String toString() { return "Grant draft input (redacted)"; }
    }
    record DecisionInput(Action action, UUID requestLookup, long expectedReviewSequence, String reason) {
        @Override public String toString() { return "Grant decision input (redacted)"; }
    }
    record ExecutionInput(Action action, UUID grantLookup, UUID approvalLookup, Long expectedGrantVersion, String reason) {
        @Override public String toString() { return "Grant execution input (redacted)"; }
    }
    enum GrantState { ACTIVE, REVOKED }
    record Effect(UUID grantId, long rowVersion, GrantState state) {}

    /**
     * No implementation here. Return only after a durable commit (including required audit and receipt), or a replay
     * whose exact original effect is still independently readable. Recheck the verified human's current selected
     * appointment, exact action/target and complete authorization (including denials) before consulting receipts or
     * disclosing conflicts. When proof is missing/inaccessible or results are not visible, deny without details.
     * A nonzero PM-07 review precondition or PM-08 revoke precondition cannot match this candidate's original
     * sequence/version. Do not mutate or replay success for it; report VERSION_CONFLICT only after current
     * authority and visibility permit disclosure. The HTTP output check is not a replacement for that write fence.
     * Execution must resolve the trusted upstream request and exact approval from lookup keys and admit the raw
     * rationale through a protected source; these inputs are not GrantExecution.Command and supply no reasonRef.
     * Do not log rationale or treat it as evidence. The effective precondition and typed data must bind the receipt.
     */
    interface Operations {
        UUID createRoleDraft(AuthenticatedSession who, DraftInput input, String key, RequestIds ids) throws SQLException;
        UUID decide(AuthenticatedSession who, DecisionInput input, String key, RequestIds ids) throws SQLException;
        Effect execute(AuthenticatedSession who, ExecutionInput input, String key, RequestIds ids) throws SQLException;
    }
}
