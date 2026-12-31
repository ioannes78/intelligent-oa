package internal.intelligentoa.bootstrap.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.AccountLifecycle;
import internal.intelligentoa.organization.AppointmentLifecycle;
import internal.intelligentoa.organization.OrganizationCommands.*;
import internal.intelligentoa.organization.OrganizationTree;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Unregistered transport boundary. Parses lookup inputs only; never constructs an authenticated actor. */
public final class OrganizationWriteRequest {
    private static final int MAX_BODY = 4096;
    private static final Pattern CONTENT_TYPE = Pattern.compile("application/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:UTF-8|\"UTF-8\"))?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern SIZE = Pattern.compile("0|[1-9][0-9]{0,3}");
    private static final Pattern TIME = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](?:\\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})");
    private static final UUID ZERO = new UUID(0, 0);
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

    private OrganizationWriteRequest() {}

    /** The action is fixed by the caller's matched route, not by a header or JSON discriminator. */
    public static Parsed parse(Action action, String pathId, HttpServletRequest request) {
        if (action == null || request == null || request.getQueryString() != null || request.getHeader(HttpHeaders.CONTENT_ENCODING) != null) {
            throw invalid();
        }
        boolean existing = switch (action) {
            case ORG_UPDATE, ORG_DEACTIVATE, ACCOUNT_UPDATE, APPOINTMENT_END -> true;
            default -> false;
        };
        if (existing != (pathId != null)) throw invalid();
        UUID target = existing ? id(pathId) : null;
        only(request, HttpHeaders.AUTHORIZATION); // Duplicate header is invalid; authenticity is a separate boundary.
        String requestId = only(request, "X-Request-Id");
        String key = ApiProtocol.idempotencyKey(only(request, "Idempotency-Key"));
        String match = only(request, HttpHeaders.IF_MATCH);
        if (!existing && match != null) throw invalid();
        String type = only(request, HttpHeaders.CONTENT_TYPE);
        if (type == null || !CONTENT_TYPE.matcher(type).matches()) throw invalid();
        var length = request.getContentLengthLong();
        var rawLength = only(request, HttpHeaders.CONTENT_LENGTH);
        var transfer = only(request, HttpHeaders.TRANSFER_ENCODING);
        if (length < -1 || length == 0 || length > MAX_BODY
                || transfer != null && (!"chunked".equalsIgnoreCase(transfer) || rawLength != null || length != -1)
                || rawLength != null && (!SIZE.matcher(rawLength).matches() || Long.parseLong(rawLength) != length)) throw invalid();
        var root = body(request, length);
        var expected = existing ? version(root, match) : null;
        var command = switch (action) {
            case ORG_CREATE -> createOrg(root);
            case ORG_UPDATE -> {
                fields(root, "kind", "parentId", "code", "name", "expectedRowVersion");
                var kind = kind(root);
                if (!root.has("parentId")) throw invalid();
                yield new UpdateOrg(target, expected, kind, ref(root, "parentId", true), text(root, "code", 64), orgName(root, kind));
            }
            case ORG_DEACTIVATE -> {
                fields(root, "kind", "expectedRowVersion");
                yield new DeactivateOrg(target, expected, kind(root));
            }
            case PERSON_CREATE -> {
                fields(root, "personNo", "name");
                yield new CreatePerson(text(root, "personNo", 64), text(root, "name", 100));
            }
            case ACCOUNT_UPDATE -> {
                fields(root, "accountState", "expectedRowVersion");
                AccountLifecycle.State state = switch (text(root, "accountState", 8)) {
                    case "ACTIVE" -> AccountLifecycle.State.ACTIVE;
                    case "DISABLED" -> AccountLifecycle.State.DISABLED;
                    default -> throw invalid();
                };
                yield new UpdateAccount(target, expected, state);
            }
            case APPOINTMENT_CREATE -> createAppointment(root);
            case APPOINTMENT_END -> {
                fields(root, "endAt", "expectedRowVersion");
                yield new EndAppointment(target, expected, timestamp(root, "endAt", false));
            }
        };
        return new Parsed(command, key, ApiProtocol.requestIds(requestId));
    }

    private static CreateOrg createOrg(JsonNode root) {
        fields(root, "kind", "companyId", "parentId", "code", "name");
        var kind = kind(root);
        if (kind == OrganizationTree.Kind.COMPANY && root.has("companyId")) throw invalid();
        UUID company = kind == OrganizationTree.Kind.DEPARTMENT ? ref(root, "companyId", false) : null;
        return new CreateOrg(kind, company, ref(root, "parentId", true), text(root, "code", 64), orgName(root, kind));
    }

    private static CreateAppointment createAppointment(JsonNode root) {
        fields(root, "personId", "companyId", "departmentId", "positionId", "primary", "validFrom", "validTo");
        var primary = root.path("primary");
        if (!primary.isBoolean()) throw invalid();
        var from = timestamp(root, "validFrom", false);
        var to = timestamp(root, "validTo", true);
        if (to != null && !from.isBefore(to)) throw new Failure(ApiProtocol.ErrorCode.VALIDATION_FAILED);
        return new CreateAppointment(new AppointmentLifecycle.CreateRequest(ref(root, "personId", false), ref(root, "companyId", false),
                ref(root, "departmentId", false), ref(root, "positionId", false), primary.booleanValue(), from, to));
    }

    private static JsonNode body(HttpServletRequest request, long length) {
        try {
            byte[] raw = request.getInputStream().readNBytes(MAX_BODY + 1);
            if (raw.length == 0 || raw.length > MAX_BODY || length >= 0 && raw.length != length) throw invalid();
            String input = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
            var root = JSON.readTree(input);
            if (root == null || !root.isObject()) throw invalid();
            return root;
        } catch (IOException | tools.jackson.core.JacksonException ignored) {
            throw invalid();
        }
    }

    private static long version(JsonNode root, String match) {
        var raw = root.get("expectedRowVersion");
        if (raw != null && (!raw.isIntegralNumber() || !raw.canConvertToLong())) throw invalid();
        return ApiProtocol.expectedVersion(match, raw == null ? null : raw.longValue());
    }

    private static OrganizationTree.Kind kind(JsonNode root) {
        return switch (text(root, "kind", 10)) {
            case "COMPANY" -> OrganizationTree.Kind.COMPANY;
            case "DEPARTMENT" -> OrganizationTree.Kind.DEPARTMENT;
            default -> throw invalid();
        };
    }

    private static String orgName(JsonNode root, OrganizationTree.Kind kind) {
        return text(root, "name", kind == OrganizationTree.Kind.COMPANY ? 200 : 100);
    }

    private static UUID ref(JsonNode root, String name, boolean optional) {
        var value = root.get(name);
        if (optional && (value == null || value.isNull())) return null;
        return id(text(root, name, 36));
    }

    private static UUID id(String id) {
        UUID value = ApiProtocol.parseUuid(id);
        if (ZERO.equals(value)) throw invalid();
        return value;
    }

    private static Instant timestamp(JsonNode root, String name, boolean optional) {
        var value = root.get(name);
        if (optional && (value == null || value.isNull())) return null;
        var raw = text(root, name, 32);
        if (!TIME.matcher(raw).matches() || raw.startsWith("0000-") || raw.endsWith("-00:00")) throw invalid();
        try {
            return OffsetDateTime.parse(raw).toInstant();
        } catch (DateTimeException ignored) {
            throw invalid();
        }
    }

    private static String text(JsonNode root, String name, int max) {
        var value = root.path(name);
        if (!value.isString()) throw invalid();
        String text = value.stringValue();
        if (text.isBlank() || text.codePointCount(0, text.length()) > max || text.codePoints().anyMatch(cp ->
                Character.isISOControl(cp) || cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE)) throw invalid();
        return text;
    }

    private static void fields(JsonNode root, String... names) {
        if (!Set.of(names).containsAll(root.propertyNames())) throw invalid();
    }

    private static String only(HttpServletRequest request, String name) {
        var headers = request.getHeaders(name);
        if (!headers.hasMoreElements()) return null;
        var first = headers.nextElement();
        if (headers.hasMoreElements()) throw invalid();
        return first;
    }

    private static Failure invalid() { return new Failure(INVALID_REQUEST); }

    public record Parsed(Command command, String key, ApiProtocol.RequestIds ids) {
        @Override public String toString() { return "PM-04/05 request (redacted)"; }
    }
}
