package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityContextService.ContextView;
import internal.intelligentoa.identity.IdentityContextService.ProfileView;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.Collections;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** PM-01 only. Authentication is bearer-only: cookies and forwarded identity are never consulted. */
@RestController
@ConditionalOnProperty(name = "oa.pm01.enabled", havingValue = "true")
final class Pm01Controller {
    private static final int MAX_BODY_BYTES = 4096;
    private static final int MAX_BEARER = 16384;
    private static final long MAX_VERSION = 9_007_199_254_740_991L;
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final Pm01Authentication authentication;
    private final Operations service;

    Pm01Controller(Pm01Authentication authentication, Operations service) {
        this.authentication = authentication;
        this.service = service;
    }

    @GetMapping(path = "/api/v1/me", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> profile(HttpServletRequest request) {
        var ids = ids(request);
        try {
            var session = authenticate(request);
            validateProfileRequest(request);
            return success(ids, service.profile(session, ids));
        } catch (Failure failure) {
            return rejection(ids, failure);
        }
    }

    @PostMapping(path = "/api/v1/me/context", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> select(HttpServletRequest request) {
        var ids = ids(request);
        try {
            var session = authenticate(request);
            var command = parse(request);
            return success(ids, service.select(session, command.appointment(), command.version(), command.key(), ids));
        } catch (Failure failure) {
            return rejection(ids, failure);
        }
    }

    private AuthenticatedSession authenticate(HttpServletRequest request) {
        String header = only(request, HttpHeaders.AUTHORIZATION, AUTH_REQUIRED);
        if (header == null || header.length() <= 7 || header.length() > MAX_BEARER + 7
                || !header.regionMatches(true, 0, "Bearer ", 0, 7)) throw new Failure(AUTH_REQUIRED);
        return authentication.authenticate(header.substring(7));
    }

    static void validateProfileRequest(HttpServletRequest request) {
        if (request.getQueryString() != null || request.getContentLengthLong() > 0
                || request.getHeader(HttpHeaders.TRANSFER_ENCODING) != null) throw new Failure(INVALID_REQUEST);
    }

    static Command parse(HttpServletRequest request) {
        if (request.getQueryString() != null || request.getContentLengthLong() > MAX_BODY_BYTES
                || request.getHeader(HttpHeaders.CONTENT_ENCODING) != null) throw new Failure(INVALID_REQUEST);
        String contentType = only(request, HttpHeaders.CONTENT_TYPE, INVALID_REQUEST);
        try {
            if (contentType == null || !MediaType.APPLICATION_JSON.equalsTypeAndSubtype(MediaType.parseMediaType(contentType))) {
                throw new Failure(INVALID_REQUEST);
            }
            byte[] bytes = request.getInputStream().readNBytes(MAX_BODY_BYTES + 1);
            if (bytes.length == 0 || bytes.length > MAX_BODY_BYTES) throw new Failure(INVALID_REQUEST);
            var root = JSON.readTree(bytes);
            if (root == null || !root.isObject() || root.properties().stream().anyMatch(
                    entry -> !entry.getKey().equals("appointmentId") && !entry.getKey().equals("expectedRowVersion"))) {
                throw new Failure(INVALID_REQUEST);
            }
            var appointment = root.get("appointmentId");
            if (appointment == null || !appointment.isString()) throw new Failure(INVALID_REQUEST);
            var version = root.get("expectedRowVersion");
            if (version != null && (!version.isIntegralNumber() || !version.canConvertToLong() || version.longValue() < 0)) {
                throw new Failure(INVALID_REQUEST);
            }
            long expected = ApiProtocol.expectedVersion(only(request, HttpHeaders.IF_MATCH, INVALID_REQUEST),
                    version == null ? null : version.longValue());
            if (expected > MAX_VERSION) throw new Failure(INVALID_REQUEST);
            return new Command(ApiProtocol.parseUuid(appointment.stringValue()), expected,
                    ApiProtocol.idempotencyKey(only(request, "Idempotency-Key", INVALID_REQUEST)));
        } catch (IOException | JacksonException | IllegalArgumentException ignored) {
            throw new Failure(INVALID_REQUEST);
        }
    }

    static RequestIds ids(HttpServletRequest request) {
        var received = Collections.list(request.getHeaders("X-Request-Id"));
        return ApiProtocol.requestIds(received.size() == 1 ? received.getFirst() : null);
    }

    private static String only(HttpServletRequest request, String name, ApiProtocol.ErrorCode failure) {
        var headers = request.getHeaders(name);
        if (!headers.hasMoreElements()) return null;
        String value = headers.nextElement();
        if (headers.hasMoreElements()) throw new Failure(failure);
        return value;
    }

    private static ResponseEntity<?> success(RequestIds ids, Object body) {
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store").body(ids.success(body));
    }

    private static ResponseEntity<?> rejection(RequestIds ids, Failure failure) {
        var response = ResponseEntity.status(failure.code().status()).header(HttpHeaders.CACHE_CONTROL, "no-store");
        if (failure.code() == AUTH_REQUIRED) response.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        return response.body(ids.reject(failure.code()));
    }

    interface Operations {
        ProfileView profile(AuthenticatedSession session, RequestIds ids);
        ContextView select(AuthenticatedSession session, UUID appointment, long expected, String key, RequestIds ids);
    }

    record Command(UUID appointment, long version, String key) {}
}
