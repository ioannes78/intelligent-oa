package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;

/** Fixed same-origin bridge candidate; deliberately not a controller or bean. */
final class Pm01WebSessionHttp {
    static final String METADATA_PATH = "/oidc/pm01/session";
    static final String LOGOUT_PATH = "/oidc/pm01/logout";
    private static final Pattern CSRF = Pattern.compile("[A-Za-z0-9_-]{1,256}");
    private final Pm01WebSessionBoundary service;
    private final BrowserSessions sessions;
    private final String origin;

    Pm01WebSessionHttp(Pm01WebSessionBoundary service, BrowserSessions sessions, String approvedOrigin) {
        this.service = Objects.requireNonNull(service);
        this.sessions = Objects.requireNonNull(sessions);
        this.origin = origin(approvedOrigin);
    }

    ResponseEntity<?> profile(HttpServletRequest request) { return handle(request, false); }
    ResponseEntity<?> select(HttpServletRequest request) { return handle(request, true); }

    DirectoryReadHttp.PageReader directoryReader(HttpServletRequest request, DirectoryOrgReadRuntime.Organizations directory) {
        entry(request, false, DirectoryBrowserReadController.PATH);
        String marker = marker(request);
        csrf(request, false, marker);
        var current = sessions.current(request);
        return (pageSize, cursor) -> service.readDirectory(current, marker,
                () -> current != null && current.equals(sessions.current(request)), directory, pageSize, cursor);
    }

    ResponseEntity<?> metadata(HttpServletRequest request) {
        var ids = Pm01Controller.ids(request);
        try {
            entry(request, false, METADATA_PATH);
            Pm01Controller.validateProfileRequest(request);
            if (request.getHeaders(Pm01WebSessionBoundary.MARKER_HEADER).hasMoreElements()
                    || request.getHeaders(Pm01WebSessionBoundary.CSRF_HEADER).hasMoreElements()) throw new Failure(INVALID_REQUEST);
            var metadata = sessions.metadata(request);
            return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .header("Cross-Origin-Resource-Policy", "same-origin")
                    .header("X-Content-Type-Options", "nosniff").body(Map.of(
                            "requestId", ids.requestId(), "traceId", ids.traceId(), "data", metadata, "meta", Map.of()));
        } catch (Failure failure) {
            return rejection(ids, failure.code());
        } catch (RuntimeException ignored) {
            return rejection(ids, DEPENDENCY_UNAVAILABLE);
        }
    }

    ResponseEntity<?> logout(HttpServletRequest request) {
        var ids = Pm01Controller.ids(request);
        try {
            var proof = logoutProof(request, LOGOUT_PATH);
            if (!sessions.logoutLocal(request, proof.marker(), proof.csrf())) throw new Failure(ACCESS_DENIED);
            return ResponseEntity.noContent().header(HttpHeaders.CACHE_CONTROL, "no-store").build();
        } catch (Failure failure) {
            return rejection(ids, failure.code());
        } catch (RuntimeException ignored) {
            return rejection(ids, DEPENDENCY_UNAVAILABLE);
        }
    }

    LogoutProof logoutProof(HttpServletRequest request, String path) {
        entry(request, true, path);
        Pm01Controller.validateProfileRequest(request); // POST but no body or query.
        String marker = marker(request);
        return new LogoutProof(marker, csrf(request, true, marker));
    }

    record LogoutProof(String marker, String csrf) {
        @Override public String toString() { return "PM-01 logout proof (protected)"; }
    }

    private ResponseEntity<?> handle(HttpServletRequest request, boolean write) {
        var ids = Pm01Controller.ids(request);
        try {
            entry(request, write, write ? Pm01WebSessionBoundary.CONTEXT_PATH : Pm01WebSessionBoundary.PROFILE_PATH);
            String marker = marker(request);
            String csrf = csrf(request, write, marker);
            if (!write) Pm01Controller.validateProfileRequest(request);
            var current = sessions.current(request);
            if (current == null || !marker.equals(current.marker())) throw new Failure(AUTH_REQUIRED);
            Object body;
            if (write) {
                // Header shape is not proof. Require the server-side CSRF validator's decision for this same session/request.
                if (!sessions.csrfVerified(request, current, csrf)) throw new Failure(ACCESS_DENIED);
                var command = Pm01Controller.parse(request);
                body = service.select(current, marker, () -> current.equals(sessions.current(request)), true,
                        command.appointment(), command.version(), command.key(), ids);
            } else {
                body = service.profile(current, marker, () -> current.equals(sessions.current(request)), ids);
            }
            return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store").body(ids.success(body));
        } catch (Failure failure) {
            return rejection(ids, failure.code());
        } catch (RuntimeException ignored) {
            return rejection(ids, DEPENDENCY_UNAVAILABLE);
        }
    }

    private void entry(HttpServletRequest request, boolean write, String path) {
        if (!(write ? "POST" : "GET").equals(request.getMethod()) || !path.equals(request.getRequestURI())) {
            throw new Failure(INVALID_REQUEST);
        }
        if (request.getHeaders(HttpHeaders.AUTHORIZATION).hasMoreElements()) throw new Failure(AUTH_REQUIRED);
        String receivedOrigin = only(request, HttpHeaders.ORIGIN, ACCESS_DENIED);
        if ((write || receivedOrigin != null) && !origin.equals(receivedOrigin)) throw new Failure(ACCESS_DENIED);
    }

    private static String marker(HttpServletRequest request) {
        var marker = only(request, Pm01WebSessionBoundary.MARKER_HEADER, AUTH_REQUIRED);
        if (!Pm01WebSessionBoundary.marker(marker)) throw new Failure(AUTH_REQUIRED);
        return marker;
    }

    private static String csrf(HttpServletRequest request, boolean write, String marker) {
        var csrf = only(request, Pm01WebSessionBoundary.CSRF_HEADER, ACCESS_DENIED);
        if (write ? csrf == null || csrf.length() > 256 || !CSRF.matcher(csrf).matches() || csrf.equals(marker) : csrf != null) {
            throw new Failure(ACCESS_DENIED);
        }
        return csrf;
    }

    private static ResponseEntity<?> rejection(RequestIds ids, ErrorCode code) {
        return ResponseEntity.status(code.status()).header(HttpHeaders.CACHE_CONTROL, "no-store").body(ids.reject(code));
    }

    private static String only(HttpServletRequest request, String header, ErrorCode code) {
        var values = request.getHeaders(header);
        if (!values.hasMoreElements()) return null;
        var value = values.nextElement();
        if (values.hasMoreElements()) throw new Failure(code);
        return value;
    }

    private static String origin(String value) {
        try {
            if (value != null && value.length() <= 255) {
                var uri = URI.create(value);
                if ("https".equals(uri.getScheme()) && uri.getHost() != null && uri.getRawUserInfo() == null
                        && uri.getRawQuery() == null && uri.getRawFragment() == null && uri.getRawPath().isEmpty()
                        && uri.getPort() != 0 && uri.getPort() <= 65535
                        && uri.getRawAuthority().equals(uri.getHost() + (uri.getPort() < 0 ? "" : ":" + uri.getPort()))) return value;
            }
        } catch (IllegalArgumentException ignored) { }
        throw new IllegalArgumentException("Expected an approved exact HTTPS origin");
    }

    interface BrowserSessions {
        /** Load the current authenticated server browser session by framework session only, never by marker or request body. */
        Pm01WebSessionBoundary.ServerSession current(HttpServletRequest request);
        /** Prove CSRF for the exact request and current server session. Do not trust request attributes from untrusted filters. */
        boolean csrfVerified(HttpServletRequest request, Pm01WebSessionBoundary.ServerSession current, String presentedCsrf);
        default Metadata metadata(HttpServletRequest request) { throw new Failure(AUTH_REQUIRED); }
        default boolean logoutLocal(HttpServletRequest request, String marker, String presentedCsrf) { return false; }
    }

    record Metadata(long expiresAtMs, String sessionMarker, String csrfToken) {
        @Override public String toString() { return "PM-01 web metadata (protected)"; }
    }
}
