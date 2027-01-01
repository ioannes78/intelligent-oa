package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.organization.DirectoryReadPort;
import internal.intelligentoa.organization.DirectoryReadPort.Kind;
import internal.intelligentoa.organization.DirectoryReadPort.Page;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import tools.jackson.databind.node.JsonNodeFactory;

/** Standalone transport candidate only: no controller stereotype, bean, registration or enable flag. */
final class DirectoryReadHttp {
    private static final String ORGS = "/api/v1/orgs";
    private static final String PEOPLE = "/api/v1/people";
    private static final Pattern PAGE_SIZE = Pattern.compile("[1-9][0-9]{0,2}");
    private static final Pattern CURSOR = Pattern.compile("[0-9a-f]{32}");
    private final Pm01Authentication authentication;
    private final DirectoryReadPort directory;

    DirectoryReadHttp(Pm01Authentication authentication, DirectoryReadPort directory) {
        this.authentication = Objects.requireNonNull(authentication);
        this.directory = Objects.requireNonNull(directory);
    }

    ResponseEntity<?> organizations(HttpServletRequest request) {
        return read(request, ORGS, incoming -> bearerReader(incoming, false));
    }

    ResponseEntity<?> people(HttpServletRequest request) {
        return read(request, PEOPLE, incoming -> bearerReader(incoming, true));
    }

    ResponseEntity<?> browserOrganizations(HttpServletRequest request, Pm01WebSessionHttp browser) {
        return read(request, DirectoryBrowserReadController.PATH,
                incoming -> browser.directoryReader(incoming, directory::readOrganizations));
    }

    private PageReader bearerReader(HttpServletRequest request, boolean people) {
        var value = onlyHeader(request, HttpHeaders.AUTHORIZATION, AUTH_REQUIRED);
        if (value == null || !value.regionMatches(true, 0, "Bearer ", 0, 7) || value.length() <= 7
                || value.length() > 16_391) throw new Failure(AUTH_REQUIRED);
        var actor = authentication.authenticate(value.substring(7));
        return people ? (size, cursor) -> directory.readPeople(actor, size, cursor)
                : (size, cursor) -> directory.readOrganizations(actor, size, cursor);
    }

    private ResponseEntity<?> read(HttpServletRequest request, String path, Function<HttpServletRequest, PageReader> authenticate) {
        boolean browser = DirectoryBrowserReadController.PATH.equals(path);
        var incoming = request.getHeaders("X-Request-Id");
        String requestId = incoming.hasMoreElements() ? incoming.nextElement() : null;
        var ids = ApiProtocol.requestIds(incoming.hasMoreElements() ? null : requestId);
        try {
            if (!"GET".equals(request.getMethod()) || !(request.getContextPath() + path).equals(request.getRequestURI())) {
                throw new Failure(INVALID_REQUEST);
            }
            var reader = authenticate.apply(request);
            var query = query(request.getQueryString());
            var length = onlyHeader(request, HttpHeaders.CONTENT_LENGTH, INVALID_REQUEST);
            if ((length != null && !"0".equals(length)) || request.getContentLengthLong() > 0
                    || request.getHeader(HttpHeaders.TRANSFER_ENCODING) != null
                    || request.getHeader(HttpHeaders.CONTENT_ENCODING) != null
                    || request.getInputStream().read() != -1) throw new Failure(INVALID_REQUEST);
            var page = reader.read(query.pageSize(), query.cursor());
            return response(200, browser).body(project(ids, page, query.pageSize(), PEOPLE.equals(path)));
        } catch (Failure failure) {
            var safe = switch (failure.code()) {
                case INVALID_REQUEST, AUTH_REQUIRED, ACCESS_DENIED, CONTEXT_INVALID, DEPENDENCY_UNAVAILABLE -> failure.code();
                default -> DEPENDENCY_UNAVAILABLE;
            };
            return reject(ids, safe, browser);
        } catch (IOException ignored) {
            return reject(ids, INVALID_REQUEST, browser);
        } catch (SQLException | RuntimeException ignored) {
            return reject(ids, DEPENDENCY_UNAVAILABLE, browser);
        }
    }

    private static Query query(String raw) {
        if (raw == null) return new Query(ApiProtocol.DEFAULT_PAGE_SIZE, null);
        if (raw.isEmpty() || raw.length() > 64) throw new Failure(INVALID_REQUEST);
        Integer size = null;
        String cursor = null;
        // All legal keys and values are unreserved ASCII; no decoding, aliases or duplicate parameters.
        for (String part : raw.split("&", -1)) {
            if (part.startsWith("pageSize=") && size == null && PAGE_SIZE.matcher(part.substring(9)).matches()) {
                size = Integer.valueOf(part.substring(9));
            } else if (part.startsWith("cursor=") && cursor == null && CURSOR.matcher(part.substring(7)).matches()) {
                cursor = part.substring(7);
            } else {
                throw new Failure(INVALID_REQUEST);
            }
        }
        return new Query(ApiProtocol.pageSize(size), cursor);
    }

    private static Object project(RequestIds ids, Page page, int size, boolean people) throws SQLException {
        if (page == null || page.items().size() > size || page.nextCursor() != null
                && (!CURSOR.matcher(page.nextCursor()).matches() || page.items().size() != size)) throw invalidPage();
        var result = JsonNodeFactory.instance.objectNode();
        result.put("requestId", ids.requestId()).put("traceId", ids.traceId());
        var data = result.putArray("data");
        var seen = new HashSet<RowId>();
        for (var entry : page.items()) {
            if (entry.kind() == null || (entry.kind() == Kind.PERSON) != people || entry.id() == null
                    || entry.id().equals(new UUID(0, 0)) || !seen.add(new RowId(entry.kind(), entry.id()))) throw invalidPage();
            String name = entry.name();
            if (name == null ? !people : name.isBlank() || name.length() > (people ? 200 : 400)
                    || name.codePointCount(0, name.length()) > (people ? 100 : 200)
                    || name.codePoints().anyMatch(cp -> Character.isISOControl(cp)
                            || cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE)) throw invalidPage();
            var row = data.addObject().put("kind", entry.kind().name()).put("id", entry.id().toString());
            if (name != null) row.put("name", name);
        }
        var meta = result.putObject("meta");
        if (page.nextCursor() == null) meta.putNull("cursor");
        else meta.put("cursor", page.nextCursor());
        return result;
    }

    private static SQLException invalidPage() { return new SQLException("Invalid directory transport projection"); }

    private static String onlyHeader(HttpServletRequest request, String name, ErrorCode error) {
        var headers = request.getHeaders(name);
        if (!headers.hasMoreElements()) return null;
        String value = headers.nextElement();
        if (headers.hasMoreElements()) throw new Failure(error);
        return value;
    }

    private static ResponseEntity.BodyBuilder response(int status, boolean browser) {
        var response = ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.CACHE_CONTROL, "no-store");
        if (browser) response.header("Cross-Origin-Resource-Policy", "same-origin").header("X-Content-Type-Options", "nosniff");
        return response;
    }

    private static ResponseEntity<?> reject(RequestIds ids, ErrorCode code, boolean browser) {
        var response = response(code.status(), browser);
        if (code == AUTH_REQUIRED && !browser) response.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        return response.body(ids.reject(code));
    }

    private record Query(int pageSize, String cursor) {}
    private record RowId(Kind kind, UUID id) {}
    @FunctionalInterface
    interface PageReader {
        Page read(int size, String cursor) throws SQLException;
    }
}
