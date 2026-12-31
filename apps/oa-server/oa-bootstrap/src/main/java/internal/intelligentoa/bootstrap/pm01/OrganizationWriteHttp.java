package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static internal.intelligentoa.organization.OrganizationCommands.Action.*;

import internal.intelligentoa.bootstrap.organization.OrganizationWriteRequest;
import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.organization.OrganizationCommands;
import internal.intelligentoa.organization.OrganizationCommands.Action;
import internal.intelligentoa.organization.JdbcOrganizationWriteActors;
import internal.intelligentoa.organization.OrganizationCommands.Command;
import internal.intelligentoa.organization.OrganizationCommands.Effect;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/** Unregistered PM-04/05 transport candidate; no default authority, pool or production routing. */
final class OrganizationWriteHttp {
    private static final String ORGS = "/api/v1/orgs";
    private static final String APPOINTMENTS = "/api/v1/appointments";
    private static final UUID ZERO = new UUID(0, 0);
    private final Pm01Authentication authentication;
    private final Operations operations;

    OrganizationWriteHttp(Pm01Authentication authentication, Operations operations) {
        this.authentication = Objects.requireNonNull(authentication);
        this.operations = Objects.requireNonNull(operations);
    }

    static OrganizationWriteHttp candidate(Pm01Authentication authentication, OrganizationCommands commands,
                                            JdbcOrganizationWriteActors actors) {
        Objects.requireNonNull(commands);
        Objects.requireNonNull(actors);
        return new OrganizationWriteHttp(authentication, (who, cmd, key, ids) ->
                commands.executeAuthenticated(who, actors, cmd, key, ids));
    }

    ResponseEntity<?> createOrganization(HttpServletRequest request) { return write(Route.CREATE_ORG, request); }
    ResponseEntity<?> updateOrganization(HttpServletRequest request) { return write(Route.UPDATE_ORG, request); }
    ResponseEntity<?> deactivateOrganization(HttpServletRequest request) { return write(Route.DEACTIVATE_ORG, request); }
    ResponseEntity<?> createPerson(HttpServletRequest request) { return write(Route.CREATE_PERSON, request); }
    ResponseEntity<?> updateAccount(HttpServletRequest request) { return write(Route.UPDATE_ACCOUNT, request); }
    ResponseEntity<?> createAppointment(HttpServletRequest request) { return write(Route.CREATE_APPOINTMENT, request); }
    ResponseEntity<?> endAppointment(HttpServletRequest request) { return write(Route.END_APPOINTMENT, request); }

    private ResponseEntity<?> write(Route route, HttpServletRequest request) {
        String requestId = null;
        RequestIds ids = null;
        try {
            var incoming = request.getHeaders("X-Request-Id");
            var candidate = incoming.hasMoreElements() ? incoming.nextElement() : null;
            if (!incoming.hasMoreElements()) requestId = candidate;
            String target = route.target(request);
            var who = authentication.authenticate(bearer(request));
            var input = OrganizationWriteRequest.parse(route.action, target, request);
            ids = input.ids();
            var command = input.command();
            var effect = operations.execute(who, command, input.key(), ids);
            if (effect == null || ZERO.equals(effect.resource())
                    || (command.target() != null && !command.target().equals(effect.resource()))
                    || effect.version() != (command.version() == null ? 0 : command.version() + 1)) {
                throw new Failure(DEPENDENCY_UNAVAILABLE);
            }
            // Replays have the same status and fixed projection as the original authorized effect.
            return response(route.suffix == null ? 201 : 200).body(ids.success(Map.of(
                    "resourceId", effect.resource().toString(), "rowVersion", effect.version())));
        } catch (Failure failure) {
            var safe = switch (failure.code()) {
                case INVALID_REQUEST, VALIDATION_FAILED, AUTH_REQUIRED, ACCESS_DENIED, CONTEXT_INVALID,
                        VERSION_CONFLICT, IDEMPOTENCY_CONFLICT, POLICY_CONFLICT, DEPENDENCY_UNAVAILABLE,
                        AUDIT_UNAVAILABLE -> failure.code();
                case RESOURCE_NOT_FOUND -> ACCESS_DENIED;
                default -> DEPENDENCY_UNAVAILABLE;
            };
            return reject(ids == null ? ApiProtocol.requestIds(requestId) : ids, safe);
        } catch (RuntimeException ignored) {
            return reject(ids == null ? ApiProtocol.requestIds(requestId) : ids, DEPENDENCY_UNAVAILABLE);
        }
    }

    private static String bearer(HttpServletRequest request) {
        var headers = request.getHeaders(HttpHeaders.AUTHORIZATION);
        var value = headers.hasMoreElements() ? headers.nextElement() : null;
        if (headers.hasMoreElements() || value == null || value.length() <= 7 || value.length() > 16_391
                || !value.regionMatches(true, 0, "Bearer ", 0, 7)) throw new Failure(AUTH_REQUIRED);
        return value.substring(7);
    }

    private static ResponseEntity.BodyBuilder response(int status) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).header(HttpHeaders.CACHE_CONTROL, "no-store");
    }

    private static ResponseEntity<?> reject(RequestIds ids, ErrorCode code) {
        var response = response(code.status());
        if (code == AUTH_REQUIRED) response.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        return response.body(ids.reject(code));
    }

    private enum Route {
        CREATE_ORG("POST", ORGS, null, ORG_CREATE),
        UPDATE_ORG("PATCH", ORGS + "/", "", ORG_UPDATE),
        DEACTIVATE_ORG("POST", ORGS + "/", "/deactivate", ORG_DEACTIVATE),
        CREATE_PERSON("POST", "/api/v1/people", null, PERSON_CREATE),
        UPDATE_ACCOUNT("PATCH", "/api/v1/accounts/", "", ACCOUNT_UPDATE),
        CREATE_APPOINTMENT("POST", APPOINTMENTS, null, APPOINTMENT_CREATE),
        END_APPOINTMENT("POST", APPOINTMENTS + "/", "/end", APPOINTMENT_END);

        private final String method;
        private final String prefix;
        private final String suffix;
        private final Action action;

        Route(String method, String prefix, String suffix, Action action) {
            this.method = method;
            this.prefix = prefix;
            this.suffix = suffix;
            this.action = action;
        }

        private String target(HttpServletRequest request) {
            if (!method.equals(request.getMethod())) throw new Failure(INVALID_REQUEST);
            String path = request.getRequestURI();
            String start = request.getContextPath() + prefix;
            if (suffix == null && start.equals(path)) return null;
            if (suffix != null && path != null && path.length() == start.length() + 36 + suffix.length()
                    && path.startsWith(start) && path.endsWith(suffix)) {
                return path.substring(start.length(), start.length() + 36);
            }
            throw new Failure(INVALID_REQUEST);
        }
    }

    @FunctionalInterface
    interface Operations {
        // Resolve the verified human's OA-selected actor server-side. A future implementation must
        // use the locked command boundary, returning only a committed effect or an authorized replay.
        Effect execute(AuthenticatedSession who, Command command, String key, RequestIds ids);
    }
}
