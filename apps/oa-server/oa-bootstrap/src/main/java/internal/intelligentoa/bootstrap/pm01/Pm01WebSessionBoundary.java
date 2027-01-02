package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.identity.IdentityContextService.ContextView;
import internal.intelligentoa.identity.IdentityContextService.ProfileView;
import internal.intelligentoa.organization.DirectoryReadPort.Page;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

/** Unregistered server-side candidate. Browser input never supplies the server session or CSRF decision. */
final class Pm01WebSessionBoundary {
    static final String PROFILE_PATH = "/oidc/pm01/me";
    static final String CONTEXT_PATH = "/oidc/pm01/me/context";
    static final String MARKER_HEADER = "X-OA-Web-Session";
    static final String CSRF_HEADER = "X-CSRF-TOKEN";
    private static final Pattern MARKER = Pattern.compile("[a-f0-9]{32}");
    private static final String ZERO_MARKER = "0".repeat(32);
    private static final long MAX_VERSION = 9_007_199_254_740_991L;
    private final Pm01Authentication authentication;
    private final Pm01Controller.Operations operations;
    private final Clock clock;
    private final Optional<Pm01MfaEvidencePolicy> profileMfa;

    Pm01WebSessionBoundary(Pm01Authentication authentication, Pm01Controller.Operations operations, Clock clock) {
        this(authentication, operations, clock, Optional.empty());
    }

    /** Local candidate with an explicit server-supplied policy. The Spring runtime defaults to off. */
    static Pm01WebSessionBoundary requiringProfileMfa(Pm01Authentication authentication,
                                                     Pm01Controller.Operations operations, Clock clock,
                                                     Pm01MfaEvidencePolicy profileMfa) {
        return new Pm01WebSessionBoundary(authentication, operations, clock, Optional.of(profileMfa));
    }

    private Pm01WebSessionBoundary(Pm01Authentication authentication, Pm01Controller.Operations operations, Clock clock,
                                  Optional<Pm01MfaEvidencePolicy> profileMfa) {
        this.authentication = Objects.requireNonNull(authentication);
        this.operations = Objects.requireNonNull(operations);
        this.clock = Objects.requireNonNull(clock);
        this.profileMfa = profileMfa;
    }

    /**
     * Only a trusted completed SDK callback may call this. The caller rotates its framework session and supplies a new
     * server marker and an approved finite local deadline; this method neither saves a session nor sets a cookie.
     */
    ServerSession establish(String serverMarker, String issuer, String subject, String sid, String accessToken,
                            Instant sdkAccessDeadline, Instant localDeadline) {
        return establish(serverMarker, issuer, subject, sid, accessToken, sdkAccessDeadline, localDeadline, null);
    }

    StepUp prepareStepUp(ServerSession current, String requestedAcr, BooleanSupplier stillCurrent) {
        var policy = profileMfa.orElseThrow(() -> new Failure(ACCESS_DENIED));
        if (current == null) throw new Failure(AUTH_REQUIRED);
        var evidence = authenticate(current, current.marker(), stillCurrent).mfa().orElse(null);
        // A weak but signed factor event is the baseline. Do not mint a replacement for silent SSO reuse.
        if (evidence == null || policy.satisfies(evidence)) throw new Failure(ACCESS_DENIED);
        return new StepUp(current, requestedAcr, evidence.authenticatedAt(), clock.instant());
    }

    ServerSession establishStepUp(String marker, StepUp attempt, String issuer, String subject, String sid,
                                  String token, Instant sdkDeadline) {
        var old = attempt.session();
        if (!old.issuer().equals(issuer) || !old.subject().equals(subject) || !old.sid().equals(sid)
                || old.accessToken().equals(token)) throw new Failure(AUTH_REQUIRED);
        // Elevation is not a login or renewal: preserve the existing OA absolute deadline.
        return establish(marker, issuer, subject, sid, token, sdkDeadline, old.localExpiry(), attempt);
    }

    private ServerSession establish(String serverMarker, String issuer, String subject, String sid, String accessToken,
                                  Instant sdkAccessDeadline, Instant localDeadline, StepUp attempt) {
        Instant started = clock.instant();
        if (!marker(serverMarker) || sdkAccessDeadline == null || localDeadline == null
                || !started.isBefore(sdkAccessDeadline) || !started.isBefore(localDeadline)) throw new Failure(AUTH_REQUIRED);
        var verified = authentication.bindBrowserAccess(accessToken, issuer, subject, sid);
        var browserDeadline = sdkAccessDeadline.isBefore(localDeadline) ? sdkAccessDeadline : localDeadline;
        if (verified.expiry().isBefore(browserDeadline)) browserDeadline = verified.expiry();
        var now = clock.instant();
        if (now.isBefore(started) || !now.isBefore(browserDeadline)) throw new Failure(AUTH_REQUIRED);
        if (attempt != null) {
            var evidence = verified.mfa().orElse(null);
            if (evidence == null || !attempt.requestedAcr().equals(evidence.acr())
                    || !evidence.authenticatedAt().isAfter(attempt.previousAuthentication())
                    // Keycloak NumericDate has second precision. Allow the current second, never an earlier one.
                    || evidence.authenticatedAt().getEpochSecond() < attempt.startedAt().getEpochSecond()) {
                throw new Failure(ACCESS_DENIED);
            }
            requireProfileEvidence(verified);
        }
        return new ServerSession(serverMarker, issuer, subject, sid, accessToken, verified.expiry(), browserDeadline);
    }

    /** Correlation only: marker cannot load a session. The transport must first load the current cookie session. */
    ProfileView profile(ServerSession current, String presentedMarker, BooleanSupplier stillCurrent, RequestIds ids) {
        var verified = authenticate(current, presentedMarker, stillCurrent);
        requireProfileEvidence(verified);
        var profile = operations.profile(verified.session(), ids);
        recheck(current, stillCurrent);
        requireProfileEvidence(verified);
        return profile;
    }

    private void requireProfileEvidence(Pm01Authentication.Authentication verified) {
        if (profileMfa.isPresent() && !profileMfa.get().satisfies(verified.mfa().orElse(null))) {
            throw new Failure(ACCESS_DENIED);
        }
    }

    Page readDirectory(
            ServerSession current, String presentedMarker, BooleanSupplier stillCurrent,
            DirectoryOrgReadRuntime.Organizations directory, int pageSize, String cursor) throws SQLException {
        var actor = authenticate(current, presentedMarker, stillCurrent);
        var page = directory.readOrganizations(actor.session(), pageSize, cursor);
        recheck(current, stillCurrent);
        return page;
    }

    /** The HTTP integration must supply a verified CSRF decision and the current-session readback for this request. */
    ContextView select(ServerSession current, String presentedMarker, BooleanSupplier stillCurrent, boolean csrfVerified,
                       UUID appointment, long version, String idempotencyKey, RequestIds ids) {
        if (!csrfVerified) throw new Failure(ACCESS_DENIED);
        if (appointment == null || appointment.equals(new UUID(0, 0)) || version < 0 || version > MAX_VERSION) {
            throw new Failure(INVALID_REQUEST);
        }
        String key = ApiProtocol.idempotencyKey(idempotencyKey);
        var actor = authenticate(current, presentedMarker, stillCurrent);
        var result = operations.select(actor.session(), appointment, version, key, ids);
        // A post-effect session change cannot retroactively undo a commit, but must suppress its response.
        recheck(current, stillCurrent);
        return result;
    }

    // Metadata bootstrap is also live-checked. This grants no OA profile or switch permission.
    void confirm(ServerSession current, BooleanSupplier stillCurrent) {
        if (current == null) throw new Failure(AUTH_REQUIRED);
        authenticate(current, current.marker(), stillCurrent);
    }

    private Pm01Authentication.Authentication authenticate(ServerSession current, String presentedMarker,
                                                           BooleanSupplier stillCurrent) {
        if (current == null || !marker(presentedMarker) || !presentedMarker.equals(current.marker())
                || !fresh(current, clock.instant())) throw new Failure(AUTH_REQUIRED);
        var verified = authentication.authenticateBrowserWithEvidence(current.accessToken(), current.issuer(), current.subject(),
                current.sid(), current.accessExpiry());
        recheck(current, stillCurrent);
        return verified;
    }

    private void recheck(ServerSession current, BooleanSupplier stillCurrent) {
        if (stillCurrent == null || !stillCurrent.getAsBoolean() || !fresh(current, clock.instant())) throw new Failure(AUTH_REQUIRED);
    }

    static boolean marker(String value) {
        return value != null && value.length() == 32 && MARKER.matcher(value).matches() && !ZERO_MARKER.equals(value);
    }

    private static boolean fresh(ServerSession current, Instant at) {
        return current.localExpiry() != null && current.accessExpiry() != null && at.isBefore(current.localExpiry())
                && at.isBefore(current.accessExpiry());
    }

    record StepUp(ServerSession session, String requestedAcr, Instant previousAuthentication, Instant startedAt) {
        @Override public String toString() { return "PM-01 step-up binding (protected)"; }
    }

    /** Server storage only, created after SDK validates callback; no refresh token, roles or business authorization. */
    record ServerSession(String marker, String issuer, String subject, String sid, String accessToken,
                         Instant accessExpiry, Instant localExpiry) {
        @Override public String toString() { return "PM-01 web session (protected)"; }
    }
}
