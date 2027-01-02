package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUTH_REQUIRED;

import internal.intelligentoa.common.ApiProtocol.Failure;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

/** Inert, single-node Servlet session adapter. No annotation, registration, cookie or SDK wiring. */
final class Pm01ServletWebSessions implements Pm01WebSessionHttp.BrowserSessions {
    private static final String KEY = Pm01ServletWebSessions.class.getName() + ".credential";
    private final Pm01WebSessionBoundary boundary;
    private final SecureRandom random = new SecureRandom();
    private final Clock clock;

    Pm01ServletWebSessions(Pm01WebSessionBoundary boundary, Clock clock) {
        this.boundary = Objects.requireNonNull(boundary);
        this.clock = Objects.requireNonNull(clock);
    }

    /**
     * Invoke only after the SDK successfully validates the one-time state/nonce flow, and before any other
     * session rotation. The installed SDK session strategy must coordinate this rotation, not rotate a second time.
     * Requires the existing cookie-based authorization-request session; refuses an already authenticated one.
     */
    void acceptCompletedCallback(HttpServletRequest request, String issuer, String subject, String sid, String accessToken,
                                 Instant sdkAccessDeadline, Instant localDeadline) {
        if (request == null || !"GET".equals(request.getMethod()) || !"/oidc/pm01/callback".equals(request.getRequestURI())) {
            throw new Failure(AUTH_REQUIRED);
        }
        var before = pendingCookieSessionId(request);
        var candidate = boundary.establish(marker(), issuer, subject, sid, accessToken, sdkAccessDeadline, localDeadline);
        rotate(request, before, null, candidate);
    }

    Pm01WebSessionBoundary.StepUp prepareStepUp(HttpServletRequest request, String marker, String csrf, String acr) {
        var expected = snapshot(request).session();
        if (!expected.marker().equals(marker) || !csrfVerified(request, expected, csrf)) throw new Failure(AUTH_REQUIRED);
        return boundary.prepareStepUp(expected, acr, () -> current(request) == expected);
    }

    void acceptStepUp(HttpServletRequest request, Pm01WebSessionBoundary.StepUp attempt, String issuer, String subject,
                      String sid, String token, Instant sdkDeadline) {
        var expected = snapshot(request);
        if (expected.session() != attempt.session()) throw new Failure(AUTH_REQUIRED);
        var candidate = boundary.establishStepUp(marker(), attempt, issuer, subject, sid, token, sdkDeadline);
        rotate(request, expected.rotatedId(), expected, candidate);
    }

    private String marker() {
        var bytes = new byte[16];
        random.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    private void rotate(HttpServletRequest request, String before, Entry expected,
                        Pm01WebSessionBoundary.ServerSession candidate) {
        var secret = new byte[32];
        random.nextBytes(secret);
        var csrf = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        /* Servlet containers can expose request-specific session facades; a shared single-node lock protects
           rotation/attachment/logout even when synchronized(session) would use different object monitors.
           No network or database calls while holding the lock. A clustered store needs its own atomicity. */
        synchronized (this) {
            try {
                var current = viaCookie(request);
                if (current == null || !before.equals(current.getId()) || current.getAttribute(KEY) != expected
                        || (expected != null && !fresh(expected)) || !clock.instant().isBefore(candidate.localExpiry())) throw new Failure(AUTH_REQUIRED);
                var rotated = request.changeSessionId();
                if (rotated == null || rotated.equals(before) || !rotated.equals(current.getId())) {
                    throw new Failure(AUTH_REQUIRED);
                }
                current.setAttribute(KEY, new Entry(rotated, candidate, csrf));
            } catch (IllegalStateException ignored) {
                throw new Failure(AUTH_REQUIRED);
            }
        }
    }

    @Override public synchronized Pm01WebSessionBoundary.ServerSession current(HttpServletRequest request) {
        var entry = read(viaCookie(request));
        return fresh(entry) ? entry.session() : null;
    }

    @Override public synchronized boolean csrfVerified(HttpServletRequest request, Pm01WebSessionBoundary.ServerSession current,
                                                        String presentedCsrf) {
        var entry = read(viaCookie(request));
        return fresh(entry) && entry.session() == current && matchesCsrf(entry, presentedCsrf);
    }

    @Override public Pm01WebSessionHttp.Metadata metadata(HttpServletRequest request) {
        var snapshot = snapshot(request);
        boundary.confirm(snapshot.session(), () -> current(request) == snapshot.session());
        synchronized (this) {
            var latest = read(viaCookie(request));
            if (latest != snapshot || !fresh(latest)) throw new Failure(AUTH_REQUIRED);
            return new Pm01WebSessionHttp.Metadata(latest.session().localExpiry().toEpochMilli(),
                    latest.session().marker(), latest.csrf());
        }
    }

    @Override public synchronized boolean logoutLocal(HttpServletRequest request, String marker, String postedCsrf) {
        return endSession(request, marker, postedCsrf, false);
    }

    synchronized boolean logoutForProvider(HttpServletRequest request, String marker, String postedCsrf) {
        return endSession(request, marker, postedCsrf, true);
    }

    // Called only under the shared Servlet session lock. No IdP or database calls.
    private boolean endSession(HttpServletRequest request, String marker, String postedCsrf, boolean requireFresh) {
        var servletSession = viaCookie(request);
        var entry = read(servletSession);
        if (entry == null || (requireFresh && !fresh(entry)) || !entry.session().marker().equals(marker)
                || !matchesCsrf(entry, postedCsrf)) return false;
        try {
            // No token use, call to IdP or write to OA. Remove first so errors never leave this adapter authenticated.
            servletSession.removeAttribute(KEY);
            servletSession.invalidate();
            return true;
        } catch (IllegalStateException ignored) {
            return false;
        }
    }

    private synchronized String pendingCookieSessionId(HttpServletRequest request) {
        var session = viaCookie(request);
        try {
            if (session != null && session.getAttribute(KEY) == null) return session.getId();
        } catch (IllegalStateException ignored) { }
        throw new Failure(AUTH_REQUIRED);
    }

    private synchronized Entry snapshot(HttpServletRequest request) {
        var entry = read(viaCookie(request));
        if (!fresh(entry)) throw new Failure(AUTH_REQUIRED);
        return entry;
    }

    private static String sessionId(HttpSession session) {
        try { return session.getId(); } catch (IllegalStateException ignored) { return null; }
    }

    private static HttpSession viaCookie(HttpServletRequest request) {
        if (request == null || !request.isSecure() || !request.isRequestedSessionIdFromCookie()
                || request.isRequestedSessionIdFromURL() || !request.isRequestedSessionIdValid()) return null;
        var session = request.getSession(false);
        // The same server session may be represented by a different container facade; bind to the exact ID.
        return session != null && Objects.equals(request.getRequestedSessionId(), sessionId(session)) ? session : null;
    }

    private static Entry read(HttpSession session) {
        if (session == null) return null;
        try {
            var value = session.getAttribute(KEY);
            return value instanceof Entry entry && entry.rotatedId().equals(session.getId()) ? entry : null;
        } catch (IllegalStateException ignored) {
            return null;
        }
    }

    private boolean fresh(Entry entry) {
        return entry != null && clock.instant().isBefore(entry.session().localExpiry());
    }

    private static boolean matchesCsrf(Entry entry, String presented) {
        return presented != null && presented.length() == entry.csrf().length()
                && MessageDigest.isEqual(entry.csrf().getBytes(StandardCharsets.US_ASCII),
                presented.getBytes(StandardCharsets.UTF_8));
    }

    private record Entry(String rotatedId, Pm01WebSessionBoundary.ServerSession session, String csrf) {
        @Override public String toString() { return "PM-01 servlet session entry (protected)"; }
    }
}
