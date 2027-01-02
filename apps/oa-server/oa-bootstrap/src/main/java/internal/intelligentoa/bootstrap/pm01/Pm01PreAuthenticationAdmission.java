package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.RATE_LIMITED;

import internal.intelligentoa.common.ApiProtocol.Failure;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Unwired PM-01 resource-protection candidate, not an authentication or identity decision.
 * One in-memory bucket per explicitly selected endpoint and instance; no request-derived keys.
 * A shared quota can be exhausted by any caller, and bursts can straddle a window boundary.
 * This protects neither individual accounts nor other replicas; no deployment defaults are implied.
 */
final class Pm01PreAuthenticationAdmission {
    enum Endpoint {
        LOGIN(Pm01SpringOidcLogin.LOGIN),
        CALLBACK(Pm01SpringOidcLogin.CALLBACK);

        private final String path;

        Endpoint(String path) { this.path = path; }
    }

    record Limit(int requests, long windowNanos) {
        Limit {
            if (requests <= 0 || windowNanos <= 0) throw new IllegalArgumentException("Invalid admission limit");
        }
    }

    private final Map<Endpoint, Bucket> buckets;
    private final LongSupplier monotonicNanos;

    /** Use a monotonic elapsed-time source with System.nanoTime semantics. No default thresholds. */
    Pm01PreAuthenticationAdmission(Map<Endpoint, Limit> selected, LongSupplier monotonicNanos) {
        this.monotonicNanos = Objects.requireNonNull(monotonicNanos);
        if (selected.isEmpty()) throw new IllegalArgumentException("Select a protected PM-01 endpoint");
        var configured = new EnumMap<Endpoint, Bucket>(Endpoint.class);
        selected.forEach((endpoint, limit) -> configured.put(endpoint, new Bucket(Objects.requireNonNull(limit))));
        buckets = Map.copyOf(configured);
    }

    /** Invoke before expensive work. Passing or not matching never authorizes a request. */
    void requireCapacity(HttpServletRequest request) {
        if (request.getDispatcherType() != DispatcherType.REQUEST || !"GET".equals(request.getMethod())
                || !"".equals(request.getContextPath())) return;
        var path = request.getRequestURI();
        for (var entry : buckets.entrySet()) {
            if (entry.getKey().path.equals(path)) {
                if (!entry.getValue().take(monotonicNanos)) throw new Failure(RATE_LIMITED);
                return;
            }
        }
    }

    private static final class Bucket {
        private final Limit limit;
        private long started;
        private int used;

        private Bucket(Limit limit) { this.limit = limit; }

        /** Linearize the clock sample, rollover and admission under the same endpoint lock. */
        private synchronized boolean take(LongSupplier clock) {
            long now = clock.getAsLong();
            // Elapsed subtraction supports nanoTime wrap (for elapsed times under 2^63 ns).
            // A backward sample does not open a new window. A denial does not extend it.
            if (used == 0 || now - started >= limit.windowNanos()) {
                started = now;
                used = 0;
            }
            if (used >= limit.requests()) return false;
            used++;
            return true;
        }
    }
}
