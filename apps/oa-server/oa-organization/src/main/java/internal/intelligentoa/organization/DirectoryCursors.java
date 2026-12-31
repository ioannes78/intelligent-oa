package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.JdbcCurrentHumanSession.Context;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.UUID;
import java.util.function.LongSupplier;

/** Bounded, process-local opaque handles; caches no rows or authorization grants. */
final class DirectoryCursors {
    private static final int MAX_CAPACITY = 16_384;
    private static final Duration MAX_TTL = Duration.ofMinutes(15);
    private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<>();
    private final LongSupplier ticks;
    private final long ttl;
    private final int capacity;

    DirectoryCursors(int capacity, Duration lifetime) { this(capacity, lifetime, System::nanoTime); }

    DirectoryCursors(int capacity, Duration lifetime, LongSupplier ticks) {
        if (capacity < 1 || capacity > MAX_CAPACITY || lifetime == null || lifetime.isZero()
                || lifetime.isNegative() || lifetime.compareTo(MAX_TTL) > 0) throw new IllegalArgumentException("Invalid cursor policy");
        this.capacity = capacity;
        this.ticks = Objects.requireNonNull(ticks);
        this.ttl = lifetime.toNanos();
    }

    synchronized OrganizationDirectory.Key resolve(String handle, Binding expected) {
        var entry = entries.get(handle);
        if (entry == null || stale(entry, ticks.getAsLong()) || !entry.binding().equals(expected)) {
            throw new Failure(INVALID_REQUEST);
        }
        return entry.after();
    }

    synchronized String issue(Binding binding, OrganizationDirectory.Key after) {
        long now = ticks.getAsLong();
        Iterator<Entry> oldest = entries.values().iterator();
        while (oldest.hasNext()) {
            Entry entry = oldest.next();
            if (entries.size() < capacity && !stale(entry, now)) break;
            oldest.remove();
        }
        String handle;
        do { handle = UUID.randomUUID().toString().replace("-", ""); } while (entries.containsKey(handle));
        entries.put(handle, new Entry(binding, after, now));
        return handle;
    }

    private boolean stale(Entry entry, long now) { return now - entry.issued() >= ttl; }

    /** Includes tenant/session/account/appointment, selection version, account/tenant epochs and exact read query. */
    record Binding(Context context, OrganizationDirectory.Action action, OrganizationDirectory.Version role,
                   OrganizationDirectory.Version rule, long revision, Instant validFrom, Instant validTo,
                   int pageSize, PeopleVisibility.Marker projection) {}
    private record Entry(Binding binding, OrganizationDirectory.Key after, long issued) {}
}
