package internal.intelligentoa.audit;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;

import internal.intelligentoa.common.ApiProtocol.Failure;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.UUID;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/** Short-lived opaque continuations; no rows or authorization cached. */
final class AuditPageHandles {
    private static final Pattern HANDLE = Pattern.compile("[0-9a-f]{32}");
    private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<>();
    private final int capacity;
    private final long lifetime;
    private final LongSupplier ticks;

    AuditPageHandles(int capacity, Duration lifetime, LongSupplier ticks) {
        if (capacity < 1 || capacity > 16_384 || lifetime == null || lifetime.isNegative()
                || lifetime.isZero() || lifetime.compareTo(Duration.ofMinutes(15)) > 0) {
            throw new IllegalArgumentException("Invalid audit continuation policy");
        }
        this.capacity = capacity;
        this.lifetime = lifetime.toNanos();
        this.ticks = Objects.requireNonNull(ticks);
    }

    static boolean valid(String value) { return value != null && HANDLE.matcher(value).matches(); }

    synchronized AuditAccess.Key resolve(String value, AuditAccess.Binding expected) {
        var found = entries.get(value);
        if (found == null || stale(found, ticks.getAsLong()) || !expected.equals(found.binding())) {
            throw new Failure(INVALID_REQUEST);
        }
        return found.key();
    }

    synchronized String issue(AuditAccess.Binding binding, AuditAccess.Key next) {
        var now = ticks.getAsLong();
        var iterator = entries.values().iterator();
        while (iterator.hasNext()) {
            var entry = iterator.next();
            if (!stale(entry, now) && entries.size() < capacity) break;
            iterator.remove();
        }
        String handle;
        do { handle = UUID.randomUUID().toString().replace("-", ""); } while (entries.containsKey(handle));
        entries.put(handle, new Entry(binding, next, now));
        return handle;
    }

    private boolean stale(Entry entry, long now) { return now - entry.issued() >= lifetime; }
    private record Entry(AuditAccess.Binding binding, AuditAccess.Key key, long issued) {}
}
