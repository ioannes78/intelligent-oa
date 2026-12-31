package internal.intelligentoa.bootstrap.pm01;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/** Process-local correlation for an OA-initiated sign-out return; independent of authentication and OA sessions. */
public final class Pm01LogoutTransactions {
    public static final int TTL_SECONDS = 90;
    static final int CAPACITY = 1024;
    private static final int RANDOM_BYTES = 32;
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    // A 32-byte value has 43 unpadded characters; the last character's two unused bits must be zero.
    private static final Pattern VALUE = Pattern.compile("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]");

    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, Entry> pending = new HashMap<>();

    public Pm01LogoutTransactions(Clock clock) {
        this.clock = Objects.requireNonNull(clock);
    }

    /** Purge expired entries and issue a pair, or fail closed rather than evicting a live entry. */
    public synchronized Optional<Pending> issue() {
        var now = clock.instant();
        pending.values().removeIf(entry -> !now.isBefore(entry.expiresAt()));
        if (pending.size() >= CAPACITY) return Optional.empty();

        var state = ENCODER.encodeToString(randomValue());
        if (pending.containsKey(state)) return Optional.empty();
        var binding = randomValue();
        pending.put(state, new Entry(binding, now.plusSeconds(TTL_SECONDS)));
        return Optional.of(new Pending(state, ENCODER.encodeToString(binding)));
    }

    /** Check both values and atomically consume a live match. A mismatch never removes a live entry. */
    public boolean consume(String state, String browserBinding) {
        if (!valid(state) || !valid(browserBinding)) return false;
        byte[] presented = Base64.getUrlDecoder().decode(browserBinding);
        synchronized (this) {
            var entry = pending.get(state);
            if (entry == null) return false;
            if (!clock.instant().isBefore(entry.expiresAt())) {
                pending.remove(state);
                return false;
            }
            if (!MessageDigest.isEqual(entry.binding(), presented)) return false;
            pending.remove(state);
            return true;
        }
    }

    private byte[] randomValue() {
        var bytes = new byte[RANDOM_BYTES];
        random.nextBytes(bytes);
        return bytes;
    }

    private static boolean valid(String value) {
        return value != null && value.length() == 43 && VALUE.matcher(value).matches();
    }

    public record Pending(String state, String browserBinding) {
        @Override public String toString() { return "PM-01 logout transaction (protected)"; }
    }

    private record Entry(byte[] binding, Instant expiresAt) { }
}
