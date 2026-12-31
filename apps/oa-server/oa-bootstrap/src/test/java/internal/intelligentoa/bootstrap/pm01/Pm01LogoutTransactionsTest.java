package internal.intelligentoa.bootstrap.pm01;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

final class Pm01LogoutTransactionsTest {
    private static final Instant START = Instant.parse("2026-12-31T14:00:00Z");
    private static final String URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    @Test void issuesDistinctCanonicalValuesAndConsumesOnlyOnce() {
        var transactions = new Pm01LogoutTransactions(Clock.fixed(START, ZoneOffset.UTC));
        var seen = new HashSet<String>();
        for (int i = 0; i < 16; i++) {
            var pair = transactions.issue().orElseThrow();
            for (String value : List.of(pair.state(), pair.browserBinding())) {
                assertTrue(value.matches("[A-Za-z0-9_-]{43}"));
                var bytes = Base64.getUrlDecoder().decode(value);
                assertEquals(32, bytes.length);
                assertTrue(value.equals(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)));
                assertTrue(seen.add(value));
                assertFalse(pair.toString().contains(value));
            }
            assertTrue(transactions.consume(pair.state(), pair.browserBinding()));
            assertFalse(transactions.consume(pair.state(), pair.browserBinding()));
        }
    }

    @Test void mismatchedOrMalformedValuesNeverBurnEitherLivePair() {
        var transactions = new Pm01LogoutTransactions(Clock.fixed(START, ZoneOffset.UTC));
        var first = transactions.issue().orElseThrow();
        var second = transactions.issue().orElseThrow();
        assertFalse(transactions.consume(first.state(), second.browserBinding()));
        assertFalse(transactions.consume(second.state(), first.browserBinding()));
        for (String malformed : Arrays.asList(null, "", "a".repeat(42), "a".repeat(4096),
                " ".repeat(43), "a".repeat(42) + "\n", "+" + "a".repeat(41) + "A",
                "/" + "a".repeat(41) + "A", "ä" + "a".repeat(41) + "A")) {
            assertFalse(transactions.consume(malformed, first.browserBinding()));
            assertFalse(transactions.consume(first.state(), malformed));
        }
        assertFalse(transactions.consume(first.state() + "=", first.browserBinding()));
        assertFalse(transactions.consume(first.state(), first.browserBinding() + "="));
        assertFalse(transactions.consume(withNonzeroPadBits(first.state()), first.browserBinding()));
        assertFalse(transactions.consume(first.state(), withNonzeroPadBits(first.browserBinding())));
        assertTrue(transactions.consume(first.state(), first.browserBinding()));
        assertTrue(transactions.consume(second.state(), second.browserBinding()));
    }

    @Test void expiresAtTheDeadlineAndNotBefore() {
        var time = new TestTime();
        var transactions = new Pm01LogoutTransactions(time.withZone(ZoneOffset.UTC));
        var live = transactions.issue().orElseThrow();
        var expiring = transactions.issue().orElseThrow();
        Instant deadline = START.plusSeconds(Pm01LogoutTransactions.TTL_SECONDS);
        time.now = deadline.minusNanos(1);
        assertTrue(transactions.consume(live.state(), live.browserBinding()));
        time.now = deadline;
        assertFalse(transactions.consume(expiring.state(), expiring.browserBinding()));
    }

    @Test void capacityRefusesWithoutEvictionAndIssuancePurgesExpiredEntries() {
        var time = new TestTime();
        var transactions = new Pm01LogoutTransactions(time.withZone(ZoneOffset.UTC));
        var first = transactions.issue().orElseThrow();
        var expiring = transactions.issue().orElseThrow();
        for (int i = 2; i < Pm01LogoutTransactions.CAPACITY; i++) {
            assertTrue(transactions.issue().isPresent());
        }
        assertTrue(transactions.issue().isEmpty());
        time.now = START.plusSeconds(1);
        assertTrue(transactions.consume(first.state(), first.browserBinding()));
        var later = transactions.issue().orElseThrow();
        assertTrue(transactions.issue().isEmpty());
        time.now = START.plusSeconds(Pm01LogoutTransactions.TTL_SECONDS);
        assertTrue(transactions.issue().isPresent());
        assertFalse(transactions.consume(expiring.state(), expiring.browserBinding()));
        assertTrue(transactions.consume(later.state(), later.browserBinding()));
    }

    @Test void concurrentReturnsHaveExactlyOneWinner() throws Exception {
        var transactions = new Pm01LogoutTransactions(Clock.fixed(START, ZoneOffset.UTC));
        var pair = transactions.issue().orElseThrow();
        assertEquals(1, race(12, () -> transactions.consume(pair.state(), pair.browserBinding()))
                .stream().filter(Boolean::booleanValue).count());
    }

    @Test void concurrentIssuanceCannotExceedCapacity() throws Exception {
        var transactions = new Pm01LogoutTransactions(Clock.fixed(START, ZoneOffset.UTC));
        for (int i = 0; i < Pm01LogoutTransactions.CAPACITY - 2; i++) {
            assertTrue(transactions.issue().isPresent());
        }
        assertEquals(2, race(12, () -> transactions.issue().isPresent())
                .stream().filter(Boolean::booleanValue).count());
        assertTrue(transactions.issue().isEmpty());
    }

    private static String withNonzeroPadBits(String value) {
        int last = value.length() - 1;
        return value.substring(0, last) + URL_ALPHABET.charAt(URL_ALPHABET.indexOf(value.charAt(last)) + 1);
    }

    private static <T> List<T> race(int callers, Callable<T> operation) throws Exception {
        var ready = new CountDownLatch(callers);
        var start = new CountDownLatch(1);
        try (var executor = Executors.newFixedThreadPool(callers)) {
            var tasks = new ArrayList<Future<T>>();
            try {
                for (int i = 0; i < callers; i++) {
                    tasks.add(executor.submit(() -> {
                        ready.countDown();
                        if (!start.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("start timed out");
                        return operation.call();
                    }));
                }
                assertTrue(ready.await(10, TimeUnit.SECONDS));
            } finally {
                start.countDown();
            }
            var results = new ArrayList<T>();
            for (var task : tasks) results.add(task.get(10, TimeUnit.SECONDS));
            return results;
        }
    }

    private static final class TestTime implements InstantSource {
        private Instant now = START;
        @Override public Instant instant() { return now; }
    }
}
