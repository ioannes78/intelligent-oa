package internal.intelligentoa.bootstrap.pm01;

import static internal.intelligentoa.bootstrap.pm01.Pm01PreAuthenticationAdmission.Endpoint.CALLBACK;
import static internal.intelligentoa.bootstrap.pm01.Pm01PreAuthenticationAdmission.Endpoint.LOGIN;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.RATE_LIMITED;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import internal.intelligentoa.common.ApiProtocol.Failure;
import jakarta.servlet.DispatcherType;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.Enumeration;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class Pm01PreAuthenticationAdmissionTest {
    private static final String LOGIN_PATH = Pm01SpringOidcLogin.LOGIN;
    private static final String CALLBACK_PATH = Pm01SpringOidcLogin.CALLBACK;
    private final AtomicLong time = new AtomicLong();

    @Test
    void protectsOnlyExplicitlySelectedExactRootGetRequests() {
        var gate = gate(Map.of(LOGIN, limit(1)));
        var forwarded = request("GET", LOGIN_PATH);
        forwarded.setDispatcherType(DispatcherType.FORWARD);
        var context = request("GET", LOGIN_PATH);
        context.setContextPath("/other");
        for (var other : new MockHttpServletRequest[]{forwarded, context, request("POST", LOGIN_PATH),
                request("HEAD", LOGIN_PATH), request("GET", LOGIN_PATH + "/"), request("GET", LOGIN_PATH + ";session=x"),
                request("GET", CALLBACK_PATH), request("GET", "/api/v1/me"),
                request("POST", Pm01SpringOidcLogin.STEP_UP), request("GET", "/actuator/health")}) {
            gate.requireCapacity(other);
            gate.requireCapacity(other);
        }
        for (int i = 0; i < 1024; i++) gate.requireCapacity(request("GET", LOGIN_PATH + '/' + i));
        gate.requireCapacity(request("GET", LOGIN_PATH));
        rateLimited(gate, request("GET", LOGIN_PATH));
    }

    @Test
    void neverReadsPeerIdentityForwardingCredentialsOrCallbackQuery() {
        var gate = gate(Map.of(CALLBACK, limit(1)));
        gate.requireCapacity(unreadableIdentity("code=synthetic-first&state=first", "192.0.2.1", "first"));
        rateLimited(gate, unreadableIdentity("code=synthetic-second&state=second", "192.0.2.2", "second"));
    }

    @Test
    void keepsEndpointCountersSeparateAndCopiesInjectedSelection() {
        var selection = new EnumMap<Pm01PreAuthenticationAdmission.Endpoint, Pm01PreAuthenticationAdmission.Limit>(
                Pm01PreAuthenticationAdmission.Endpoint.class);
        selection.put(LOGIN, limit(1));
        selection.put(CALLBACK, limit(2));
        var gate = gate(selection);
        selection.clear();

        gate.requireCapacity(request("GET", LOGIN_PATH));
        rateLimited(gate, request("GET", LOGIN_PATH));
        gate.requireCapacity(request("GET", CALLBACK_PATH));
        gate.requireCapacity(request("GET", CALLBACK_PATH));
        rateLimited(gate, request("GET", CALLBACK_PATH));
    }

    @Test
    void resetsAtExactBoundaryDoesNotExtendOnDenialAndAllowsBoundaryBurst() {
        var gate = gate(Map.of(LOGIN, limit(2)));
        var login = request("GET", LOGIN_PATH);
        time.set(20);
        gate.requireCapacity(login);
        time.set(29);
        gate.requireCapacity(login);
        rateLimited(gate, login);
        time.set(30);
        gate.requireCapacity(login);
        gate.requireCapacity(login);
        rateLimited(gate, login);
        time.set(1000);
        gate.requireCapacity(login);
        gate.requireCapacity(login);
        rateLimited(gate, login);
    }

    @Test
    void backwardSampleDoesNotRefillAndElapsedSubtractionHandlesClockWrap() {
        var gate = gate(Map.of(LOGIN, limit(1)));
        var login = request("GET", LOGIN_PATH);
        time.set(Long.MAX_VALUE - 4);
        gate.requireCapacity(login);
        time.decrementAndGet();
        rateLimited(gate, login);
        time.set(Long.MIN_VALUE + 4);
        rateLimited(gate, login);
        time.incrementAndGet();
        gate.requireCapacity(login);
    }

    @Test
    void concurrentFirstAdmissionAndRolloverCannotOverspendProtectedWork() throws Exception {
        var gate = gate(Map.of(CALLBACK, limit(5)));
        var protectedWork = new AtomicInteger();
        ExecutorService executor = Executors.newFixedThreadPool(16);
        try {
            assertEquals(5, concurrentAdmissions(gate, protectedWork, executor));
            assertEquals(0, concurrentAdmissions(gate, protectedWork, executor));
            time.set(10);
            assertEquals(5, concurrentAdmissions(gate, protectedWork, executor));
            assertEquals(10, protectedWork.get());
        } finally {
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void requiresExplicitPositiveConfigurationAndClock() {
        assertThrows(IllegalArgumentException.class, () -> gate(Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new Pm01PreAuthenticationAdmission.Limit(0, 1));
        assertThrows(IllegalArgumentException.class, () -> new Pm01PreAuthenticationAdmission.Limit(1, 0));
        assertThrows(NullPointerException.class, () -> new Pm01PreAuthenticationAdmission(Map.of(LOGIN, limit(1)), null));
        assertDoesNotThrow(() -> gate(Map.of(LOGIN, limit(1))));
    }

    private static int concurrentAdmissions(Pm01PreAuthenticationAdmission gate, AtomicInteger protectedWork,
            ExecutorService executor) throws Exception {
        var ready = new CountDownLatch(16);
        var start = new CountDownLatch(1);
        var contenders = new ArrayList<Future<Boolean>>();
        for (int i = 0; i < 16; i++) {
            contenders.add(executor.submit(() -> {
                ready.countDown();
                assertTrue(start.await(5, TimeUnit.SECONDS));
                try {
                    gate.requireCapacity(request("GET", CALLBACK_PATH));
                } catch (Failure failure) {
                    assertEquals(RATE_LIMITED, failure.code());
                    return false;
                }
                protectedWork.incrementAndGet(); // Synthetic work reached only after admission.
                return true;
            }));
        }
        assertTrue(ready.await(5, TimeUnit.SECONDS));
        start.countDown();
        int accepted = 0;
        for (var contender : contenders) if (contender.get(5, TimeUnit.SECONDS)) accepted++;
        return accepted;
    }

    private Pm01PreAuthenticationAdmission gate(Map<Pm01PreAuthenticationAdmission.Endpoint,
            Pm01PreAuthenticationAdmission.Limit> selected) {
        return new Pm01PreAuthenticationAdmission(selected, time::get);
    }

    private static Pm01PreAuthenticationAdmission.Limit limit(int requests) {
        return new Pm01PreAuthenticationAdmission.Limit(requests, 10);
    }

    private static MockHttpServletRequest request(String method, String uri) {
        return new MockHttpServletRequest(method, uri);
    }

    private static MockHttpServletRequest unreadableIdentity(String query, String peer, String claimedUser) {
        var request = new MockHttpServletRequest("GET", CALLBACK_PATH) {
            @Override public String getHeader(String name) { throw new AssertionError("headers read"); }
            @Override public Enumeration<String> getHeaders(String name) { throw new AssertionError("headers read"); }
            @Override public Enumeration<String> getHeaderNames() { throw new AssertionError("headers read"); }
            @Override public String getRemoteAddr() { throw new AssertionError("peer read"); }
            @Override public String getRemoteUser() { throw new AssertionError("identity read"); }
            @Override public String getQueryString() { throw new AssertionError("callback query read"); }
            @Override public String getParameter(String name) { throw new AssertionError("parameters read"); }
            @Override public Map<String, String[]> getParameterMap() { throw new AssertionError("parameters read"); }
        };
        request.setQueryString(query);
        request.setRemoteAddr(peer);
        request.addHeader("Forwarded", "for=" + peer);
        request.addHeader("X-Forwarded-For", peer);
        request.addHeader("X-User", claimedUser);
        request.addHeader("Authorization", "Bearer synthetic");
        request.addParameter("user", claimedUser);
        return request;
    }

    private static void rateLimited(Pm01PreAuthenticationAdmission gate, MockHttpServletRequest request) {
        var failure = assertThrows(Failure.class, () -> gate.requireCapacity(request));
        assertEquals(RATE_LIMITED, failure.code());
        assertEquals(429, failure.code().status());
        assertEquals("RATE_LIMITED", failure.getMessage());
    }
}
