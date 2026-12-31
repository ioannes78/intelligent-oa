package internal.intelligentoa.common;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static org.junit.jupiter.api.Assertions.*;

import java.util.UUID;
import org.junit.jupiter.api.Test;

class ApiProtocolTest {
    @Test
    void generatesTraceRegardlessOfClientRequestIdAndRejectsUnsafeEchoes() {
        var first = ApiProtocol.requestIds("client-42");
        var second = ApiProtocol.requestIds("client-42");
        assertEquals("client-42", first.requestId());
        assertNotEquals(first.traceId(), second.traceId());
        var fallback = ApiProtocol.requestIds("\r\ninvalid");
        assertEquals(fallback.requestId(), UUID.fromString(fallback.requestId()).toString());
        assertEquals("AUTH_REQUIRED", first.reject(ApiProtocol.ErrorCode.AUTH_REQUIRED).error().code());
    }

    @Test
    void acceptsOnlyCanonicalLengthUuidsAndHeaderIdentifiers() {
        assertEquals(UUID.fromString("01234567-89ab-cdef-0123-456789abcdef"),
                ApiProtocol.parseUuid("01234567-89ab-cdef-0123-456789abcdef"));
        invalid(() -> ApiProtocol.parseUuid("1-1-1-1-1"));
        invalid(() -> ApiProtocol.parseUuid(null));
        assertEquals("context.123", ApiProtocol.idempotencyKey("context.123"));
        invalid(() -> ApiProtocol.idempotencyKey("a b"));
        invalid(() -> ApiProtocol.idempotencyKey(null));
    }

    @Test
    void preventsAmbiguousPreconditionsAndUnboundedPagination() {
        assertEquals(4L, ApiProtocol.expectedVersion("\"4\"", 4L));
        assertEquals(0L, ApiProtocol.expectedVersion(null, 0L));
        invalid(() -> ApiProtocol.expectedVersion("W/\"4\"", null));
        invalid(() -> ApiProtocol.expectedVersion("*", null));
        invalid(() -> ApiProtocol.expectedVersion("\"9223372036854775808\"", null));
        invalid(() -> ApiProtocol.expectedVersion("\"4\"", 5L));
        invalid(() -> ApiProtocol.expectedVersion(null, null));
        assertEquals(20, ApiProtocol.pageSize(null));
        assertEquals(100, ApiProtocol.pageSize(100));
        invalid(() -> ApiProtocol.pageSize(101));
        invalid(() -> ApiProtocol.pageSize(0));
    }

    private static void invalid(Runnable code) {
        assertEquals(INVALID_REQUEST, assertThrows(ApiProtocol.Failure.class, code::run).code());
    }
}
