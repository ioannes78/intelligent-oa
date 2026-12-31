package internal.intelligentoa.common;

import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/** Shared DEL-11 wire types. Internal exceptions, field values and credentials never belong in ErrorBody. */
public final class ApiProtocol {
    private static final Pattern SAFE_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
    private static final Pattern UUID_TEXT = Pattern.compile("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");
    private static final Pattern ROW_TAG = Pattern.compile("\"(0|[1-9][0-9]{0,18})\"");
    public static final int DEFAULT_PAGE_SIZE = 20;
    public static final int MAX_PAGE_SIZE = 100;

    private ApiProtocol() {}

    public static RequestIds requestIds(String requestHeader) {
        String requestId = validOpaqueId(requestHeader) ? requestHeader : UUID.randomUUID().toString();
        // Without an authenticated gateway integration, never trust client trace headers.
        return new RequestIds(requestId, UUID.randomUUID().toString());
    }

    public static UUID parseUuid(String text) {
        if (text == null || !UUID_TEXT.matcher(text).matches()) {
            throw new Failure(ErrorCode.INVALID_REQUEST);
        }
        return UUID.fromString(text);
    }

    public static String idempotencyKey(String text) {
        if (!validOpaqueId(text)) {
            throw new Failure(ErrorCode.INVALID_REQUEST);
        }
        return text;
    }

    public static long expectedVersion(String ifMatch, Long expectedRowVersion) {
        if (ifMatch == null) {
            if (expectedRowVersion == null || expectedRowVersion < 0) {
                throw new Failure(ErrorCode.INVALID_REQUEST);
            }
            return expectedRowVersion;
        }
        var tag = ROW_TAG.matcher(ifMatch);
        if (!tag.matches()) {
            throw new Failure(ErrorCode.INVALID_REQUEST);
        }
        final long version;
        try {
            version = Long.parseLong(tag.group(1));
        } catch (NumberFormatException ex) {
            throw new Failure(ErrorCode.INVALID_REQUEST);
        }
        if (expectedRowVersion != null && version != expectedRowVersion) {
            throw new Failure(ErrorCode.INVALID_REQUEST);
        }
        return version;
    }

    public static int pageSize(Integer requested) {
        if (requested == null) {
            return DEFAULT_PAGE_SIZE;
        }
        if (requested < 1 || requested > MAX_PAGE_SIZE) {
            throw new Failure(ErrorCode.INVALID_REQUEST);
        }
        return requested;
    }

    private static boolean validOpaqueId(String text) {
        return text != null && SAFE_ID.matcher(text).matches();
    }

    public record RequestIds(String requestId, String traceId) {
        public RequestIds {
            if (!validOpaqueId(requestId) || !validOpaqueId(traceId)) {
                throw new IllegalArgumentException("Invalid correlation id");
            }
        }

        public <T> Success<T> success(T data) {
            return new Success<>(requestId, traceId, Objects.requireNonNull(data));
        }

        public Rejection reject(ErrorCode code) {
            return new Rejection(requestId, traceId, new ErrorBody(code.name(), code.safeMessage, code.retryable));
        }
    }

    public record Success<T>(String requestId, String traceId, T data) {}
    public record Rejection(String requestId, String traceId, ErrorBody error) {}
    public record ErrorBody(String code, String safeMessage, boolean retryable) {}

    public enum ErrorCode {
        INVALID_REQUEST(400, "请求格式不正确。", false),
        VALIDATION_FAILED(400, "请求不符合校验规则。", false),
        AUTH_REQUIRED(401, "请重新登录。", false),
        ACCESS_DENIED(403, "无权执行此操作。", false),
        CONTEXT_INVALID(403, "当前任职上下文无效。", false),
        RESOURCE_NOT_FOUND(404, "资源不可用。", false),
        VERSION_CONFLICT(409, "版本已变化，请刷新。", false),
        POLICY_CONFLICT(409, "当前策略不允许完成操作。", false),
        SOD_VIOLATION(409, "该操作不满足职责分离要求。", false),
        IDEMPOTENCY_CONFLICT(409, "该请求键已用于其他请求。", false),
        RATE_LIMITED(429, "请求过于频繁。", true),
        DEPENDENCY_UNAVAILABLE(503, "所需服务暂不可用。", true),
        AUDIT_UNAVAILABLE(503, "操作暂不可用。", true);

        private final int status;
        private final String safeMessage;
        private final boolean retryable;

        ErrorCode(int status, String safeMessage, boolean retryable) {
            this.status = status;
            this.safeMessage = safeMessage;
            this.retryable = retryable;
        }

        public int status() { return status; }
    }

    public static final class Failure extends RuntimeException {
        private final ErrorCode code;

        public Failure(ErrorCode code) {
            super(Objects.requireNonNull(code).name());
            this.code = code;
        }

        public ErrorCode code() { return code; }
    }
}
