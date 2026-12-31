package internal.intelligentoa.bootstrap.pm01;

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;

/** Trusted application boundary for the single verified SDK. No default or alternate login implementation. */
interface Pm01BrowserLoginSdk {
    Filter configure(String issuer, String webOrigin, String humanClientId, CompletedAuthorization attachment);

    @FunctionalInterface
    interface CompletedAuthorization {
        /** Called only after SDK state, PKCE, ID-token/nonce, and exact registration checks for this callback. */
        boolean attach(HttpServletRequest request, String issuer, String subject, String sid, String accessToken,
                       Instant sdkDeadline);
    }
}
