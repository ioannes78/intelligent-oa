package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** Technical only; the frozen bearer API stays registered separately under its own flag. */
@RestController
@ConditionalOnProperty(name = "oa.pm01.web.enabled", havingValue = "true")
final class Pm01BrowserController {
    private final Pm01WebSessionHttp bridge;
    private final Pm01BrowserRuntime.WebSettings settings;

    Pm01BrowserController(Pm01WebSessionHttp bridge, Pm01BrowserRuntime.WebSettings settings) {
        this.bridge = bridge;
        this.settings = settings;
    }

    @GetMapping(path = Pm01WebSessionHttp.METADATA_PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> metadata(HttpServletRequest request) {
        return settings.matches(request) ? bridge.metadata(request) : denied(request);
    }

    @GetMapping(path = Pm01WebSessionBoundary.PROFILE_PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> profile(HttpServletRequest request) {
        return settings.matches(request) ? bridge.profile(request) : denied(request);
    }

    @PostMapping(path = Pm01WebSessionBoundary.CONTEXT_PATH, produces = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> select(HttpServletRequest request) {
        return settings.matches(request) ? bridge.select(request) : denied(request);
    }

    @PostMapping(path = Pm01WebSessionHttp.LOGOUT_PATH)
    ResponseEntity<?> logout(HttpServletRequest request) {
        return settings.matches(request) ? bridge.logout(request) : denied(request);
    }

    private static ResponseEntity<?> denied(HttpServletRequest request) {
        var ids = Pm01Controller.ids(request);
        return ResponseEntity.status(403).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(ids.reject(ErrorCode.ACCESS_DENIED));
    }
}
