package internal.intelligentoa.bootstrap.pm01;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Same-origin browser transport for the existing PM-04 organization read. */
@RestController
@ConditionalOnProperty(name = {"oa.pm01.web.enabled", "oa.directory.org-read.enabled",
        "oa.directory.org-read.browser.enabled"}, havingValue = "true")
final class DirectoryBrowserReadController {
    static final String PATH = "/oidc/pm01/orgs";

    private final DirectoryOrgReadController directory;
    private final Pm01WebSessionHttp browser;
    private final Pm01BrowserRuntime.WebSettings settings;

    DirectoryBrowserReadController(DirectoryOrgReadController directory, Pm01WebSessionHttp browser,
                                    Pm01BrowserRuntime.WebSettings settings) {
        this.directory = directory;
        this.browser = browser;
        this.settings = settings;
    }

    @GetMapping(PATH)
    ResponseEntity<?> organizations(HttpServletRequest request) {
        return settings.matches(request) ? directory.browserOrganizations(request, browser)
                : Pm01BrowserController.denied(request);
    }
}
