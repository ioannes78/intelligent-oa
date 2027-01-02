package internal.intelligentoa.bootstrap.pm01;

import internal.intelligentoa.common.ApiProtocol.Failure;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Objects;
import java.util.Set;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/** Explicit direct-HTTPS opt-in. No SDK discovery, substitute provider or global security chain. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(name = "oa.pm01.web.enabled", havingValue = "true")
class Pm01BrowserRuntime {
    static final String LOGIN = "/oidc/pm01/login";
    static final String CALLBACK = "/oidc/pm01/callback";
    private static final String PROFILE_MFA = "oa.pm01.web.profile-mfa.";
    private static final String STEP_UP = "oa.pm01.web.step-up.";

    @Bean
    WebSettings pm01BrowserSettings(Environment env, Pm01Configuration.Settings pm01) {
        return settings(env, pm01);
    }

    @Bean
    Pm01WebSessionBoundary pm01BrowserBoundary(@Qualifier("pm01Authentication") Pm01Authentication authentication,
                                                 @Qualifier("pm01Operations") Pm01Controller.Operations operations,
                                                 Environment env, WebSettings web) {
        return browserBoundary(authentication, operations, env, web, Clock.systemUTC());
    }

    static Pm01WebSessionBoundary browserBoundary(Pm01Authentication authentication, Pm01Controller.Operations operations,
                                                 Environment env, WebSettings web, Clock clock) {
        try {
            String enabled = env.getProperty(PROFILE_MFA + "enabled", "false");
            if ("false".equals(enabled)) return new Pm01WebSessionBoundary(authentication, operations, clock);
            // This opt-in is limited to the isolated loopback candidate and does not authorize broader use.
            var loopbackHosts = Set.of("127.0.0.1", "localhost");
            if (!"true".equals(enabled) || !"127.0.0.1".equals(env.getProperty("server.address"))
                    || !loopbackHosts.contains(web.origin().getHost())
                    || !loopbackHosts.contains(URI.create(web.issuer()).getHost())) throw invalid();

            var methodFamilies = new HashMap<String, String>();
            for (var mapping : env.getRequiredProperty(PROFILE_MFA + "method-families").split(",", -1)) {
                String[] pair = mapping.split("=", -1);
                if (pair.length != 2 || methodFamilies.putIfAbsent(pair[0], pair[1]) != null) throw invalid();
            }
            var recognizer = new Pm01MfaEvidencePolicy.Recognizer(
                    Set.of(env.getRequiredProperty(PROFILE_MFA + "trusted-acrs").split(",", -1)), methodFamilies,
                    Set.of(env.getRequiredProperty(PROFILE_MFA + "required-families").split(",", -1)));
            var policy = new Pm01MfaEvidencePolicy(recognizer,
                    Duration.ofSeconds(Long.parseLong(env.getRequiredProperty(PROFILE_MFA + "max-authentication-age-seconds"))),
                    Duration.ofSeconds(Long.parseLong(env.getRequiredProperty(PROFILE_MFA + "max-introspection-age-seconds"))),
                    clock);
            return Pm01WebSessionBoundary.requiringProfileMfa(authentication, operations, clock, policy);
        } catch (RuntimeException ignored) {
            throw new IllegalArgumentException("Invalid PM-01 browser profile MFA setup");
        }
    }

    @Bean
    Pm01ServletWebSessions pm01ServletWebSessions(Pm01WebSessionBoundary boundary) {
        return new Pm01ServletWebSessions(boundary, Clock.systemUTC());
    }

    @Bean
    Pm01WebSessionHttp pm01BrowserHttp(Pm01WebSessionBoundary boundary, Pm01ServletWebSessions store, WebSettings web) {
        return new Pm01WebSessionHttp(boundary, store, web.origin().toString());
    }

    @Bean
    @ConditionalOnProperty(name = "oa.pm01.web.provider-logout.enabled", havingValue = "true")
    Pm01LogoutTransactions pm01LogoutTransactions(Environment env) {
        // The provider return contains transient state. Disallow built-in access/request-detail logging here.
        if (!"false".equalsIgnoreCase(env.getProperty("server.tomcat.accesslog.enabled", "false"))
                || !"false".equalsIgnoreCase(env.getProperty("spring.mvc.log-request-details", "false"))) throw invalid();
        return new Pm01LogoutTransactions(Clock.systemUTC());
    }

    @Bean
    Pm01BrowserLoginSdk pm01BrowserLoginSdk() {
        return (issuer, origin, human, attachment) -> Pm01SpringOidcLogin.configure(issuer, origin, human, attachment::attach);
    }

    @Bean
    FilterRegistrationBean<Filter> pm01BrowserLoginFilter(Pm01BrowserLoginSdk sdk, Pm01ServletWebSessions store,
            Pm01WebSessionHttp http, WebSettings web, Environment env) {
        var acr = stepUpAcr(env, web);
        if (acr == null) return loginFilter(sdk, store, web, Clock.systemUTC());
        var stepUp = new Pm01SpringOidcLogin.StepUp(http, store, acr);
        return loginFilter((issuer, origin, human, attachment) ->
                Pm01SpringOidcLogin.configure(issuer, origin, human, attachment::attach, stepUp),
                store, web, Clock.systemUTC(), true);
    }

    private static String stepUpAcr(Environment env, WebSettings web) {
        try {
            String enabled = env.getProperty(STEP_UP + "enabled", "false");
            if ("false".equals(enabled)) return null;
            if (!"true".equals(enabled) || !"true".equals(env.getProperty(PROFILE_MFA + "enabled"))
                    || !"false".equalsIgnoreCase(env.getProperty("server.tomcat.accesslog.enabled", "false"))
                    || !"false".equalsIgnoreCase(env.getProperty("spring.mvc.log-request-details", "false"))
                    // Cookie scope is a hostname, not a port. OA's Cookie must never reach Keycloak.
                    || web.origin().getHost().equalsIgnoreCase(URI.create(web.issuer()).getHost())) throw invalid();
            var acr = env.getRequiredProperty(STEP_UP + "acr");
            if (!acr.matches("[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
                    || !Set.of(env.getRequiredProperty(PROFILE_MFA + "trusted-acrs").split(",", -1)).contains(acr)) throw invalid();
            return acr; // Loopback-only origin and issuer already required by the mandatory profile MFA policy.
        } catch (RuntimeException ignored) {
            throw new IllegalArgumentException("Invalid PM-01 browser step-up setup");
        }
    }

    static FilterRegistrationBean<Filter> loginFilter(Pm01BrowserLoginSdk sdk, Pm01ServletWebSessions store, WebSettings web,
                                                      Clock clock) {
        return loginFilter(sdk, store, web, clock, false);
    }

    private static FilterRegistrationBean<Filter> loginFilter(Pm01BrowserLoginSdk sdk, Pm01ServletWebSessions store,
            WebSettings web, Clock clock, boolean stepUp) {
        Filter login = Objects.requireNonNull(sdk.configure(web.issuer(), web.origin().toString(), web.humanClientId(),
                (request, issuer, subject, sid, accessToken, sdkDeadline) -> {
                    if (!web.matches(request) || !web.issuer().equals(issuer)) return false;
                    try {
                        store.acceptCompletedCallback(request, issuer, subject, sid, accessToken, sdkDeadline,
                                clock.instant().plus(web.ttl()));
                        return true;
                    } catch (Failure denied) {
                        return false;
                    }
                }));
        var bean = new FilterRegistrationBean<>(login);
        bean.setName("pm01BrowserLoginFilter");
        bean.setDispatcherTypes(DispatcherType.REQUEST);
        bean.addUrlPatterns(LOGIN, CALLBACK);
        if (stepUp) bean.addUrlPatterns(Pm01SpringOidcLogin.STEP_UP);
        bean.setAsyncSupported(false);
        return bean;
    }

    static WebSettings settings(Environment env, Pm01Configuration.Settings pm01) {
        try {
            // This candidate has not signed off TLS termination or URL session tracking. No proxy header fallback.
            if (!"true".equals(env.getProperty("oa.pm01.enabled")) || pm01.lab() || pm01.verifier().isEmpty()
                    || !"https".equals(pm01.issuer().getScheme())
                    || !"true".equals(env.getProperty("server.ssl.enabled"))
                    || !"none".equals(env.getProperty("server.forward-headers-strategy"))
                    || !"cookie".equals(env.getProperty("server.servlet.session.tracking-modes"))
                    || !"true".equals(env.getProperty("server.servlet.session.cookie.http-only"))
                    || !"true".equals(env.getProperty("server.servlet.session.cookie.secure"))
                    || !"lax".equals(env.getProperty("server.servlet.session.cookie.same-site"))
                    || !"/".equals(env.getProperty("server.servlet.session.cookie.path"))
                    || !"__Host-OA_PM01".equals(env.getProperty("server.servlet.session.cookie.name"))
                    || env.containsProperty("server.servlet.session.cookie.domain")
                    || !"".equals(env.getProperty("server.servlet.context-path", ""))
                    || !"".equals(env.getProperty("spring.mvc.servlet.path", ""))) throw invalid();
            String configuredOrigin = env.getRequiredProperty("oa.pm01.web.origin");
            var origin = URI.create(configuredOrigin);
            if (!"https".equals(origin.getScheme()) || origin.getHost() == null || origin.getPort() == 443
                    || origin.getPort() == 0 || origin.getPort() > 65535 || origin.getRawPath() == null
                    || !origin.getRawPath().isEmpty() || origin.getRawQuery() != null || origin.getRawFragment() != null
                    || !origin.getRawAuthority().equals(origin.getHost() + (origin.getPort() < 0 ? "" : ":" + origin.getPort()))
                    || !origin.getHost().equals(origin.getHost().toLowerCase(java.util.Locale.ROOT))) throw invalid();
            long ttl = Long.parseLong(env.getRequiredProperty("oa.pm01.web.session-ttl-seconds"));
            if (ttl < 1 || ttl > 3600) throw invalid();
            return new WebSettings(origin, pm01.issuer().toString(), pm01.human(), Duration.ofSeconds(ttl));
        } catch (RuntimeException ignored) {
            throw invalid();
        }
    }

    private static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid PM-01 browser setup"); }

    record WebSettings(URI origin, String issuer, String humanClientId, Duration ttl) {
        boolean matches(HttpServletRequest request) {
            return request != null && request.isSecure() && "https".equals(request.getScheme())
                    && origin.getHost().equalsIgnoreCase(request.getServerName())
                    && (origin.getPort() == -1 ? 443 : origin.getPort()) == request.getServerPort()
                    && "".equals(request.getContextPath());
        }
    }
}
