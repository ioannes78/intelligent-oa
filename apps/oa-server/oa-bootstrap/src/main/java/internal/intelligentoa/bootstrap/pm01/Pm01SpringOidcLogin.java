package internal.intelligentoa.bootstrap.pm01;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;

/** Opt-in, root-context technical endpoints; no beans, annotations or global security defaults. */
final class Pm01SpringOidcLogin {
    static final String LOGIN = "/oidc/pm01/login";
    static final String CALLBACK = "/oidc/pm01/callback";
    static final String STEP_UP = "/oidc/pm01/step-up";
    private static final String STEP_UP_BINDING = Pm01SpringOidcLogin.class.getName() + ".stepUp";

    record StepUp(Pm01WebSessionHttp http, Pm01ServletWebSessions sessions, String acr) {
        Pm01WebSessionBoundary.StepUp prepare(HttpServletRequest request) {
            var proof = http.logoutProof(request, STEP_UP); // Same bodyless cookie-write proof as local logout.
            return sessions.prepareStepUp(request, proof.marker(), proof.csrf(), acr);
        }
    }

    private static final OAuth2Error DENIED = new OAuth2Error("invalid_pm01_login");

    @FunctionalInterface
    interface CompletedAuthorization {
        /** Sole session-rotation/attachment owner. Verify the same bearer through PM-01 before returning true. */
        boolean attach(HttpServletRequest request, String issuer, String subject, String sid,
                       String accessToken, Instant sdkDeadline);
    }

    /** Call only from explicitly enabled, trusted server configuration; only map REQUEST on LOGIN and CALLBACK. */
    static Filter configure(String issuer, String webOrigin, String humanClientId, CompletedAuthorization attachment) {
        return configure(issuer, webOrigin, humanClientId, attachment, null);
    }

    static Filter configure(String issuer, String webOrigin, String humanClientId, CompletedAuthorization attachment,
                            StepUp stepUp) {
        var configuration = Pm01OidcClientCandidate.fromTrustedConfiguration(issuer, webOrigin,
                webOrigin + CALLBACK, webOrigin + "/oidc/pm01/signed-out", humanClientId);
        return scoped(assembleWithTransport(configuration, Clock.systemUTC(), attachment, boundedTransport(), stepUp));
    }

    static Optional<SecurityFilterChain> assemble(boolean enabled, Pm01OidcClientCandidate configuration, Clock clock,
                                                   CompletedAuthorization attachment) {
        if (!enabled) return Optional.empty();
        return Optional.of(assembleWithTransport(configuration, clock, attachment, boundedTransport()));
    }

    /** SDK transport seam for local mocks; runtime always uses the bounded JDK client above. */
    static SecurityFilterChain assembleWithTransport(Pm01OidcClientCandidate configuration, Clock clock,
            CompletedAuthorization attachment, ClientHttpRequestFactory transport) {
        return assembleWithTransport(configuration, clock, attachment, transport, null);
    }

    static SecurityFilterChain assembleWithTransport(Pm01OidcClientCandidate configuration, Clock clock,
            CompletedAuthorization attachment, ClientHttpRequestFactory transport, StepUp stepUp) {
        var registration = configuration.registration();
        var details = registration.getProviderDetails();
        var userService = new OidcUserService();
        userService.setRetrieveUserInfo(request -> false);
        var tokenClient = new RestClientAuthorizationCodeTokenResponseClient();
        tokenClient.setRestClient(RestClient.builder()
                .requestFactory(pin(transport, URI.create(details.getTokenUri()), HttpMethod.POST))
                .configureMessageConverters(converters -> {
                    converters.addCustomConverter(new FormHttpMessageConverter());
                    converters.addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter());
                })
                .defaultStatusHandler(status -> status.is3xxRedirection(), (request, response) -> { throw denied(); })
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build());
        var provider = new OidcAuthorizationCodeAuthenticationProvider(tokenClient, userService);
        // Same RS256 decoder/validators as the SDK factory default, with an explicitly pinned bounded JWK client.
        var jwkClient = new RestTemplate(pin(transport, URI.create(details.getJwkSetUri()), HttpMethod.GET));
        jwkClient.setErrorHandler(new org.springframework.web.client.DefaultResponseErrorHandler() {
            @Override protected boolean hasError(HttpStatusCode status) {
                return !status.is2xxSuccessful();
            }
        });
        var decoder = NimbusJwtDecoder.withJwkSetUri(details.getJwkSetUri()).jwsAlgorithm(SignatureAlgorithm.RS256)
                .restOperations(jwkClient).build();
        decoder.setClaimSetConverter(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverter());
        var oidcValidator = new OidcIdTokenValidator(registration);
        oidcValidator.setClock(clock);
        decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(oidcValidator));
        provider.setJwtDecoderFactory(candidate -> {
            if (candidate != registration) throw denied();
            return decoder;
        });
        // No generic OAuth/authentication fallback and no discovery.
        return build(configuration, clock, attachment, new ProviderManager(provider), stepUp);
    }

    private static ClientHttpRequestFactory boundedTransport() {
        var client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                .proxy(HttpClient.Builder.NO_PROXY).connectTimeout(Duration.ofSeconds(3)).build();
        var factory = new JdkClientHttpRequestFactory(client);
        factory.setReadTimeout(Duration.ofSeconds(5));
        return factory;
    }

    static ClientHttpRequestFactory pin(ClientHttpRequestFactory transport, URI endpoint, HttpMethod method) {
        return (requested, verb) -> {
            if (!endpoint.toString().equals(requested.toString()) || !method.equals(verb)) throw denied();
            return transport.createRequest(requested, verb);
        };
    }

    /** Package-local offline seam: never select the authentication manager using runtime/browser input. */
    static SecurityFilterChain build(Pm01OidcClientCandidate configuration, Clock clock,
                                     CompletedAuthorization attachment, AuthenticationManager manager) {
        return build(configuration, clock, attachment, manager, null);
    }

    static SecurityFilterChain build(Pm01OidcClientCandidate configuration, Clock clock,
                                     CompletedAuthorization attachment, AuthenticationManager manager, StepUp stepUp) {
        Objects.requireNonNull(attachment);
        var registration = configuration.registration();
        var trustedOrigin = URI.create(registration.getRedirectUri());
        var candidates = new InMemoryClientRegistrationRepository(registration);
        var authorizationRequests = new PendingAuthorizationRequests(Objects.requireNonNull(clock));
        var clientResolver = configuration.authorizationRequestResolver();
        var redirect = new OAuth2AuthorizationRequestRedirectFilter(new OAuth2AuthorizationRequestResolver() {
            @Override public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
                boolean elevate = stepUp != null && stepUpRoute(request);
                if (!elevate && !route(request, LOGIN)) return null;
                if (request.getQueryString() != null) throw denied();
                var binding = elevate ? stepUp.prepare(request) : null;
                var authorization = clientResolver.resolve(request, registration.getRegistrationId());
                // Do not permit an SDK request for which nonce validation would be optional on return.
                if (authorization == null || !(authorization.getAttribute("nonce") instanceof String nonce)
                        || nonce.isBlank() || !(authorization.getAdditionalParameters().get("nonce") instanceof String hash)
                        || hash.isBlank()) throw denied();
                if (binding == null) return authorization;
                return OAuth2AuthorizationRequest.from(authorization)
                        .attributes(values -> values.put(STEP_UP_BINDING, binding))
                        .additionalParameters(values -> {
                            values.put("acr_values", stepUp.acr());
                            values.put("claims", "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":[\""
                                    + stepUp.acr() + "\"]}}}");
                        }).build();
            }

            @Override public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String registrationId) {
                return null; // Never initiate login via a downstream ClientAuthorizationRequiredException.
            }
        });
        redirect.setAuthorizationRequestRepository(authorizationRequests);
        redirect.setRequestCache(new NullRequestCache());
        redirect.setAuthenticationFailureHandler((request, response, ignored) -> reject(response));
        // Do not use encodeRedirectURL: even a cookie-less start must not expose a container session ID.
        // Step-up POST is a same-origin fetch. Do not follow its IdP destination with browser request headers.
        redirect.setAuthorizationRedirectStrategy((request, response, location) -> {
            if (stepUpRoute(request)) {
                response.setHeader("X-OA-Step-Up-Location", location);
                respond(response, 204);
            } else {
                redirect(response, 302, location);
            }
        });

        var handoff = new CallbackHandoff(new Pm01OidcCallbackCandidate(configuration, clock));
        var callback = new OAuth2LoginAuthenticationFilter(candidates, handoff, CALLBACK) {
            @Override protected void successfulAuthentication(HttpServletRequest request, HttpServletResponse response,
                    FilterChain chain, Authentication authentication) {
                // Do not call super: no SecurityContext, remember-me, SDK success event or raw principal logging.
                var evidence = handoff.take(request, response, authentication);
                boolean attached;
                try {
                    if (stepUp != null && request.getAttribute(STEP_UP_BINDING) instanceof Pm01WebSessionBoundary.StepUp binding) {
                        stepUp.sessions().acceptStepUp(request, binding, evidence.issuer(), evidence.subject(), evidence.sid(),
                                evidence.bearerForPm01(), evidence.sdkAccessTokenDeadline());
                        attached = true;
                    } else {
                        attached = attachment.attach(request, evidence.issuer(), evidence.subject(), evidence.sid(),
                                evidence.bearerForPm01(), evidence.sdkAccessTokenDeadline());
                    }
                } catch (RuntimeException ignored) {
                    attached = false; // Do not expose OA verification failures, input or credentials.
                }
                if (attached) redirect(response, 303, "/");
                else reject(response);
            }

            @Override protected void unsuccessfulAuthentication(HttpServletRequest request, HttpServletResponse response,
                                                                 AuthenticationException ignored) {
                // Do not call super: no shared context mutation and no exception/claims in diagnostics.
                reject(response);
            }
        };
        callback.setRequiresAuthenticationRequestMatcher(request -> route(request, CALLBACK));
        callback.setAuthorizationRequestRepository(authorizationRequests);
        callback.setAuthenticationDetailsSource(handoff::exchange);
        callback.setAuthenticationResultConverter(handoff::convert);
        // The explicit application attachment is the sole rotation owner, after OA verification.
        callback.setSessionAuthenticationStrategy(new NullAuthenticatedSessionStrategy());
        callback.setSecurityContextRepository(new NullSecurityContextRepository());
        callback.setMfaEnabled(false); // PM-01 uses IdP policy, not a Spring filter fallback.
        callback.setAllowSessionCreation(false);
        callback.setAuthenticationManager(Objects.requireNonNull(manager));
        callback.afterPropertiesSet();

        return new DefaultSecurityFilterChain(request -> route(request, LOGIN) || route(request, CALLBACK)
                        || (stepUp != null && stepUpRoute(request)),
                (request, response, chain) -> {
                    var req = (HttpServletRequest) request;
                    var res = (HttpServletResponse) response;
                    // Trust only canonical container properties, not arbitrary Host/Forwarded header inputs.
                    if (!fromOrigin(req, trustedOrigin) || req.isRequestedSessionIdFromURL()) {
                        reject(res);
                        return;
                    }
                    if (!route(req, CALLBACK)) {
                        chain.doFilter(request, response);
                        return;
                    }
                    if (!validCallbackParameters(req) || !handoff.open(req, res)) {
                        reject(res);
                        return;
                    }
                    try {
                        if (req.getParameter("error") != null) {
                            // Consume a matched denial before returning. Wrong-state errors cannot cancel another request.
                            var pending = authorizationRequests.removeAuthorizationRequest(req, res);
                            if (pending != null && pending.getAttribute(STEP_UP_BINDING) != null) redirect(res, 303, "/");
                            else reject(res);
                            return;
                        }
                        chain.doFilter(request, response);
                    } catch (RuntimeException ignored) {
                        // A protocol/transport exception cannot reach a generic app error handler with callback input.
                        if (!res.isCommitted()) reject(res);
                    } finally {
                        req.removeAttribute(STEP_UP_BINDING);
                        handoff.close(req);
                    }
                }, redirect, callback);
    }

    static Filter scoped(SecurityFilterChain security) {
        var filters = List.copyOf(security.getFilters());
        return (request, response, chain) -> {
            if (!(request instanceof HttpServletRequest http) || !(response instanceof HttpServletResponse)
                    || !security.matches(http)) {
                chain.doFilter(request, response);
                return;
            }
            // Technical endpoints are terminal; never fall through to exchange callback input with the application.
            apply(filters, 0, request, response);
        };
    }

    private static void apply(List<Filter> filters, int index, ServletRequest request, ServletResponse response)
            throws IOException, ServletException {
        if (index == filters.size()) {
            reject((HttpServletResponse) response);
            return;
        }
        filters.get(index).doFilter(request, response, (req, res) -> apply(filters, index + 1, req, res));
    }

    private static boolean route(HttpServletRequest request, String path) {
        return request.getDispatcherType() == DispatcherType.REQUEST && "GET".equals(request.getMethod())
                && "".equals(request.getContextPath()) && path.equals(request.getRequestURI());
    }

    private static boolean stepUpRoute(HttpServletRequest request) {
        return request.getDispatcherType() == DispatcherType.REQUEST && "POST".equals(request.getMethod())
                && "".equals(request.getContextPath()) && STEP_UP.equals(request.getRequestURI());
    }

    private static boolean fromOrigin(HttpServletRequest request, URI origin) {
        return request.isSecure() && "https".equals(request.getScheme())
                && origin.getHost().equalsIgnoreCase(request.getServerName())
                && request.getServerPort() == (origin.getPort() < 0 ? 443 : origin.getPort());
    }

    private static boolean validCallbackParameters(HttpServletRequest request) {
        var parameters = request.getParameterMap();
        var code = parameters.get("code");
        var error = parameters.get("error");
        return oneValue(parameters.get("state"), 256)
                && ((error == null && oneValue(code, 4096)) || (code == null && oneValue(error, 256)));
    }

    private static boolean oneValue(String[] values, int maxLength) {
        return values != null && values.length == 1 && values[0] != null && !values[0].isBlank()
                && values[0].length() <= maxLength;
    }

    private static OAuth2AuthenticationException denied() {
        return new OAuth2AuthenticationException(DENIED, "PM-01 login denied");
    }

    private static void redirect(HttpServletResponse response, int status, String location) {
        response.setHeader("Location", location);
        respond(response, status);
    }

    private static void reject(HttpServletResponse response) {
        respond(response, 400); // Empty fixed failure, not a container error dispatch.
    }

    private static void respond(HttpServletResponse response, int status) {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setContentLength(0);
        response.setStatus(status);
    }

    /** One outstanding SDK request per cookie session; newest start wins. Single-node, atomic consume. */
    private static final class PendingAuthorizationRequests
            implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
        private static final String KEY = PendingAuthorizationRequests.class.getName();
        private static final Duration MAX_AGE = Duration.ofMinutes(5);
        private final Clock clock;

        PendingAuthorizationRequests(Clock clock) { this.clock = clock; }

        @Override public synchronized OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
            return read(request, false);
        }

        @Override public synchronized OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request,
                                                                                            HttpServletResponse response) {
            return read(request, true);
        }

        @Override public synchronized void saveAuthorizationRequest(OAuth2AuthorizationRequest authorization,
                HttpServletRequest request, HttpServletResponse response) {
            if (authorization == null || !(route(request, LOGIN) || stepUpRoute(request))) throw denied();
            boolean elevate = stepUpRoute(request);
            var session = request.getSession(!elevate);
            if (session == null || (elevate && (!Objects.equals(request.getRequestedSessionId(), session.getId())
                    || !(authorization.getAttribute(STEP_UP_BINDING) instanceof Pm01WebSessionBoundary.StepUp)))) throw denied();
            session.setAttribute(KEY, new Pending(session.getId(), authorization, clock.instant().plus(MAX_AGE)));
        }

        private OAuth2AuthorizationRequest read(HttpServletRequest request, boolean consume) {
            if (!route(request, CALLBACK) || !request.isRequestedSessionIdFromCookie()
                    || request.isRequestedSessionIdFromURL() || !request.isRequestedSessionIdValid()) return null;
            HttpSession session = request.getSession(false);
            if (session == null) return null;
            try {
                if (!session.getId().equals(request.getRequestedSessionId())
                        || !(session.getAttribute(KEY) instanceof Pending pending)) return null;
                if (!session.getId().equals(pending.sessionId) || !clock.instant().isBefore(pending.deadline)) {
                    session.removeAttribute(KEY);
                    return null;
                }
                if (!pending.authorization.getState().equals(request.getParameter("state"))) return null;
                if (consume) {
                    session.removeAttribute(KEY);
                    var binding = pending.authorization.getAttribute(STEP_UP_BINDING);
                    if (binding != null) request.setAttribute(STEP_UP_BINDING, binding);
                }
                return pending.authorization;
            } catch (IllegalStateException ignored) {
                return null; // Invalidated concurrently by trusted session infrastructure.
            }
        }

        private record Pending(String sessionId, OAuth2AuthorizationRequest authorization, Instant deadline) {
            @Override public String toString() { return "PM-01 pending authorization (redacted)"; }
        }
    }

    /** No authorized-client lookup or persistence: converter -> SDK save hook -> success, once per exchange. */
    static final class CallbackHandoff implements OAuth2AuthorizedClientRepository {
        private static final String KEY = CallbackHandoff.class.getName();
        private final Pm01OidcCallbackCandidate callback;

        CallbackHandoff(Pm01OidcCallbackCandidate callback) { this.callback = callback; }

        boolean open(HttpServletRequest request, HttpServletResponse response) {
            if (request.getAttribute(KEY) != null) return false;
            request.setAttribute(KEY, new Exchange(this, request, response));
            return true;
        }

        void close(HttpServletRequest request) {
            var value = request.getAttribute(KEY);
            if (value instanceof Exchange exchange && exchange.owner == this && exchange.request == request) {
                request.removeAttribute(KEY);
                exchange.clear();
            }
        }

        private Exchange exchange(HttpServletRequest request) {
            if (!(request.getAttribute(KEY) instanceof Exchange exchange) || exchange.owner != this
                    || exchange.request != request) throw denied();
            return exchange;
        }

        OAuth2AuthenticationToken convert(OAuth2LoginAuthenticationToken login) {
            if (login == null || !(login.getDetails() instanceof Exchange exchange) || exchange.owner != this
                    || exchange(exchange.request) != exchange || exchange.phase != 0) throw denied();
            var authentication = callback.authenticationResultConverter().convert(login);
            exchange.login = login;
            exchange.authentication = authentication;
            exchange.phase = 1;
            return authentication;
        }

        @Override public void saveAuthorizedClient(OAuth2AuthorizedClient client, Authentication authentication,
                                                   HttpServletRequest request, HttpServletResponse response) {
            var exchange = exchange(request);
            if (exchange.response != response || exchange.phase != 1 || exchange.authentication != authentication
                    || authentication.getDetails() != exchange) throw denied();
            exchange.evidence = callback.acceptForServer(exchange.login, exchange.authentication, client);
            exchange.login = null;
            exchange.phase = 2;
        }

        Pm01OidcCallbackCandidate.AcceptedCallback take(HttpServletRequest request, HttpServletResponse response,
                                                       Authentication authentication) {
            var exchange = exchange(request);
            if (exchange.response != response || exchange.phase != 2 || exchange.authentication != authentication
                    || authentication.getDetails() != exchange) throw denied();
            var evidence = exchange.evidence;
            exchange.clear(); // Consume before attachment, including refusal or exceptions; never retry.
            return evidence;
        }

        @Override public <T extends OAuth2AuthorizedClient> T loadAuthorizedClient(String id, Authentication principal,
                                                                                  HttpServletRequest request) {
            throw denied();
        }

        @Override public void removeAuthorizedClient(String id, Authentication principal, HttpServletRequest request,
                                                     HttpServletResponse response) {
            throw denied();
        }

        private static final class Exchange {
            final CallbackHandoff owner;
            final HttpServletRequest request;
            final HttpServletResponse response;
            int phase; // 0=open, 1=converted, 2=accepted, 3=consumed/closed
            OAuth2LoginAuthenticationToken login;
            OAuth2AuthenticationToken authentication;
            Pm01OidcCallbackCandidate.AcceptedCallback evidence;

            Exchange(CallbackHandoff owner, HttpServletRequest request, HttpServletResponse response) {
                this.owner = owner;
                this.request = request;
                this.response = response;
            }

            void clear() {
                if (authentication != null) authentication.setDetails(null);
                login = null;
                authentication = null;
                evidence = null;
                phase = 3;
            }
        }
    }
}
