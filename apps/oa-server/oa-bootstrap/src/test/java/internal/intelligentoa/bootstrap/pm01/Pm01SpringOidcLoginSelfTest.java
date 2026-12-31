package internal.intelligentoa.bootstrap.pm01;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.jwt.Jwt;

/** Run with java -ea. Every Servlet/carrier and provider transport/decoder is in-memory. */
final class Pm01SpringOidcLoginSelfTest {
    private static final String ISSUER = "https://id.example.invalid/realms/synthetic-pm01";
    private static final String ORIGIN = "https://oa.example.invalid";
    private static final String CLIENT = "pm01-synthetic";
    private static final String LOGIN = Pm01SpringOidcLogin.LOGIN;
    private static final String CALLBACK = Pm01SpringOidcLogin.CALLBACK;
    private static final String BEARER = "synthetic.server.access.token";
    private static final String ID_TOKEN = "synthetic.server.id.token";
    private static final Pm01OidcClientCandidate CONFIG = Pm01OidcClientCandidate.fromTrustedConfiguration(
            ISSUER, ORIGIN, ORIGIN + CALLBACK, ORIGIN + "/oidc/pm01/signed-out", CLIENT);

    @org.junit.jupiter.api.Test
    void sdkBoundaries() throws Exception {
        if (!Pm01SpringOidcLoginSelfTest.class.desiredAssertionStatus()) throw new IllegalStateException("Use -ea");
        filterShapeAndRouting();
        flowAndRefusals();
        realProviderWithMockHttp();
        exactOneShotHandoff();
        atomicPendingConsumption();
        System.out.println("PM-01 browser login SDK self-test passed (offline chain, request/response scope, state/nonce and one-shot handoff)");
    }

    private static void filterShapeAndRouting() throws Exception {
        assert Pm01SpringOidcLogin.assemble(false, null, null, null).isEmpty();
        var shape = Pm01SpringOidcLogin.assemble(true, CONFIG, Clock.systemUTC(), (r, i, sub, sid, t, d) -> false).orElseThrow();
        assert shape.getFilters().size() == 3;
        assert shape.getFilters().get(1).getClass() == OAuth2AuthorizationRequestRedirectFilter.class;
        assert shape.getFilters().get(2) instanceof OAuth2LoginAuthenticationFilter;
        assert shape.matches(request(LOGIN, null, Map.of()).http);
        assert shape.matches(request(CALLBACK, null, Map.of()).http);
        var assembled = Pm01SpringOidcLogin.configure(ISSUER, ORIGIN, CLIENT, (r, i, sub, sid, t, d) -> false);
        var requests = new ArrayList<Request>();
        for (String path : List.of("/api/v1/me", "/actuator/health", "/login", "/login/oauth2/code/pm01",
                "/oauth2/authorization/pm01", "/oidc/pm01/me", LOGIN + "/", LOGIN + "/x", LOGIN + ";x=y",
                "/oidc/pm01/%6cogin", CALLBACK + "/", CALLBACK + ";jsessionid=x")) {
            requests.add(request(path, null, Map.of()));
        }
        for (String method : List.of("POST", "HEAD", "OPTIONS")) {
            var r = request(CALLBACK, null, Map.of()); r.method = method; requests.add(r);
        }
        var forward = request(LOGIN, null, Map.of()); forward.dispatcher = DispatcherType.FORWARD; requests.add(forward);
        var nested = request(CALLBACK, null, Map.of()); nested.context = "/oa"; requests.add(nested);
        for (var r : requests) {
            var response = new Response();
            var passes = new AtomicInteger();
            assert !shape.matches(r.http);
            assembled.doFilter(r.http, response.http, (req, res) -> {
                assert req == r.http && res == response.http;
                passes.incrementAndGet();
            });
            assert passes.get() == 1 && response.status == 0 && response.headers.isEmpty() && r.session == null;
        }
        for (String origin : List.of("http://oa.example.invalid", ORIGIN + "/context", ORIGIN + "?x=y")) {
            try {
                Pm01SpringOidcLogin.configure(ISSUER, origin, CLIENT, (r, i, s, sid, t, d) -> false);
                throw new AssertionError("Invalid trusted origin accepted");
            } catch (IllegalArgumentException expected) { }
        }
        var spoof = request(LOGIN, null, Map.of()); spoof.host = "untrusted.example.invalid";
        failure(run(assembled, spoof));
        var insecure = request(LOGIN, null, Map.of()); insecure.secure = false;
        failure(run(assembled, insecure));
        var target = request(LOGIN, null, params("returnTo", "//untrusted.example.invalid", "registration_id", "other"));
        failure(run(assembled, target));
        assert spoof.session == null && insecure.session == null && target.session == null;
    }

    private static void flowAndRefusals() throws Exception {
        var fixture = new Fixture();
        var start = fixture.start(null);
        var pending = start.request.session;
        assert pending != null && pending.attributes.size() == 1;
        assert !pending.attributes.values().iterator().next().toString().contains(start.params.get("state"));
        var bareCallback = callback(null, start.state());
        failure(run(fixture.filter, bareCallback));
        assert bareCallback.session == null;
        failure(run(fixture.filter, callback(new Session(), start.state())));
        var wrongCookie = callback(pending, start.state()); wrongCookie.requestedId = "different-cookie";
        failure(run(fixture.filter, wrongCookie));
        var urlSession = callback(pending, start.state()); urlSession.urlSession = true;
        failure(run(fixture.filter, urlSession));
        failure(run(fixture.filter, callback(pending, "wrong-state")));
        var ambiguous = callback(pending, start.state()); ambiguous.parameters.put("state", new String[]{start.state(), "extra"});
        failure(run(fixture.filter, ambiguous));
        assert fixture.exchanges.get() == 0 && pending.attributes.size() == 1;

        var prior = new TestingAuthenticationToken("unrelated-principal", "synthetic-other-credential");
        SecurityContextHolder.getContext().setAuthentication(prior);
        try {
            var callback = callback(pending, start.state());
            callback.parameters.put("bearer", new String[]{"untrusted"});
            callback.parameters.put("issuer", new String[]{"https://untrusted.example.invalid"});
            callback.parameters.put("redirect_uri", new String[]{"https://untrusted.example.invalid"});
            fixture.expectedRequest = callback.http;
            var success = run(fixture.filter, callback);
            assert success.status == 303 && "/".equals(success.headers.get("Location"));
            assertClean(success);
            assert fixture.exchanges.get() == 1 && fixture.attachments.get() == 1 && callback.rotations == 1;
            assert pending.attributes.isEmpty() && callback.attributes.isEmpty();
            assert SecurityContextHolder.getContext().getAuthentication() == prior;
            failure(run(fixture.filter, callback(pending, start.state())));
            assert SecurityContextHolder.getContext().getAuthentication() == prior;
        } finally {
            SecurityContextHolder.clearContext();
        }
        assert fixture.exchanges.get() == 1 && fixture.attachments.get() == 1;

        var latest = fixture.start(pending);
        var replaced = fixture.start(pending);
        failure(run(fixture.filter, callback(pending, latest.state())));
        assert fixture.exchanges.get() == 1;
        fixture.wrongNonce = true;
        var badNonceRequest = callback(pending, replaced.state());
        failure(run(fixture.filter, badNonceRequest));
        assert fixture.exchanges.get() == 2 && fixture.attachments.get() == 1;
        assert pending.attributes.isEmpty() && badNonceRequest.attributes.isEmpty();
        fixture.wrongNonce = false;

        var refused = fixture.start(pending);
        fixture.denyAttachment = true;
        var denied = callback(pending, refused.state());
        fixture.expectedRequest = denied.http;
        failure(run(fixture.filter, denied));
        failure(run(fixture.filter, callback(pending, refused.state())));
        assert fixture.exchanges.get() == 3 && fixture.attachments.get() == 2 && denied.rotations == 0;
        assert denied.attributes.isEmpty() && pending.attributes.isEmpty();

        var refreshed = fixture.start(pending);
        fixture.refresh = true;
        var refreshRequest = callback(pending, refreshed.state());
        failure(run(fixture.filter, refreshRequest));
        assert fixture.exchanges.get() == 4 && fixture.attachments.get() == 2;
        assert pending.attributes.isEmpty() && refreshRequest.attributes.isEmpty();

        var expired = fixture.start(pending);
        fixture.clock.now = fixture.clock.now.plusSeconds(300);
        failure(run(fixture.filter, callback(pending, expired.state())));
        assert fixture.exchanges.get() == 4 && pending.attributes.isEmpty();
    }

    private static void realProviderWithMockHttp() throws Exception {
        var clock = new MutableClock();
        var r = new MockTransport(clock);
        var count = new AtomicInteger();
        var filter = Pm01SpringOidcLogin.scoped(Pm01SpringOidcLogin.assembleWithTransport(CONFIG, clock,
                (request, issuer, subject, sid, bearer, deadline) -> {
                    assert ISSUER.equals(issuer) && "synthetic-sub".equals(subject) && "synthetic-sid".equals(sid);
                    assert BEARER.equals(bearer) && deadline.isAfter(clock.instant());
                    count.incrementAndGet();
                    request.changeSessionId();
                    return true;
                }, r));
        for (String mode : List.of("token-redirect", "jwk-redirect", "bad-audience", "bad-signature", "ok")) {
            r.mode = mode;
            var start = start(filter, null);
            r.nonce = start.params.get("nonce");
            var callback = callback(start.request.session, start.state());
            var response = run(filter, callback);
            if ("ok".equals(mode)) {
                assert response.status == 303 && callback.rotations == 1 && count.get() == 1;
            } else {
                failure(response);
                assert callback.rotations == 0 && count.get() == 0;
            }
        }
        assert r.tokenCalls == 5 && r.jwkCalls >= 2;
        var pinned = Pm01SpringOidcLogin.pin(r, URI.create(ISSUER + "/token"), HttpMethod.POST);
        rejected(() -> attempt(pinned, URI.create(ISSUER + "/token?other=1"), HttpMethod.POST));
        rejected(() -> attempt(pinned, URI.create(ISSUER + "/token"), HttpMethod.GET));
        rejected(() -> attempt(pinned, URI.create("https://untrusted.example.invalid/token"), HttpMethod.POST));
        assert r.tokenCalls == 5;
    }

    private static void attempt(ClientHttpRequestFactory factory, URI uri, HttpMethod method) {
        try { factory.createRequest(uri, method); }
        catch (java.io.IOException e) { throw new AssertionError(e); }
    }

    private static final class MockTransport implements ClientHttpRequestFactory {
        final com.nimbusds.jose.jwk.RSAKey approved;
        final com.nimbusds.jose.jwk.RSAKey other;
        final Clock clock;
        String mode;
        String nonce;
        int tokenCalls;
        int jwkCalls;

        MockTransport(Clock clock) throws Exception {
            this.clock = clock;
            approved = new RSAKeyGenerator(2048).keyID("synthetic-key").generate();
            other = new RSAKeyGenerator(2048).keyID("synthetic-key").generate();
        }

        @Override public ClientHttpRequest createRequest(URI uri, HttpMethod method) {
            var form = new java.io.ByteArrayOutputStream();
            var headers = new HttpHeaders();
            return proxy(ClientHttpRequest.class, (p, m, a) -> switch (m.getName()) {
                case "getHeaders" -> headers;
                case "getBody" -> form;
                case "getURI" -> uri;
                case "getMethod" -> method;
                case "getAttributes" -> new HashMap<>();
                case "execute" -> {
                    if ((ISSUER + "/protocol/openid-connect/token").equals(uri.toString())) {
                        assert method == HttpMethod.POST && !headers.containsHeader("Authorization");
                        var content = form.toString(StandardCharsets.UTF_8);
                        assert content.contains("code=synthetic-code") && content.contains("code_verifier=")
                                && content.contains("client_id=" + CLIENT) && content.contains("redirect_uri=");
                        tokenCalls++;
                        if ("token-redirect".equals(mode)) yield reply(HttpStatus.TEMPORARY_REDIRECT, "{}");
                        var claims = new JWTClaimsSet.Builder().issuer(ISSUER).subject("synthetic-sub")
                                .audience("bad-audience".equals(mode) ? "another-client" : CLIENT)
                                .issueTime(Date.from(clock.instant().minusSeconds(8)))
                                .expirationTime(Date.from(clock.instant().plusSeconds(60)))
                                .claim("nonce", nonce).claim("sid", "synthetic-sid").build();
                        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("synthetic-key").build(), claims);
                        jwt.sign(new RSASSASigner("bad-signature".equals(mode) ? other : approved));
                        yield reply(HttpStatus.OK, "{\"access_token\":\"" + BEARER + "\",\"token_type\":\"Bearer\",\"expires_in\":60,\"id_token\":\""
                                + jwt.serialize() + "\"}");
                    }
                    assert method == HttpMethod.GET && (ISSUER + "/protocol/openid-connect/certs").equals(uri.toString());
                    jwkCalls++;
                    if ("jwk-redirect".equals(mode)) yield reply(HttpStatus.MOVED_PERMANENTLY, "{}");
                    yield reply(HttpStatus.OK, new JWKSet(approved.toPublicJWK()).toString());
                }
                default -> throw new AssertionError("Unexpected transport method: " + m.getName());
            });
        }

        private ClientHttpResponse reply(HttpStatus status, String body) {
            var headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);
            if (status.is3xxRedirection()) headers.setLocation(URI.create("https://untrusted.example.invalid/capture"));
            return proxy(ClientHttpResponse.class, (p, m, a) -> switch (m.getName()) {
                case "getStatusCode" -> status;
                case "getStatusText" -> status.getReasonPhrase();
                case "getHeaders" -> headers;
                case "getBody" -> new java.io.ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8));
                case "close" -> null;
                default -> throw new AssertionError("Unexpected transport response method: " + m.getName());
            });
        }
    }

    private static void exactOneShotHandoff() throws Exception {
        var fixture = new Fixture();
        var start = fixture.start(null);
        var request = callback(start.request.session, start.state());
        var response = new Response();
        // Capture the real provider result from its filter callback, solely to verify exact object matching
        // on the isolated repository adapter. No inputs are recovered from names or sessions.
        fixture.denyAttachment = true;
        fixture.expectedRequest = request.http;
        var result = run(fixture.filter, request);
        failure(result);
        assert fixture.lastCompleted != null;
        var handoff = new Pm01SpringOidcLogin.CallbackHandoff(new Pm01OidcCallbackCandidate(CONFIG, fixture.clock));
        assert handoff.open(request.http, response.http) && !handoff.open(request.http, response.http);
        var local = request.attributes.values().iterator().next();
        var anotherRequest = callback(null, start.state());
        anotherRequest.attributes.putAll(request.attributes);
        fixture.lastCompleted.setDetails(local);
        var auth = handoff.convert(fixture.lastCompleted);
        auth.setDetails(local);
        var exact = new OAuth2AuthorizedClient(CONFIG.registration(), auth.getName(), fixture.lastCompleted.getAccessToken());
        var otherResponse = new Response();
        rejected(() -> handoff.convert(fixture.lastCompleted));
        rejected(() -> handoff.take(request.http, response.http, auth));
        rejected(() -> handoff.saveAuthorizedClient(exact, auth, anotherRequest.http, response.http));
        rejected(() -> handoff.saveAuthorizedClient(exact, auth, request.http, otherResponse.http));
        var otherAuth = new org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken(
                auth.getPrincipal(), auth.getAuthorities(), auth.getAuthorizedClientRegistrationId());
        otherAuth.setDetails(local);
        rejected(() -> handoff.saveAuthorizedClient(exact, otherAuth, request.http, response.http));
        var differentToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, BEARER,
                exact.getAccessToken().getIssuedAt(), exact.getAccessToken().getExpiresAt());
        var differentClient = new OAuth2AuthorizedClient(CONFIG.registration(), auth.getName(), differentToken);
        rejected(() -> handoff.saveAuthorizedClient(differentClient, auth, request.http, response.http));
        handoff.saveAuthorizedClient(exact, auth, request.http, response.http);
        rejected(() -> handoff.saveAuthorizedClient(exact, auth, request.http, response.http));
        rejected(() -> handoff.take(request.http, otherResponse.http, auth));
        rejected(() -> handoff.take(request.http, response.http, otherAuth));
        rejected(() -> handoff.take(anotherRequest.http, response.http, auth));
        assert BEARER.equals(handoff.take(request.http, response.http, auth).bearerForPm01());
        assert auth.getDetails() == null;
        rejected(() -> handoff.take(request.http, response.http, auth));
        rejected(() -> handoff.loadAuthorizedClient("pm01", auth, request.http));
        rejected(() -> handoff.removeAuthorizedClient("pm01", auth, request.http, response.http));
        handoff.close(request.http);
        assert request.attributes.isEmpty();
    }

    private static void atomicPendingConsumption() throws Exception {
        var fixture = new Fixture();
        var start = fixture.start(null);
        fixture.entered = new CountDownLatch(1);
        fixture.release = new CountDownLatch(1);
        var first = callback(start.request.session, start.state());
        fixture.expectedRequest = first.http;
        var work = new FutureTask<>(() -> run(fixture.filter, first));
        var worker = new Thread(work);
        worker.start();
        try {
            assert fixture.entered.await(5, TimeUnit.SECONDS);
            // A different request/facade with the same still-old session ID races the exchange.
            failure(run(fixture.filter, callback(start.request.session, start.state())));
            assert fixture.exchanges.get() == 1 && fixture.attachments.get() == 0;
        } finally {
            fixture.release.countDown();
        }
        assert work.get(5, TimeUnit.SECONDS).status == 303;
        assert fixture.attachments.get() == 1 && first.rotations == 1;
    }

    private static final class Fixture {
        final MutableClock clock = new MutableClock();
        final AtomicInteger attachments = new AtomicInteger();
        final AtomicInteger exchanges = new AtomicInteger();
        final Filter filter;
        HttpServletRequest expectedRequest;
        CountDownLatch entered;
        CountDownLatch release;
        OAuth2LoginAuthenticationToken lastCompleted;
        boolean wrongNonce;
        boolean denyAttachment;
        boolean refresh;

        Fixture() {
            var userService = new OidcUserService();
            userService.setRetrieveUserInfo(ignored -> false);
            var nonce = new ThreadLocal<String>();
            var provider = new OidcAuthorizationCodeAuthenticationProvider(exchange -> {
                exchanges.incrementAndGet();
                assert exchange.getClientRegistration() == CONFIG.registration();
                var request = exchange.getAuthorizationExchange().getAuthorizationRequest();
                var response = exchange.getAuthorizationExchange().getAuthorizationResponse();
                assert request.getState().equals(response.getState());
                assert (ORIGIN + CALLBACK).equals(request.getRedirectUri()) && request.getRedirectUri().equals(response.getRedirectUri());
                assert "synthetic-code".equals(response.getCode());
                assert request.getAttribute("code_verifier") instanceof String;
                nonce.set((String) request.getAdditionalParameters().get("nonce"));
                if (entered != null) {
                    entered.countDown();
                    try {
                        assert release.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        throw new AssertionError(e);
                    }
                }
                var result = OAuth2AccessTokenResponse.withToken(BEARER).tokenType(OAuth2AccessToken.TokenType.BEARER)
                        .expiresIn(120).additionalParameters(Map.of("id_token", ID_TOKEN));
                if (refresh) result.refreshToken("synthetic.refresh.forbidden");
                return result.build();
            }, userService);
            provider.setJwtDecoderFactory(registration -> token -> {
                assert registration == CONFIG.registration() && ID_TOKEN.equals(token);
                return Jwt.withTokenValue(token).header("alg", "RS256").issuer(ISSUER).subject("synthetic-sub")
                        .audience(List.of(CLIENT)).issuedAt(clock.instant().minusSeconds(10))
                        .expiresAt(clock.instant().plusSeconds(100))
                        .claim("sid", "synthetic-sid").claim("nonce", wrongNonce ? "different-nonce" : nonce.get()).build();
            });
            var shape = Pm01SpringOidcLogin.build(CONFIG, clock, (request, iss, sub, sid, bearer, deadline) -> {
                attachments.incrementAndGet();
                assert request == expectedRequest && ISSUER.equals(iss) && "synthetic-sub".equals(sub);
                assert "synthetic-sid".equals(sid) && BEARER.equals(bearer) && deadline.isAfter(clock.instant());
                if (denyAttachment) return false;
                request.changeSessionId(); // This is the sole mock rotation; every other call is visible.
                return true;
            }, authentication -> {
                try {
                    lastCompleted = (OAuth2LoginAuthenticationToken) provider.authenticate(authentication);
                    return lastCompleted;
                } finally {
                    nonce.remove();
                }
            });
            filter = Pm01SpringOidcLogin.scoped(shape);
        }

        Start start(Session session) throws Exception {
            return Pm01SpringOidcLoginSelfTest.start(filter, session);
        }
    }

    private static Start start(Filter filter, Session session) throws Exception {
            var request = request(LOGIN, session, Map.of());
            var response = run(filter, request);
            assert response.status == 302 && response.length == 0;
            var target = URI.create(response.headers.get("Location"));
            assert (ISSUER + "/protocol/openid-connect/auth").equals(target.toString().split("\\?", 2)[0]);
            var params = new HashMap<String, String>();
            for (String parameter : target.getRawQuery().split("&")) {
                var pair = parameter.split("=", 2);
                assert params.put(decode(pair[0]), decode(pair[1])) == null;
            }
            assert CLIENT.equals(params.get("client_id")) && (ORIGIN + CALLBACK).equals(params.get("redirect_uri"));
            assert "openid".equals(params.get("scope")) && "code".equals(params.get("response_type"));
            assert "S256".equals(params.get("code_challenge_method")) && params.get("code_challenge").length() == 43;
            assert params.get("nonce").length() == 43 && params.get("state").length() > 30;
            assert !params.containsKey("code_verifier") && !params.containsKey("access_token");
            assert request.attributes.isEmpty();
            return new Start(request, params);
    }

    private record Start(Request request, Map<String, String> params) {
        String state() { return params.get("state"); }
    }

    private static final class MutableClock extends Clock {
        Instant now = Instant.now().plusSeconds(2);
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(now, zone); }
        @Override public Instant instant() { return now; }
    }

    private static final class Session {
        final Map<String, Object> attributes = new HashMap<>();
        volatile String id = "synthetic-session-cookie";

        HttpSession facade() {
            return proxy(HttpSession.class, (p, m, a) -> switch (m.getName()) {
                case "getId" -> id;
                case "getAttribute" -> attributes.get(a[0]);
                case "setAttribute" -> { attributes.put((String) a[0], a[1]); yield null; }
                case "removeAttribute" -> { attributes.remove(a[0]); yield null; }
                default -> throw new AssertionError("Unexpected session method: " + m.getName());
            });
        }
    }

    private static final class Request {
        final HttpServletRequest http;
        final Map<String, Object> attributes = new HashMap<>();
        final Map<String, String[]> parameters;
        String path;
        String method = "GET";
        String context = "";
        String host = "oa.example.invalid";
        String requestedId;
        boolean secure = true;
        boolean urlSession;
        int rotations;
        Session session;
        DispatcherType dispatcher = DispatcherType.REQUEST;

        Request(String path, Session session, Map<String, String[]> parameters) {
            this.path = path;
            this.session = session;
            this.requestedId = session == null ? null : session.id;
            this.parameters = new HashMap<>(parameters);
            this.http = proxy(HttpServletRequest.class, (p, m, a) -> switch (m.getName()) {
                case "getMethod" -> method;
                case "getContextPath" -> context;
                case "getRequestURI" -> path;
                case "getDispatcherType" -> dispatcher;
                case "getScheme" -> secure ? "https" : "http";
                case "getServerName" -> host;
                case "getServerPort" -> secure ? 443 : 80;
                case "isSecure" -> secure;
                case "getQueryString" -> this.parameters.isEmpty() ? null : "synthetic-query";
                case "getParameterMap" -> this.parameters;
                case "getParameter" -> this.parameters.containsKey(a[0]) ? this.parameters.get(a[0])[0] : null;
                case "isRequestedSessionIdFromCookie", "isRequestedSessionIdValid" -> requestedId != null && !urlSession;
                case "isRequestedSessionIdFromURL" -> urlSession;
                case "getRequestedSessionId" -> requestedId;
                case "getAttribute" -> attributes.get(a[0]);
                case "setAttribute" -> { attributes.put((String) a[0], a[1]); yield null; }
                case "removeAttribute" -> { attributes.remove(a[0]); yield null; }
                case "getSession" -> {
                    if (this.session == null && (a == null || Boolean.TRUE.equals(a[0]))) this.session = new Session();
                    yield this.session == null ? null : this.session.facade();
                }
                case "changeSessionId" -> { rotations++; this.session.id = "rotated-synthetic-session-cookie"; yield this.session.id; }
                default -> throw new AssertionError("Unexpected request method: " + m.getName());
            });
        }
    }

    private static final class Response {
        final HttpServletResponse http;
        final Map<String, String> headers = new HashMap<>();
        int status;
        int length = -1;

        Response() {
            http = proxy(HttpServletResponse.class, (p, m, a) -> switch (m.getName()) {
                case "setHeader" -> { headers.put((String) a[0], (String) a[1]); yield null; }
                case "setStatus" -> { status = (Integer) a[0]; yield null; }
                case "setContentLength" -> { length = (Integer) a[0]; yield null; }
                case "isCommitted" -> false;
                default -> throw new AssertionError("Unexpected response method: " + m.getName());
            });
        }
    }

    private static Response run(Filter filter, Request request) throws Exception {
        var response = new Response();
        filter.doFilter(request.http, response.http, (r, s) -> { throw new AssertionError("Technical endpoint fell through"); });
        return response;
    }

    private static void failure(Response response) {
        assert response.status == 400 && !response.headers.containsKey("Location");
        assertClean(response);
    }

    private static void assertClean(Response response) {
        assert response.length == 0 && "no-store".equals(response.headers.get("Cache-Control"));
        assert "no-referrer".equals(response.headers.get("Referrer-Policy"));
        assert response.headers.keySet().stream().allMatch(List.of("Location", "Cache-Control", "Referrer-Policy")::contains);
    }

    private static void rejected(Runnable action) {
        try {
            action.run();
            throw new AssertionError("Mismatched callback accepted");
        } catch (OAuth2AuthenticationException expected) { }
    }

    private static Request callback(Session session, String state) {
        return request(CALLBACK, session, params("state", state, "code", "synthetic-code"));
    }

    private static Request request(String path, Session session, Map<String, String[]> parameters) {
        return new Request(path, session, parameters);
    }

    private static Map<String, String[]> params(String... values) {
        var result = new HashMap<String, String[]>();
        for (int i = 0; i < values.length; i += 2) result.put(values[i], new String[]{values[i + 1]});
        return result;
    }

    private static String decode(String value) { return URLDecoder.decode(value, StandardCharsets.UTF_8); }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}
