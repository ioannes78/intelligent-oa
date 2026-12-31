package internal.intelligentoa.probe;

import org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;

/** Compile-only check; never creates a web context or issues an authorization request. */
final class OidcClientInputs {
    private OidcClientInputs() {}

    static Class<?>[] requiredTypes() {
        return new Class<?>[]{ClientRegistration.class, OAuth2AuthorizationRequestRedirectFilter.class,
                OAuth2LoginAuthenticationFilter.class, OidcAuthorizationCodeAuthenticationProvider.class,
                OidcClientInitiatedLogoutSuccessHandler.class};
    }
}
