package internal.oa.recovery;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.List;
import org.keycloak.authentication.InitiatedActionSupport;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.requiredactions.UpdatePassword;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserSessionProvider;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Opt-in provider for single-node synthetic QA. Keeps Keycloak's password and token validation. */
public final class ScopedPasswordUpdate extends UpdatePassword {
    public static final String ID = "pm01-synthetic-password-update";
    private static final int MAX_SESSIONS = 64;

    static boolean matches(RealmModel realm, AuthenticationSessionModel authentication, UserModel user) {
        return user != null && user.isEnabled()
                && "pm01-recovery-mail-synthetic".equals(realm.getName())
                && "oa-pm01-human".equals(authentication.getClient().getClientId())
                && user.getId().equals(authentication.getAuthNote("ACTION_TOKEN_USER"));
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return new ScopedPasswordUpdate();
    }

    @Override
    public InitiatedActionSupport initiatedActionSupport() {
        return InitiatedActionSupport.NOT_SUPPORTED;
    }

    @Override
    public void evaluateTriggers(RequiredActionContext context) {
        // Only the recovery flow adds this action; ordinary password changes use the native provider.
    }

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        if (!matches(context.getRealm(), context.getAuthenticationSession(), context.getUser())) {
            context.failure();
            return;
        }
        super.requiredActionChallenge(context);
    }

    @Override
    public void processAction(RequiredActionContext context) {
        var realm = context.getRealm();
        var user = context.getUser();
        if (!matches(realm, context.getAuthenticationSession(), user)
                || context.getHttpRequest().getDecodedFormParameters().containsKey("logout-sessions")) {
            context.failure();
            return;
        }

        var sessions = context.getSession().sessions();
        var beforeReset = snapshot(sessions, realm, user);
        if (beforeReset.size() > MAX_SESSIONS) {
            context.failure();
            return;
        }

        // Native UpdatePassword calls success only after the credential update. Keep the online session
        // removals in the same provider transaction, before allowing the required action to complete.
        super.processAction((RequiredActionContext) Proxy.newProxyInstance(
                RequiredActionContext.class.getClassLoader(), new Class<?>[]{RequiredActionContext.class},
                (proxy, method, arguments) -> {
                    if (method.getName().equals("success")) {
                        try {
                            revoke(sessions, realm, user, beforeReset);
                        } catch (RuntimeException failure) {
                            context.getSession().getTransactionManager().setRollbackOnly();
                            throw new IllegalStateException("synthetic recovery session revocation failed");
                        }
                    }
                    try {
                        return method.invoke(context, arguments);
                    } catch (InvocationTargetException failure) {
                        throw failure.getCause();
                    }
                }));
    }

    static List<String> snapshot(UserSessionProvider sessions, RealmModel realm, UserModel user) {
        try (var active = sessions.getUserSessionsStream(realm, user)) {
            return active.limit(MAX_SESSIONS + 1L).map(UserSessionModel::getId).toList();
        }
    }

    static void revoke(UserSessionProvider sessions, RealmModel realm, UserModel user, List<String> snapshot) {
        for (var id : snapshot) {
            var online = sessions.getUserSession(realm, id);
            if (online != null && online.getUser() != null && user.getId().equals(online.getUser().getId())) {
                sessions.removeUserSession(realm, online);
            }
        }
    }
}
