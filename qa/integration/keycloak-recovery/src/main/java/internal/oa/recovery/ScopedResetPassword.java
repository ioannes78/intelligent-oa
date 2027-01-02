package internal.oa.recovery;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.resetcred.ResetPassword;

/** Replaces only the final password step in the isolated native reset flow. */
public final class ScopedResetPassword extends ResetPassword {
    public static final String ID = "pm01-synthetic-reset-password";

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        var authentication = context.getAuthenticationSession();
        var user = context.getUser();
        if (!context.getExecution().isRequired() || user == null || !user.isEnabled()
                || !ScopedPasswordUpdate.matches(context.getRealm(), authentication, user)) {
            context.failure(AuthenticationFlowError.INVALID_USER);
            return;
        }
        authentication.addRequiredAction(ScopedPasswordUpdate.ID);
        context.success("password");
    }
}
