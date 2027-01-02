package internal.oa.recovery;

import java.lang.reflect.Proxy;
import java.util.LinkedHashMap;
import java.util.List;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserSessionProvider;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.models.ClientModel;

public final class ScopeCheck {
    public static void main(String[] args) {
        var target = user("target");
        var other = user("other");
        var realm = stub(RealmModel.class, (method, arguments) -> switch (method) {
            case "getName" -> "pm01-recovery-mail-synthetic";
            default -> throw new AssertionError(method);
        });
        var client = stub(ClientModel.class, (method, arguments) -> switch (method) {
            case "getClientId" -> "oa-pm01-human";
            default -> throw new AssertionError(method);
        });
        var authentication = stub(AuthenticationSessionModel.class, (method, arguments) -> switch (method) {
            case "getClient" -> client;
            case "getAuthNote" -> "ACTION_TOKEN_USER".equals(arguments[0]) ? "target" : null;
            default -> throw new AssertionError(method);
        });
        check(ScopedPasswordUpdate.matches(realm, authentication, target));
        check(!ScopedPasswordUpdate.matches(realm, authentication, other));

        var online = new LinkedHashMap<String, UserSessionModel>();
        online.put("old", session("old", target));
        online.put("gone", session("gone", target));
        online.put("changed-owner", session("changed-owner", target));
        online.put("unrelated", session("unrelated", other));
        var provider = stub(UserSessionProvider.class, (method, arguments) -> switch (method) {
            case "getUserSessionsStream" -> online.values().stream().filter(session -> session.getUser() == arguments[1]);
            case "getUserSession" -> online.get(arguments[1]);
            case "removeUserSession" -> online.remove(((UserSessionModel) arguments[1]).getId());
            default -> throw new AssertionError(method);
        });
        var before = ScopedPasswordUpdate.snapshot(provider, realm, target);
        check(before.equals(List.of("old", "gone", "changed-owner")));
        online.remove("gone");
        online.put("changed-owner", session("changed-owner", other));
        online.put("replacement", session("replacement", target));

        ScopedPasswordUpdate.revoke(provider, realm, target, before);
        check(List.copyOf(online.keySet()).equals(List.of("changed-owner", "unrelated", "replacement")));
    }

    private static void check(boolean result) {
        if (!result) throw new AssertionError("unexpected synthetic recovery scope");
    }

    private static UserModel user(String id) {
        return stub(UserModel.class, (method, arguments) -> switch (method) {
            case "getId" -> id;
            case "isEnabled" -> true;
            default -> throw new AssertionError(method);
        });
    }

    private static UserSessionModel session(String id, UserModel user) {
        return stub(UserSessionModel.class, (method, arguments) -> switch (method) {
            case "getId" -> id;
            case "getUser" -> user;
            default -> throw new AssertionError(method);
        });
    }

    private interface Calls {
        Object call(String method, Object[] arguments);
    }

    private static <T> T stub(Class<T> type, Calls calls) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (proxy, method, arguments) -> calls.call(method.getName(), arguments)));
    }
}
