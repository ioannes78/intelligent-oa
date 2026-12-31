package internal.intelligentoa.audit;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/** Internal PM-55 denial event candidate. It is not a persisted stream or an audit.read projection. */
record AuditAccessDenial(UUID tenant, UUID person, UUID appointment, AttemptedAction action, UUID trace) {
    enum AttemptedAction {
        READ("audit.read"), EXPORT("audit.export");

        private final String code;
        AttemptedAction(String code) { this.code = code; }
        String code() { return code; }
    }

    String outcome() { return "DENY"; }
    String reasonCode() { return "ACCESS_DENIED"; }

    interface Writer {
        /** Exactly one append using server UTC time in the separate tenant transaction. No business writes. */
        int append(Connection transaction, AuditAccessDenial event) throws SQLException;
    }

    @FunctionalInterface
    interface Health {
        /** Report only a fixed operational signal; never accept the event, identifiers or exception. */
        void appendUnconfirmed();
    }
}
