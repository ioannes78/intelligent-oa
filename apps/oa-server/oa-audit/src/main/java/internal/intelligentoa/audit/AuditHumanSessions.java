package internal.intelligentoa.audit;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.UUID;

/** Read-side port for a verified human request, keeping the original authentication input intact.
 * An adapter must derive the tenant from a trusted mapping and validate exact provider identity,
 * selected appointment, epochs and database time in the bound transaction. Not a Worker port.
 */
public interface AuditHumanSessions<S> {
    UUID key(S verified);
    UUID tenantFor(S verified);
    Selected readLocked(Connection tx, S verified, UUID boundTenant) throws SQLException;

    /** Database facts, not a credential; no approval, issuer/subject or worker permission is persisted here. */
    record Selected(UUID tenant, UUID session, UUID account, UUID person, UUID appointment, UUID company,
                    long contextVersion, long accountEpoch, long tenantEpoch, Instant at) {}
}
