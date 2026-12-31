package internal.intelligentoa.identity;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;

import internal.intelligentoa.common.ApiProtocol.Failure;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/** Maps a verified human OIDC identity to current OA facts. Provider roles are deliberately not read. */
public final class IdentityDirectory {
    private static final int MAX_APPOINTMENTS = 100;
    // Single statement: account, tenant, appointment and organizational states share one snapshot.
    private static final String FIND = """
            WITH request_time AS (SELECT statement_timestamp() AS now)
            SELECT a.id AS account_id, p.id AS person_id,
                   a.authz_epoch AS account_epoch, t.authz_epoch AS tenant_epoch,
                   x.id AS appointment_id, x.company_id, x.department_id, x.position_id, x.primary_flag,
                   x.company_name, x.department_name, x.position_name
            FROM iam.account a
            JOIN iam.tenant t ON t.id = a.tenant_id
            JOIN iam.person p ON (p.tenant_id, p.id) = (a.tenant_id, a.person_id)
            CROSS JOIN request_time rt
            LEFT JOIN LATERAL (
                SELECT ap.id, ap.company_id, ap.department_id, ap.position_id, ap.primary_flag,
                       c.name AS company_name, d.name AS department_name, pos.name AS position_name
                FROM iam.appointment ap
                JOIN iam.company c ON (c.tenant_id, c.id) = (ap.tenant_id, ap.company_id)
                JOIN iam.department d ON (d.tenant_id, d.company_id, d.id) = (ap.tenant_id, ap.company_id, ap.department_id)
                JOIN iam.position pos ON (pos.tenant_id, pos.company_id, pos.id) = (ap.tenant_id, ap.company_id, ap.position_id)
                WHERE (ap.tenant_id, ap.person_id) = (a.tenant_id, a.person_id)
                  AND ap.state = 'ACTIVE' AND c.state = 'ACTIVE' AND d.state = 'ACTIVE' AND pos.state = 'ACTIVE'
                  AND ap.valid_from <= rt.now AND (ap.valid_to IS NULL OR rt.now < ap.valid_to)
                ORDER BY ap.primary_flag DESC, ap.id
                LIMIT ?
            ) x ON true
            WHERE a.tenant_id = ? AND a.issuer = ? AND a.subject = ?
              AND t.state = 'ACTIVE' AND a.state = 'ACTIVE' AND p.state = 'ACTIVE'
              AND t.effective_from <= rt.now AND (t.effective_to IS NULL OR rt.now < t.effective_to)
            ORDER BY x.primary_flag DESC, x.id
            """;

    private final Map<String, UUID> tenantByIssuer;

    /** Explicit allowlist; each trusted human issuer maps to one tenant, never by a browser claim. */
    public IdentityDirectory(Map<String, UUID> tenantByIssuer) {
        this.tenantByIssuer = Map.copyOf(tenantByIssuer);
        if (this.tenantByIssuer.isEmpty()) {
            throw new IllegalArgumentException("At least one trusted human issuer must be configured");
        }
    }

    public UUID tenantFor(VerifiedHuman identity) {
        UUID tenant = tenantByIssuer.get(identity.issuer());
        if (tenant == null) {
            throw new Failure(ACCESS_DENIED);
        }
        return tenant;
    }

    /** Connection must already belong to a tenant-scoped OA transaction. */
    public Profile resolve(Connection connection, VerifiedHuman identity) throws SQLException {
        UUID tenant = tenantFor(identity);
        try (var statement = connection.prepareStatement(FIND)) {
            statement.setInt(1, MAX_APPOINTMENTS + 1);
            statement.setObject(2, tenant);
            statement.setString(3, identity.issuer());
            statement.setString(4, identity.subject());
            try (var rows = statement.executeQuery()) {
                if (!rows.next()) {
                    throw new Failure(ACCESS_DENIED);
                }
                UUID account = rows.getObject("account_id", UUID.class);
                UUID person = rows.getObject("person_id", UUID.class);
                long accountEpoch = rows.getLong("account_epoch");
                long tenantEpoch = rows.getLong("tenant_epoch");
                List<Appointment> appointments = new ArrayList<>();
                do {
                    UUID id = rows.getObject("appointment_id", UUID.class);
                    if (id != null) {
                        if (appointments.size() == MAX_APPOINTMENTS) {
                            // Do not return a misleading or unbounded partial appointment set.
                            throw new Failure(POLICY_CONFLICT);
                        }
                        appointments.add(new Appointment(id,
                                rows.getObject("company_id", UUID.class), rows.getString("company_name"),
                                rows.getObject("department_id", UUID.class), rows.getString("department_name"),
                                rows.getObject("position_id", UUID.class), rows.getString("position_name"),
                                rows.getBoolean("primary_flag")));
                    }
                } while (rows.next());
                return new Profile(tenant, account, person, accountEpoch, tenantEpoch, appointments);
            }
        }
    }

    /** Internal adapter input only; never populate from request JSON, an unsigned claim, or a service token. */
    public record VerifiedHuman(String issuer, String subject) {
        public VerifiedHuman {
            Objects.requireNonNull(issuer);
            Objects.requireNonNull(subject);
            if (issuer.isBlank() || subject.isBlank() || issuer.length() > 255 || subject.length() > 255) {
                throw new Failure(ACCESS_DENIED);
            }
        }
    }

    /** Internal profile includes epoch and actor keys; use a separate allowlisted wire projection. */
    public record Profile(UUID tenantId, UUID accountId, UUID personId, long accountEpoch, long tenantEpoch,
                          List<Appointment> appointments) {
        public Profile {
            appointments = List.copyOf(appointments);
        }
    }

    public record Appointment(UUID appointmentId, UUID companyId, String companyName,
                              UUID departmentId, String departmentName, UUID positionId, String positionName,
                              boolean primary) {}
}
