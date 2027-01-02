package internal.intelligentoa.audit;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.audit.AuditAccess.*;
import internal.intelligentoa.bootstrap.pm01.Pm55AuthorizedAuditRead;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.UUID;
import javax.sql.DataSource;

/** Synthetic policy and selected-session ports; V012 SQL and the transaction are not mocked. */
public final class Pm55PostgresQueryFixture implements AuditHumanSessions<AuthenticatedSession>, Authority, Exports {
    public static final UUID TENANT = UUID.fromString("3a120000-0000-4000-8000-000000000001");
    public static final UUID FOREIGN_TENANT = UUID.fromString("3a120000-0000-4000-8000-000000000002");
    public static final UUID COMPANY = UUID.fromString("3a120000-abcd-4000-8000-000000000003");
    public static final UUID SISTER_COMPANY = UUID.fromString("3a120000-abcd-4000-8000-000000000004");
    public static final UUID HISTORY_TENANT = UUID.fromString("3a110000-0000-4000-8000-000000000001");
    public static final UUID HISTORY_COMPANY = UUID.fromString("3a110000-0000-4000-8000-000000000003");
    private final AuditAccess<AuthenticatedSession> access;
    private UUID company = COMPANY;
    private long version = 1;
    private int projections;
    private int decisions;
    private int denials;

    public Pm55PostgresQueryFixture(DataSource reader) {
        var realRows = new JdbcAuditGrantRows();
        var transactions = new TenantTransactions(reader);
        access = new AuditAccess<>(transactions, this, this, (c, target, after, limit) -> {
            projections++;
            return realRows.read(c, target, after, limit);
        }, new AuditPageHandles(16, Duration.ofMinutes(2), () -> 0), this,
                (c, effect, ids) -> fail("Export audit must not run"), transactions, (c, event) -> {
                    assertEquals(AuditAccessDenial.AttemptedAction.READ, event.action());
                    assertEquals(TENANT, event.tenant());
                    denials++;
                    return 1; // No persisted denial event or approved security writer in this slice.
                }, () -> fail("Synthetic denial writer was not called successfully"));
    }

    public Pm55AuthorizedAuditRead port() {
        return (human, from, to, size, cursor, ids) -> {
            var page = access.read(human, new Criteria(Scope.CURRENT_COMPANY, from, to), size, cursor, ids);
            return new Pm55AuthorizedAuditRead.Page(page.entries().stream().map(row -> new Pm55AuthorizedAuditRead.Entry(
                    row.id(), row.action(), row.outcome().name(), row.occurredAt())).toList(), page.nextCursor());
        };
    }

    public int projections() { return projections; }
    public int decisions() { return decisions; }
    public int denials() { return denials; }
    public void selectSisterCompany() { company = SISTER_COMPANY; version++; }

    @Override public UUID key(AuthenticatedSession who) { return who.key(); }

    @Override public UUID tenantFor(AuthenticatedSession who) {
        return switch (who.human().subject()) {
            case "alpha" -> TENANT;
            case "history" -> HISTORY_TENANT;
            case "foreign" -> FOREIGN_TENANT;
            default -> null;
        };
    }

    @Override public Selected readLocked(Connection c, AuthenticatedSession who, UUID tenant) throws SQLException {
        assertEquals(tenantFor(who), tenant);
        try (var q = c.prepareStatement("select iam.current_tenant(), pg_catalog.statement_timestamp()" );
             var r = q.executeQuery()) {
            assertTrue(r.next());
            assertEquals(tenant, r.getObject(1, UUID.class));
            return new Selected(tenant, who.key(), new UUID(0, 1), new UUID(0, 2), new UUID(0, 3),
                    tenant.equals(HISTORY_TENANT) ? HISTORY_COMPANY : company, version, 2, 3,
                    r.getObject(2, OffsetDateTime.class).toInstant());
        }
    }

    @Override public Grant find(Connection c, Target target, Instant at) throws SQLException {
        decisions++;
        assertEquals(Action.READ, target.action());
        assertEquals(AuditAccess.PROJECTION, target.fields());
        try (var q = c.prepareStatement("""
                select version, allow_read, explicit_deny from pm55_fixture.exact_read
                 where tenant_id = iam.current_tenant() and company_id = ?
                """)) {
            q.setObject(1, target.context().company());
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                var grant = new Grant(target, "R19", r.getObject(1, UUID.class), r.getBoolean(2), r.getBoolean(3),
                        Instant.parse("2000-01-01T00:00:00Z"), Instant.parse("2100-01-01T00:00:00Z"), null);
                assertFalse(r.next());
                return grant;
            }
        }
    }

    @Override public Approval approval(Connection c, UUID ref, Target target, Instant at) { return fail("Export approval"); }
    @Override public JobVisibility visibility(Connection c, Target target, UUID id, Instant at) { return fail("Export visibility"); }
    @Override public Receipt lockAndFind(Connection c, Current current, String key) { return fail("Export replay"); }
    @Override public int insertQueuedJobAndReceipt(Connection c, Current current, String key, Receipt receipt) { return fail("Export enqueue"); }
}
