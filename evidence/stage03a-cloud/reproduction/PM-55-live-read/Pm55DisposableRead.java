package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;

import internal.intelligentoa.bootstrap.pm01.Pm55AuthorizedAuditRead;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.JdbcAuditSessions;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;

/** Harness only. Uses the product's fenced context, audit boundary and historical projection. */
public final class Pm55DisposableRead implements Authority, Exports {
    private final AuditAccess<AuthenticatedSession> access;
    public final AtomicInteger projections = new AtomicInteger();
    public final AtomicInteger unconfirmedDenials = new AtomicInteger();

    public Pm55DisposableRead(DataSource reader, JdbcAuditSessions sessions) {
        var jdbc = new JdbcAuditGrantRows();
        var tx = new TenantTransactions(reader, c -> backend(c));
        access = new AuditAccess<>(tx, sessions, this, (c, target, after, limit) -> {
            projections.incrementAndGet();
            return jdbc.read(c, target, after, limit);
        }, new AuditPageHandles(32, Duration.ofMinutes(3), System::nanoTime), this, (c, effect, ids) -> unsupported(),
                tx, (c, event) -> 0, unconfirmedDenials::incrementAndGet); // No durable writer in this slice.
    }

    public Pm55AuthorizedAuditRead port() {
        return (human, from, to, size, cursor, ids) -> {
            var page = access.read(human, new Criteria(Scope.CURRENT_COMPANY, from, to), size, cursor, ids);
            return new Pm55AuthorizedAuditRead.Page(page.entries().stream().map(r -> new Pm55AuthorizedAuditRead.Entry(
                    r.id(), r.action(), r.outcome().name(), r.occurredAt())).toList(), page.nextCursor());
        };
    }

    public static int backend(Connection c) throws SQLException {
        try (var q = c.createStatement(); var r = q.executeQuery("""
                select pg_backend_pid(), current_user=session_user and current_user='pm55_reader',
                       inet_server_addr()='127.0.0.1'::inet and current_setting('server_version_num')='170012',
                       coalesce((select ssl from pg_stat_ssl where pid=pg_backend_pid()), false),
                       nullif(current_setting('oa.tenant_id',true),'') is null,
                       exists (select from pg_roles where rolname=current_user
                            and not (rolsuper or rolbypassrls or rolcreaterole or rolcreatedb or rolreplication)
                            and not pg_has_role(current_user,'oa_directory_owner','MEMBER')
                            and not pg_has_role(current_user,'oa_runtime','MEMBER'))
                """)) {
            if (!r.next()) throw new SQLException("Missing role attestation");
            for (int i=2; i<=6; i++) if (!r.getBoolean(i)) throw new SQLException("Role, transport or pool isolation mismatch");
            return r.getInt(1);
        }
    }

    @Override public Grant find(Connection c, Target target, Instant at) throws SQLException {
        if (target.action() != Action.READ || target.criteria().scope() != Scope.CURRENT_COMPANY
                || !target.fields().equals(PROJECTION)) return null;
        var actor = target.context();
        try (var q = c.prepareStatement("""
                select version, allowed, explicitly_denied, valid_from, valid_to
                from pm55_fixture.read_grant
                where tenant_id=iam.current_tenant() and tenant_id=? and company_id=? and account_id=? and appointment_id=?
                  and role_code='R19' and action_code='audit.read' and scope_code='CURRENT_COMPANY'
                  and field_set='S2:ID,ACTION,OUTCOME,OCCURRED_AT' and window_from<=? and window_to>=?
                """)) {
            q.setObject(1, actor.tenant()); q.setObject(2, actor.company());
            q.setObject(3, actor.account()); q.setObject(4, actor.appointment());
            q.setObject(5, target.criteria().from().atOffset(java.time.ZoneOffset.UTC));
            q.setObject(6, target.criteria().to().atOffset(java.time.ZoneOffset.UTC));
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                var grant = new Grant(target, "R19", r.getObject(1, UUID.class), r.getBoolean(2), r.getBoolean(3),
                        r.getObject(4, OffsetDateTime.class).toInstant(), r.getObject(5, OffsetDateTime.class).toInstant(), null);
                if (r.next()) throw new SQLException("Ambiguous synthetic audit authority");
                return grant;
            }
        }
    }

    @Override public Approval approval(Connection c, UUID ref, Target target, Instant at) { return unsupported(); }
    @Override public JobVisibility visibility(Connection c, Target target, UUID id, Instant at) { return unsupported(); }
    @Override public Receipt lockAndFind(Connection c, Current current, String key) { return unsupported(); }
    @Override public int insertQueuedJobAndReceipt(Connection c, Current current, String key, Receipt receipt) { return unsupported(); }
    private static <T> T unsupported() { throw new AssertionError("Export is not part of the disposable read fixture"); }
}
