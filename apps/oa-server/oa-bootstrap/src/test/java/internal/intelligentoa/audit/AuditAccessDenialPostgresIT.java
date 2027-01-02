package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** No production denial store: a connection-private PG temp table measures transaction outcomes only. */
@EnabledIfEnvironmentVariable(named = "OA_PM55_NATIVE_DENIAL", matches = "disposable-pg17-only")
class AuditAccessDenialPostgresIT {
    private static final UUID TENANT = id(1), COMPANY = id(2), PERSON = id(5), ACCOUNT = id(6), APPOINTMENT = id(7),
            SESSION = id(10), OTHER_TENANT = id(71);
    private static final Instant AT = Instant.parse("2026-01-01T13:00:00Z");
    private static final Criteria CRITERIA = new Criteria(Scope.CURRENT_COMPANY, AT.minusSeconds(600), AT);
    private static final ApiProtocol.RequestIds IDS = new ApiProtocol.RequestIds("synthetic-request", id(23).toString());
    private static final ApiProtocol.ErrorBody SAFE_DENIAL = new ApiProtocol.ErrorBody("ACCESS_DENIED", "无权执行此操作。", false);
    private enum Probe { ONE, SQL_ERROR, ZERO, TWO }

    @Test void readDenialCommitsTheProbeAfterBusinessRollback() throws Exception { verify(false, Probe.ONE); }
    @Test void exportDenialCommitsTheProbeAfterBusinessRollback() throws Exception { verify(true, Probe.ONE); }
    @Test void databaseErrorRollsBackTheProbeAndPreservesDenial() throws Exception { verify(true, Probe.SQL_ERROR); }
    @Test void zeroRowsPreservesDenial() throws Exception { verify(true, Probe.ZERO); }
    @Test void twoRowsRollBackTheProbeAndPreserveDenial() throws Exception { verify(true, Probe.TWO); }

    private static void verify(boolean export, Probe probe) throws Exception {
        var pg = dataSource();
        var business = new TenantTransactions(pg, AuditAccessDenialPostgresIT::checkConnection);
        // Retain only this test connection past its logical close to inspect its session-private temp table.
        try (var security = pg.getConnection()) {
            checkConnection(security);
            assertEquals(0, change(security, "create temp table denial_tx_probe (marker integer primary key)"));
            var state = new Scenario(business, security, probe);
            var access = new AuditAccess<>(business, state, state,
                    (c, target, after, limit) -> fail("Denied request cannot reach projection"),
                    new AuditPageHandles(1, Duration.ofMinutes(1), System::nanoTime), new Exports() {
                        @Override public Receipt lockAndFind(Connection c, Current who, String key) {
                            return fail("Denied export cannot examine a receipt");
                        }
                        @Override public int insertQueuedJobAndReceipt(Connection c, Current who, String key, Receipt receipt) {
                            return fail("Denied export cannot enqueue");
                        }
                    }, (c, receipt, ids) -> fail("Denied export cannot append the success audit"),
                    new TenantTransactions(state.securitySource(), AuditAccessDenialPostgresIT::checkConnection),
                    (c, event) -> state.append(c, event, export), () -> {
                        state.health++;
                        throw new IllegalStateException("synthetic health reporter unavailable");
                    });
            var refusal = assertThrows(Failure.class, () -> {
                if (export) access.requestExport(SESSION, CRITERIA, id(24), "denial-probe", IDS);
                else access.read(SESSION, CRITERIA, 1, null, IDS);
            });
            assertEquals(ACCESS_DENIED, refusal.code());
            assertEquals(403, refusal.code().status()); // Application protocol mapping; no HTTP request.
            assertEquals(SAFE_DENIAL, IDS.reject(refusal.code()).error());
            assertNull(refusal.getCause());
            assertEquals(0, refusal.getSuppressed().length);
            assertEquals(1, state.appends);
            assertEquals(1, state.logicalCloses);
            assertEquals(1, state.businessDenials);
            var committed = probe == Probe.ONE ? 1 : 0;
            assertEquals(1 - committed, state.health);
            assertEquals(probe == Probe.SQL_ERROR ? "23505" : null, state.sqlState);
            assertNull(value(security, "select iam.current_tenant()::text"));
            assertEquals("0", value(security, "select count(*)::text from iam.tenant"));
            assertEquals(Integer.toString(committed), value(security, "select count(*)::text from pg_temp.denial_tx_probe"));
            security.rollback(); // End the post-verification transaction before physical close.
            assertEquals("9/0/0/0", business.run(TENANT, AuditAccessDenialPostgresIT::businessState));
            assertEquals("0", business.run(OTHER_TENANT, c -> value(c, "select count(*)::text from iam.tenant")));
            System.out.printf("DENIAL_IT %s_%s result=ACCESS_DENIED app_status=403 distinct_backends=true "
                            + "business_closed_before_append=true rollback_marker=9 tenant_reset=true business_rows=0/0/0 "
                            + "committed_temp_rows=%d append_calls=1 health=%d sqlstate=%s%n",
                    export ? "export" : "read", probe.name().toLowerCase(java.util.Locale.ROOT), committed,
                    state.health, state.sqlState == null ? "none" : state.sqlState);
        }
    }

    private static final class Scenario implements AuditHumanSessions<UUID>, Authority {
        private final TenantTransactions business;
        private final Connection security;
        private final Probe probe;
        private Connection businessConnection;
        private String businessPid, businessXid, sqlState;
        private int businessDenials, appends, health, logicalCloses;

        Scenario(TenantTransactions business, Connection security, Probe probe) {
            this.business = business;
            this.security = security;
            this.probe = probe;
        }

        PGSimpleDataSource securitySource() {
            return new PGSimpleDataSource() {
                @Override public Connection getConnection() {
                    return (Connection) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{Connection.class},
                            (proxy, method, args) -> {
                                if (method.getName().equals("close")) {
                                    assertEquals(1, ++logicalCloses);
                                    return null;
                                }
                                try { return method.invoke(security, args); }
                                catch (InvocationTargetException e) { throw e.getCause(); }
                            });
                }
            };
        }

        @Override public UUID key(UUID verified) { return SESSION.equals(verified) ? SESSION : null; }
        @Override public UUID tenantFor(UUID verified) { return SESSION.equals(verified) ? TENANT : null; }
        @Override public Selected readLocked(Connection c, UUID verified, UUID tenant) throws SQLException {
            assertEquals(SESSION, verified);
            assertEquals(TENANT, tenant);
            assertEquals(TENANT.toString(), value(c, "select iam.current_tenant()::text"));
            businessConnection = c;
            businessPid = value(c, "select pg_backend_pid()::text");
            return new Selected(tenant, SESSION, ACCOUNT, PERSON, APPOINTMENT, COMPANY, 3, 7, 9, AT);
        }

        @Override public Grant find(Connection c, Target target, Instant at) throws SQLException {
            assertSame(businessConnection, c);
            assertEquals(Action.READ, target.action()); // Both attempted actions are denied by the independent read grant.
            assertEquals(1, ++businessDenials);
            // Reversible synthetic marker in the existing RLS table, not a production behavior of this port.
            assertEquals(1, change(c, "update iam.tenant set authz_epoch = authz_epoch + 1 where id = iam.current_tenant()"));
            assertEquals("10/0/0/0", businessState(c));
            businessXid = value(c, "select pg_current_xact_id()::text");
            return null;
        }

        @Override public Approval approval(Connection c, UUID ref, Target target, Instant at) {
            return fail("Read denial must precede approval lookup");
        }

        @Override public JobVisibility visibility(Connection c, Target target, UUID job, Instant at) {
            return fail("Read denial must precede job visibility");
        }

        int append(Connection c, AuditAccessDenial event, boolean export) throws SQLException {
            assertEquals(1, ++appends);
            assertTrue(businessConnection.isClosed());
            assertNotEquals(businessPid, value(c, "select pg_backend_pid()::text"));
            assertEquals(TENANT.toString(), value(c, "select iam.current_tenant()::text"));
            assertEquals("9/0/0/0", businessState(c));
            assertEquals("9/0/0/0", business.run(TENANT, AuditAccessDenialPostgresIT::businessState));
            assertEquals(new AuditAccessDenial(TENANT, PERSON, APPOINTMENT,
                    export ? AuditAccessDenial.AttemptedAction.EXPORT : AuditAccessDenial.AttemptedAction.READ,
                    UUID.fromString(IDS.traceId())), event);
            assertEquals("DENY", event.outcome());
            assertEquals("ACCESS_DENIED", event.reasonCode());
            assertFalse(event.toString().contains(IDS.requestId()));
            var count = change(c, switch (probe) {
                case ONE, SQL_ERROR -> "insert into pg_temp.denial_tx_probe values (1)";
                case ZERO -> "insert into pg_temp.denial_tx_probe select 1 where false";
                case TWO -> "insert into pg_temp.denial_tx_probe values (1), (2)";
            });
            assertEquals(Integer.toString(count), value(c, "select count(*)::text from pg_temp.denial_tx_probe"));
            assertNotEquals(businessXid, value(c, "select pg_current_xact_id()::text"));
            if (probe == Probe.SQL_ERROR) {
                try { change(c, "insert into pg_temp.denial_tx_probe values (1)"); }
                catch (SQLException e) { sqlState = e.getSQLState(); throw e; }
                fail("Expected a real PostgreSQL duplicate-key failure");
            }
            return count;
        }
    }

    private static String businessState(Connection c) throws SQLException {
        return value(c, """
                select (select authz_epoch from iam.tenant where id = iam.current_tenant())::text || '/' ||
                       (select count(*) from ops.audit_export_job)::text || '/' ||
                       (select count(*) from ops.audit_record)::text || '/' ||
                       (select count(*) from ops.audit_export_attempt)::text
                """);
    }

    private static int change(Connection c, String sql) throws SQLException {
        try (var query = c.createStatement()) { return query.executeUpdate(sql); }
    }

    private static String value(Connection c, String sql) throws SQLException {
        try (var query = c.createStatement(); var rows = query.executeQuery(sql)) {
            assertTrue(rows.next());
            var value = rows.getString(1);
            assertFalse(rows.next());
            return value;
        }
    }

    private static void checkConnection(Connection c) throws SQLException {
        assertEquals("true", value(c, """
                select (current_user = session_user and current_user = 'pm55_deny_owner'
                        and current_database() = 'pm55_deny_fixture'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_stat_ssl where pid = pg_backend_pid())
                        and current_setting('server_version_num')::integer = 170012
                        and exists (select from pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                        and not pg_has_role('oa_runtime', current_user, 'MEMBER'))::text
                """));
    }

    private static PGSimpleDataSource dataSource() throws Exception {
        var dir = Path.of(System.getenv("OA_PM55_DENIAL_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm55-d-tmp-"));
        var port = Integer.parseInt(Files.readString(dir.resolve("port")).strip());
        assertTrue(port > 1024 && port != 5432 && port <= 65535);
        var pg = new PGSimpleDataSource();
        pg.setServerNames(new String[]{"127.0.0.1"});
        pg.setPortNumbers(new int[]{port});
        pg.setDatabaseName("pm55_deny_fixture");
        pg.setUser("pm55_deny_owner");
        pg.setPassword(Files.readString(dir.resolve("pm55_deny_owner.secret")).strip());
        pg.setSslMode("verify-full");
        pg.setSslRootCert(dir.resolve("server.crt").toString());
        pg.setConnectTimeout(4);
        pg.setSocketTimeout(12);
        return pg;
    }

    private static UUID id(int n) { return UUID.fromString("3a550000-0000-4000-8000-0000000000%02d".formatted(n)); }
}
