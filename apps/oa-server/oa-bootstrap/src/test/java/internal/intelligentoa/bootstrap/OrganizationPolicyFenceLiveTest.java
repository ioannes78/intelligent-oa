package internal.intelligentoa.bootstrap;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.OrganizationPolicyFence;
import internal.intelligentoa.common.SelectedSessionLock;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.organization.JdbcOrganizationCommandStore;
import internal.intelligentoa.organization.JdbcOrganizationFacts;
import internal.intelligentoa.organization.JdbcSelectedOrganizationSession;
import internal.intelligentoa.organization.OrganizationCommands;
import internal.intelligentoa.organization.OrganizationCommands.*;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Opt-in only. Uses an already running disposable loopback server; never provisions roles, schemas or services. */
@EnabledIfEnvironmentVariable(named = "OA_STAGE03A_RUN_FENCE_FIXTURE", matches = "disposable-loopback")
class OrganizationPolicyFenceLiveTest {
    private static final String NAME = "oa_stage03a_fence_fixture";
    private static final String OWNER = "oa_fence_owner";
    private static final String LOCK_UNAVAILABLE = "55P03";

    @Test void twoBackendsEnforceTheTenantFenceAndReleaseOnCommitOrRollback() throws SQLException {
        var ds = dataSource();
        var tenant = UUID.randomUUID();
        var other = UUID.randomUUID();
        try (var a = ds.getConnection(); var b = ds.getConnection()) {
            verifyOwner(a); verifyOwner(b);
            assertNotEquals(pid(a), pid(b), "fixture needs two independent database sessions");
            seed(a, tenant);
            try {
                seed(a, other);
                try {
                    begin(a, tenant);
                    OrganizationPolicyFence.read(a, tenant);
                    begin(b, tenant);
                    OrganizationPolicyFence.read(b, tenant); // Share/share is compatible.
                    end(b, false);
                    begin(b, tenant);
                    assertSqlState(LOCK_UNAVAILABLE, () -> OrganizationPolicyFence.write(b, tenant));
                    end(b, false);
                    begin(b, tenant);
                    assertSqlState(LOCK_UNAVAILABLE, () -> insertCompany(b, tenant)); // Real V005 trigger.
                    end(b, false);
                    begin(b, other);
                    OrganizationPolicyFence.write(b, other); // The other bound tenant can write its own fence.
                    assertInvisible(b, tenant); // But it cannot lock or read the first tenant's row.
                    end(b, false);
                    end(a, true);

                    begin(b, tenant);
                    OrganizationPolicyFence.write(b, tenant); // Commit released the shared lock.
                    begin(a, tenant);
                    assertSqlState(LOCK_UNAVAILABLE, () -> OrganizationPolicyFence.read(a, tenant));
                    end(a, false);
                    end(b, false);
                    begin(a, tenant);
                    OrganizationPolicyFence.read(a, tenant); // Rollback released the writer lock.
                    assertNoBusinessEffects(a, tenant);
                    end(a, false);
                    begin(b, tenant);
                    OrganizationPolicyFence.write(b, tenant);
                    insertCompany(b, tenant); // Positive control: the synthetic mutation can pass V005 when uncontended.
                    end(b, false);
                    begin(a, tenant);
                    assertNoBusinessEffects(a, tenant); // Rollback restored both the guard and business row.
                    end(a, false);

                    begin(b, null);
                    assertInvisible(b, tenant);
                    end(b, false);
                } finally {
                    cleanPair(a, b, other);
                }
            } finally {
                cleanPair(a, b, tenant);
            }
        }
    }

    @Test void busySelectedSessionAbortsOrganizationCommandWithoutCallingAuthorityOrAudit() throws SQLException {
        var ds = dataSource();
        var tenant = UUID.randomUUID();
        var actor = new Actor(tenant, UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), 0, 0, UUID.randomUUID());
        try (var holder = ds.getConnection()) {
            verifyOwner(holder);
            int holdingPid = pid(holder);
            seed(holder, tenant);
            try {
                begin(holder, tenant);
                assertTrue(SelectedSessionLock.tryAcquire(holder, tenant, actor.sessionId()));
                var calls = new JdbcSelectedOrganizationSession();
                var commands = new OrganizationCommands(new TenantTransactions(ds, c -> {
                    timeouts(c);
                    assertNotEquals(holdingPid, pid(c), "command must use the second backend");
                }),
                        new JdbcOrganizationCommandStore(new JdbcOrganizationFacts()), (c, a) -> {
                            var busy = assertThrows(SQLException.class, () -> calls.current(c, a));
                            assertEquals(LOCK_UNAVAILABLE, busy.getSQLState());
                            throw busy;
                        }, (c, a, command, replay) -> fail("must stop before policy or receipt access"), new Audit() {
                            @Override public void success(Connection c, Actor a, Action action, Effect effect, long rev, RequestIds ids) {
                                fail("must not append success audit");
                            }
                            @Override public void denial(Connection c, Actor a, Action action, ErrorCode error, long rev, RequestIds ids) {
                                fail("no policy decision was made");
                            }
                        });
                assertEquals(ErrorCode.DEPENDENCY_UNAVAILABLE, assertThrows(Failure.class, () -> commands.execute(actor,
                        new CreatePerson("SYN-FENCE", "Synthetic Fence"), "synthetic-fence", new RequestIds("fixture-request", "fixture-trace"))).code());
                try (var probe = ds.getConnection()) {
                    verifyOwner(probe);
                    assertNotEquals(holdingPid, pid(probe));
                    begin(probe, tenant);
                    OrganizationPolicyFence.write(probe, tenant); // Failed command rolled back its own fence.
                    assertNoBusinessEffects(probe, tenant);
                    end(probe, false);
                    end(holder, false);
                    begin(probe, tenant);
                    assertTrue(SelectedSessionLock.tryAcquire(probe, tenant, actor.sessionId()));
                    end(probe, true);
                }
            } finally {
                end(holder, false);
                clean(holder, tenant);
            }
        }
    }

    private static PGSimpleDataSource dataSource() {
        String port = System.getenv("OA_STAGE03A_FENCE_PORT");
        String password = System.getenv("OA_STAGE03A_FENCE_PASSWORD");
        assertTrue(port != null && port.matches("[1-9][0-9]{3,4}"), "explicit disposable server port required");
        int number = Integer.parseInt(port);
        assertTrue(number >= 1024 && number <= 65535 && number != 5432, "use a dedicated non-default port");
        assertTrue(password != null && !password.isBlank(), "disposable fixture owner credential required");
        var ds = new PGSimpleDataSource();
        ds.setServerNames(new String[]{"127.0.0.1"});
        ds.setPortNumbers(new int[]{number});
        ds.setDatabaseName(NAME);
        ds.setUser(OWNER);
        ds.setPassword(password);
        ds.setConnectTimeout(3);
        ds.setSocketTimeout(5);
        return ds;
    }

    private static void verifyOwner(Connection c) throws SQLException {
        try (var q = c.prepareStatement("""
                select current_database() = ? and current_user::text = ? and current_user = session_user
                    and inet_server_addr() = '127.0.0.1'::inet
                    and not exists (select from pg_roles r where pg_has_role(r.oid, 'MEMBER') and (r.rolsuper or r.rolbypassrls))
                    and not pg_has_role('oa_runtime', current_user, 'MEMBER')
                    and (select count(*) = 6 from pg_class cl where cl.oid in (
                        'iam.tenant'::regclass, 'iam.org_write_guard'::regclass, 'iam.company'::regclass,
                        'iam.person'::regclass, 'ops.org_command_receipt'::regclass, 'ops.audit_record'::regclass)
                        and cl.relowner = current_user::regrole and cl.relrowsecurity and cl.relforcerowsecurity)
                    and not has_any_column_privilege('oa_runtime', 'iam.org_write_guard', 'SELECT, INSERT, UPDATE, REFERENCES')
                    and not has_table_privilege('oa_runtime', 'iam.org_write_guard', 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
                    and nullif(current_setting('oa.tenant_id', true), '') is null
                """)) {
            q.setString(1, NAME); q.setString(2, OWNER);
            try (var r = q.executeQuery()) {
                assertTrue(r.next() && r.getBoolean(1) && !r.wasNull() && !r.next(), "fixture owner, schema or ACL not confirmed");
            }
        }
    }

    private static void seed(Connection c, UUID tenant) throws SQLException {
        begin(c, tenant);
        try (var q = c.prepareStatement("""
                insert into iam.tenant (id, code, name, state, effective_from)
                values (?, ?, 'Synthetic policy fence', 'ACTIVE', pg_catalog.clock_timestamp())
                """)) {
            q.setObject(1, tenant); q.setString(2, "SYN-FENCE-" + tenant);
            assertEquals(1, q.executeUpdate());
            end(c, true);
        } catch (SQLException | RuntimeException | Error failure) {
            try { end(c, false); } catch (SQLException rollback) { failure.addSuppressed(rollback); }
            throw failure;
        }
    }

    private static void insertCompany(Connection c, UUID tenant) throws SQLException {
        try (var q = c.prepareStatement("""
                insert into iam.company (tenant_id, id, code, name, state, created_by, created_actor_type, updated_by, updated_actor_type)
                values (?, ?, 'SYN-FENCE', 'Synthetic policy fence', 'ACTIVE', ?, 'FIXTURE', ?, 'FIXTURE')
                """)) {
            q.setObject(1, tenant); q.setObject(2, UUID.randomUUID()); q.setObject(3, tenant); q.setObject(4, tenant);
            q.executeUpdate();
        }
    }

    private static void assertNoBusinessEffects(Connection c, UUID tenant) throws SQLException {
        try (var q = c.prepareStatement("""
                select not g.write_flip and not exists (select from iam.company where tenant_id = g.tenant_id)
                    and not exists (select from iam.person where tenant_id = g.tenant_id)
                    and not exists (select from ops.org_command_receipt where tenant_id = g.tenant_id)
                    and not exists (select from ops.audit_record where tenant_id = g.tenant_id)
                from iam.org_write_guard g where g.tenant_id = ?
                """)) {
            q.setObject(1, tenant);
            try (var r = q.executeQuery()) { assertTrue(r.next() && r.getBoolean(1) && !r.wasNull() && !r.next()); }
        }
    }

    private static void assertInvisible(Connection c, UUID tenant) throws SQLException {
        try (var q = c.prepareStatement("select tenant_id from iam.org_write_guard where tenant_id = ? for share nowait")) {
            q.setObject(1, tenant);
            try (var r = q.executeQuery()) { assertFalse(r.next(), "FORCE RLS must hide the row even without the application predicate"); }
        }
        var missing = assertThrows(SQLException.class, () -> OrganizationPolicyFence.read(c, tenant));
        assertNull(missing.getSQLState(), "must be zero visible rows, not lock contention");
    }

    private static int pid(Connection c) throws SQLException {
        try (var q = c.prepareStatement("select pg_catalog.pg_backend_pid()"); var r = q.executeQuery()) {
            assertTrue(r.next()); return r.getInt(1);
        }
    }

    private static void begin(Connection c, UUID tenant) throws SQLException {
        assertTrue(c.getAutoCommit());
        c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        c.setAutoCommit(false);
        timeouts(c);
        if (tenant != null) {
            try (var q = c.prepareStatement("select pg_catalog.set_config('oa.tenant_id', ?, true)")) {
                q.setString(1, tenant.toString()); q.execute();
            }
        }
    }

    private static void timeouts(Connection c) throws SQLException {
        try (var q = c.createStatement()) {
            q.execute("set local search_path = pg_catalog");
            q.execute("set local row_security = on");
            q.execute("set local statement_timeout = '2s'");
            q.execute("set local idle_in_transaction_session_timeout = '20s'");
        }
    }

    private static void end(Connection c, boolean commit) throws SQLException {
        if (c.getAutoCommit()) return;
        if (commit) c.commit(); else c.rollback();
        c.setAutoCommit(true);
    }

    private static void cleanPair(Connection a, Connection b, UUID tenant) throws SQLException {
        try { end(b, false); } finally { end(a, false); }
        clean(a, tenant);
    }

    private static void clean(Connection a, UUID tenant) throws SQLException {
        begin(a, tenant);
        try (PreparedStatement q = a.prepareStatement("delete from iam.tenant where id = ? and id = iam.current_tenant()")) {
            q.setObject(1, tenant);
            assertEquals(1, q.executeUpdate()); // Only the random synthetic tenant and its cascading guard.
            end(a, true);
        } finally {
            end(a, false);
        }
    }

    private static void assertSqlState(String expected, org.junit.jupiter.api.function.Executable work) {
        assertEquals(expected, assertThrows(SQLException.class, work).getSQLState());
    }
}
