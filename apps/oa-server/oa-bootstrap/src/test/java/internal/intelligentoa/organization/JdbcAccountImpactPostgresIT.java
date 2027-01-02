package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.common.OrganizationPolicyFence;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Disposable PG17 JDBC account footprint only: no command, account-state transition or identity-provider call. */
@EnabledIfEnvironmentVariable(named = "OA_PM05_NATIVE_IMPACT", matches = "disposable-pg17-only")
class JdbcAccountImpactPostgresIT {
    private static final String DATABASE = "pm05_impact_fixture", OWNER = "pm05_impact_owner";
    private static final UUID TENANT = id(1), ROOT = id(2), HOME = id(3), SISTER = id(4);
    private static final UUID HOME_CURRENT = id(5), HOME_PAST = id(6), SISTER_FUTURE = id(7);
    private static final UUID PERSON = id(21), ACCOUNT = id(22);
    private static final Actor ACTOR = new Actor(TENANT, id(20), id(29), id(30), 0, 0, id(31));

    @Test void readsExactDistinctImpactUnderV005Fence() throws Exception {
        try (var c = open()) {
            OrganizationPolicyFence.write(c, TENANT);
            var before = snapshot(c);
            assertEquals("ACTIVE", before.state());
            assertEquals(0, before.version());
            assertEquals(0, before.epoch());
            assertFixture(c);
            var classified = new AtomicInteger();
            var found = JdbcAccountImpact.read(c, ACTOR, ACCOUNT, (actual, actor, kind, resource) -> {
                assertSame(c, actual);
                assertEquals(ACTOR, actor);
                assertEquals("account", kind);
                assertEquals(ACCOUNT, resource);
                classified.incrementAndGet();
                return Level.L2;
            });
            assertEquals(1, classified.get());
            assertEquals(3, found.size());
            assertEquals(Set.of(target(HOME, HOME_CURRENT), target(HOME, HOME_PAST), target(SISTER, SISTER_FUTURE)),
                    new HashSet<>(found));
            assertEquals(before, snapshot(c));
            c.rollback();
            assertEquals(before, snapshot(c));
            c.rollback();
        }
        System.out.println("PM05_IMPACT_IT exact target_rows=5 active=4 current=2 past=1 future=1 ended=1 other_person=1 targets=3 companies=2 sister=1 duplicate_collapsed=1 classifier=1 snapshot_unchanged=1");
    }

    @Test void realFenceConflictsAndRollbackReleasesIt() throws Exception {
        try (var holder = open(); var contender = open()) {
            OrganizationPolicyFence.write(holder, TENANT);
            var before = snapshot(holder);
            assertEquals(3, JdbcAccountImpact.read(holder, ACTOR, ACCOUNT, (c, a, k, id) -> Level.L2).size());
            var conflict = assertThrows(SQLException.class, () -> OrganizationPolicyFence.write(contender, TENANT));
            assertEquals("55P03", conflict.getSQLState());
            contender.rollback();
            holder.rollback();
            bind(contender);
            OrganizationPolicyFence.write(contender, TENANT);
            assertEquals(before, snapshot(contender));
            assertEquals(3, JdbcAccountImpact.read(contender, ACTOR, ACCOUNT, (c, a, k, id) -> Level.L2).size());
            contender.rollback();
        }
        System.out.println("PM05_IMPACT_IT fence concurrent_sqlstate=55P03 rollback_reacquired=1 reread_targets=3 snapshot_unchanged=1");
    }

    private static Target target(UUID company, UUID department) {
        return new Target(TENANT, ACCOUNT, "account", company, department, PERSON, Level.L2, true, true, Set.of("state"));
    }

    private static void assertFixture(Connection c) throws SQLException {
        try (var q = c.prepareStatement("""
                select count(*) filter (where person_id = ?),
                       count(*) filter (where person_id = ? and state = 'ACTIVE' and
                                        tstzrange(valid_from, valid_to, '[)') @> transaction_timestamp()),
                       count(*) filter (where person_id = ? and state = 'ACTIVE' and valid_to < transaction_timestamp()),
                       count(*) filter (where person_id = ? and state = 'ACTIVE' and valid_from > transaction_timestamp()),
                       count(*) filter (where person_id = ? and state = 'ENDED'),
                       count(*) filter (where person_id <> ? and state = 'ACTIVE')
                from iam.appointment where tenant_id = iam.current_tenant()
                """)) {
            for (int i = 1; i <= 6; i++) q.setObject(i, PERSON);
            try (var rows = q.executeQuery()) {
                assertTrue(rows.next());
                assertEquals(List.of(5, 2, 1, 1, 1, 1), List.of(rows.getInt(1), rows.getInt(2), rows.getInt(3),
                        rows.getInt(4), rows.getInt(5), rows.getInt(6)));
                assertFalse(rows.next());
            }
        }
        try (var q = c.prepareStatement("""
                select count(*) from iam.company
                where tenant_id = iam.current_tenant() and parent_id = ? and id in (?, ?)
                """)) {
            q.setObject(1, ROOT);
            q.setObject(2, HOME);
            q.setObject(3, SISTER);
            try (var rows = q.executeQuery()) {
                assertTrue(rows.next());
                assertEquals(2, rows.getInt(1));
                assertFalse(rows.next());
            }
        }
    }

    private record Snapshot(String state, long version, long epoch, String accountXmin, boolean flip, String guardXmin) {}

    private static Snapshot snapshot(Connection c) throws SQLException {
        // A new transaction after rollback must explicitly bind the same synthetic tenant.
        bind(c);
        try (var q = c.prepareStatement("""
                select a.state, a.row_version, a.authz_epoch, a.xmin::text, g.write_flip, g.xmin::text
                from iam.account a join iam.org_write_guard g on g.tenant_id = a.tenant_id
                where a.tenant_id = iam.current_tenant() and a.id = ? and a.person_id = ?
                """)) {
            q.setObject(1, ACCOUNT);
            q.setObject(2, PERSON);
            try (var rows = q.executeQuery()) {
                assertTrue(rows.next());
                var snapshot = new Snapshot(rows.getString(1), rows.getLong(2), rows.getLong(3),
                        rows.getString(4), rows.getBoolean(5), rows.getString(6));
                assertFalse(rows.next());
                return snapshot;
            }
        }
    }

    private static void bind(Connection c) throws SQLException {
        try (var q = c.prepareStatement("select set_config('oa.tenant_id', ?, true)")) {
            q.setString(1, TENANT.toString());
            q.execute();
        }
    }

    private static Connection open() throws Exception {
        var dir = Path.of(System.getenv("OA_PM05_IMPACT_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm05-i-tmp-"));
        var port = Integer.parseInt(Files.readString(dir.resolve("port")).strip());
        assertTrue(port > 1024 && port != 5432 && port <= 65535);
        var pg = new PGSimpleDataSource();
        pg.setServerNames(new String[]{"127.0.0.1"});
        pg.setPortNumbers(new int[]{port});
        pg.setDatabaseName(DATABASE);
        pg.setUser(OWNER);
        pg.setPassword(Files.readString(dir.resolve(OWNER + ".secret")).strip());
        pg.setSslMode("verify-full");
        pg.setSslRootCert(dir.resolve("server.crt").toString());
        pg.setConnectTimeout(4);
        pg.setSocketTimeout(12);
        var c = pg.getConnection();
        boolean ready = false;
        try {
            // PostgreSQL rejects row-locking SELECT in a read-only transaction. No DML is issued by the IT.
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(false);
            bind(c);
            try (var q = c.prepareStatement("""
                    select current_database() = ? and current_user = ? and session_user = current_user
                        and iam.current_tenant() = ?::uuid and current_setting('server_version_num')::int = 170012
                        and current_setting('transaction_isolation') = 'read committed'
                        and current_setting('transaction_read_only') = 'off'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_catalog.pg_stat_ssl where pid = pg_backend_pid())
                        and exists (select from pg_catalog.pg_roles where rolname = current_user
                                    and not rolsuper and not rolbypassrls)
                    """)) {
                q.setString(1, DATABASE);
                q.setString(2, OWNER);
                q.setObject(3, TENANT);
                try (var rows = q.executeQuery()) {
                    assertTrue(rows.next());
                    assertTrue(rows.getBoolean(1));
                    assertFalse(rows.next());
                }
            }
            ready = true;
            return c;
        } finally {
            if (!ready) c.close();
        }
    }

    private static UUID id(int last) { return UUID.fromString("3a052000-0000-4000-8000-0000000000%02d".formatted(last)); }
}
