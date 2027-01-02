package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.common.OrganizationPolicyFence;
import internal.intelligentoa.organization.AppointmentLifecycle.CreateRequest;
import internal.intelligentoa.organization.JdbcOrganizationPolicyTargets.AppointmentCreationScope;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Action;
import internal.intelligentoa.organization.OrganizationCommandAuthority.AppointmentPlacement;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Command;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Target;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Owner-side resolver evidence only. The actor, approval and classifications are synthetic, not a verified session or policy store. */
@EnabledIfEnvironmentVariable(named = "OA_PM05_NATIVE_TARGETS", matches = "disposable-pg17-only")
class JdbcAppointmentCreationTargetsPostgresIT {
    private static final String DATABASE = "pm05_targets_fixture", OWNER = "pm05_targets_owner";
    private static final UUID TENANT = id(1), ROOT = id(2), HOME = id(3), SISTER = id(4);
    private static final UUID HOME_DEPT = id(5), SISTER_DEPT = id(6), HOME_POS = id(7), SISTER_POS = id(8);
    private static final UUID PERSON = id(9), OTHER_TENANT = id(10), SCOPE = id(11);
    private static final Actor ACTOR = new Actor(TENANT, id(12), id(13), id(14), 0, 0, id(15));
    private static final long REVISION = 42;

    @Test void resolvesExactAnchorsButRejectsMixedCompanyAndWrongBoundTenant() throws Exception {
        try (var c = open(TENANT); var other = open(OTHER_TENANT)) {
            OrganizationPolicyFence.write(c, TENANT);
            var now = clock(c);
            assertSisters(c);
            var home = request(HOME, HOME_DEPT, HOME_POS, now);
            var sister = request(SISTER, SISTER_DEPT, SISTER_POS, now);
            assertResolved(c, home, now);
            assertResolved(c, sister, now);
            for (var mixed : List.of(request(HOME, HOME_DEPT, SISTER_POS, now), request(HOME, SISTER_DEPT, HOME_POS, now))) {
                assertNull(resolve(c, mixed, now, unexpectedCalls()));
            }
            OrganizationPolicyFence.write(other, OTHER_TENANT);
            assertNull(resolve(other, home, clock(other), unexpectedCalls()));
            c.rollback();
            other.rollback();
        }
        assertNoAppointments();
        System.out.println("PM05_TARGETS_IT anchors exact=4 valid_companies=2 rejected_sister_position=1 rejected_sister_department=1 rejected_wrong_bound_tenant=1 appointment_rows=0");
    }

    @Test void rejectsExpiredOrMismatchedApprovalWithoutClassifyingAnchors() throws Exception {
        try (var c = open(TENANT)) {
            OrganizationPolicyFence.write(c, TENANT);
            var now = clock(c);
            var home = request(HOME, HOME_DEPT, HOME_POS, now);
            assertResolved(c, home, now);
            var mismatchedRequest = new CreateRequest(PERSON, HOME, HOME_DEPT, HOME_POS, false, home.validFrom(), home.validTo());
            var wrongActor = new Actor(TENANT, id(16), ACTOR.person(), ACTOR.appointment(), 0, 0, id(17));
            for (UnaryOperator<AppointmentCreationScope> alter : List.<UnaryOperator<AppointmentCreationScope>>of(
                    s -> new AppointmentCreationScope(s.actor(), s.id(), s.request(), s.policyRevision(), s.level(), true, now.minusSeconds(1), now),
                    s -> new AppointmentCreationScope(s.actor(), s.id(), mismatchedRequest, s.policyRevision(), s.level(), true, s.from(), s.until()),
                    s -> new AppointmentCreationScope(s.actor(), s.id(), s.request(), REVISION - 1, s.level(), true, s.from(), s.until()),
                    s -> new AppointmentCreationScope(wrongActor, s.id(), s.request(), s.policyRevision(), s.level(), true, s.from(), s.until()))) {
                var calls = new ArrayList<String>();
                var targets = new JdbcAppointmentCreationTargets((actual, actor, kind, resource) -> fail("invalid approval must not classify"),
                        (actual, actor, proposed, revision, timestamp) -> {
                            checkApprovalInput(c, home, now, actual, actor, proposed, revision, timestamp);
                            calls.add("approval");
                            return alter.apply(approval(proposed, timestamp));
                        });
                assertNull(resolve(c, home, now, targets));
                assertEquals(List.of("approval"), calls);
            }
            c.rollback();
        }
        assertNoAppointments();
        System.out.println("PM05_TARGETS_IT approval rejected_at_expiry=1 rejected_primary_flag=1 rejected_revision=1 rejected_actor=1 denial_classifications=0 appointment_rows=0");
    }

    @Test void holdsBusinessFenceAndThreeReferenceLocksUntilRollback() throws Exception {
        try (var holder = open(TENANT); var probe = open(TENANT)) {
            OrganizationPolicyFence.write(holder, TENANT);
            var now = clock(holder);
            assertResolved(holder, request(HOME, HOME_DEPT, HOME_POS, now), now);
            assertLockConflict(() -> OrganizationPolicyFence.write(probe, TENANT));
            reset(probe);
            for (var ref : List.of(new Ref("tenant", TENANT), new Ref("person", PERSON), new Ref("position", HOME_POS))) {
                assertLockConflict(() -> lock(probe, ref));
                reset(probe);
            }
            holder.rollback();
            bind(holder, TENANT);
            OrganizationPolicyFence.write(probe, TENANT);
            for (var ref : List.of(new Ref("tenant", TENANT), new Ref("person", PERSON), new Ref("position", HOME_POS))) {
                lock(probe, ref);
            }
            probe.rollback();
            bind(probe, TENANT);
            // Raw row-lock fixture, without taking the fence: isolate the resolver's own NOWAIT from fence contention.
            lock(probe, new Ref("position", HOME_POS));
            OrganizationPolicyFence.write(holder, TENANT);
            var blockedAt = clock(holder);
            var blocked = request(HOME, HOME_DEPT, HOME_POS, blockedAt);
            assertLockConflict(() -> resolve(holder, blocked, blockedAt, unexpectedCalls()));
            holder.rollback();
            probe.rollback();
            bind(holder, TENANT);
            OrganizationPolicyFence.write(holder, TENANT);
            var retry = clock(holder);
            assertResolved(holder, request(HOME, HOME_DEPT, HOME_POS, retry), retry);
            holder.rollback();
        }
        assertNoAppointments();
        System.out.println("PM05_TARGETS_IT locks fence=55P03 tenant=55P03 person=55P03 position=55P03 resolver_nowait=55P03 rollback_reacquired=1 appointment_rows=0");
    }

    private static void assertResolved(Connection c, CreateRequest proposed, Instant now) throws SQLException {
        var calls = new ArrayList<String>();
        var targets = new JdbcAppointmentCreationTargets((actual, actor, kind, resource) -> {
            assertSame(c, actual);
            assertEquals(ACTOR, actor);
            calls.add(kind + ":" + resource);
            return switch (kind) {
                case "person" -> Level.L1;
                case "company" -> Level.L2;
                case "department" -> Level.L3;
                case "position" -> Level.L4;
                default -> fail("unexpected classification");
            };
        }, (actual, actor, request, revision, timestamp) -> {
            checkApprovalInput(c, proposed, now, actual, actor, request, revision, timestamp);
            calls.add("approval");
            return approval(request, timestamp);
        });
        var result = resolve(c, proposed, now, targets);
        assertEquals(new Command(Action.APPOINTMENT_CREATE, "PM-05",
                target(proposed, SCOPE, "appointment", PERSON, Level.L2,
                        Set.of("person", "company", "department", "position", "primary", "validFrom", "validTo")),
                new AppointmentPlacement(proposed,
                        target(proposed, PERSON, "person", PERSON, Level.L1, Set.of("person")),
                        target(proposed, proposed.companyId(), "company", null, Level.L2, Set.of("company")),
                        target(proposed, proposed.departmentId(), "department", null, Level.L3, Set.of("department")),
                        target(proposed, proposed.positionId(), "position", null, Level.L4, Set.of("position")))), result);
        assertEquals(List.of("approval", "person:" + PERSON, "company:" + proposed.companyId(),
                "department:" + proposed.departmentId(), "position:" + proposed.positionId()), calls);
    }

    private static Target target(CreateRequest r, UUID object, String kind, UUID owner, Level level, Set<String> fields) {
        return new Target(TENANT, object, kind, r.companyId(), r.departmentId(), owner, level, true, owner != null, fields);
    }

    private static JdbcAppointmentCreationTargets unexpectedCalls() {
        return new JdbcAppointmentCreationTargets((c, actor, kind, id) -> fail("cannot classify without verified anchors"),
                (c, actor, request, revision, now) -> fail("cannot read approval without verified anchors"));
    }

    private static void checkApprovalInput(Connection expectedConnection, CreateRequest expected, Instant now, Connection actual,
                                           Actor actor, CreateRequest request, long revision, Instant timestamp) {
        assertSame(expectedConnection, actual);
        assertEquals(ACTOR, actor);
        assertEquals(expected, request);
        assertEquals(REVISION, revision);
        assertEquals(now, timestamp);
    }

    private static AppointmentCreationScope approval(CreateRequest request, Instant now) {
        return new AppointmentCreationScope(ACTOR, SCOPE, request, REVISION, Level.L2, true, now, now.plusSeconds(1));
    }

    private static Command resolve(Connection c, CreateRequest request, Instant now, JdbcAppointmentCreationTargets targets)
            throws SQLException {
        return targets.resolve(c, ACTOR, request, REVISION, now);
    }

    private static CreateRequest request(UUID company, UUID department, UUID position, Instant now) {
        return new CreateRequest(PERSON, company, department, position, true, now.plusSeconds(60), now.plusSeconds(120));
    }

    private static void assertSisters(Connection c) throws SQLException {
        try (var q = c.prepareStatement("select count(*) from iam.company where tenant_id = iam.current_tenant() and parent_id = ? and id in (?, ?)")) {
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

    private static void assertNoAppointments() throws Exception {
        for (var tenant : List.of(TENANT, OTHER_TENANT)) {
            try (var c = open(tenant); var q = c.prepareStatement("select count(*) from iam.appointment"); var rows = q.executeQuery()) {
                assertTrue(rows.next());
                assertEquals(0, rows.getLong(1));
                assertFalse(rows.next());
                c.rollback();
            }
        }
    }

    private record Ref(String table, UUID id) {}

    private static void lock(Connection c, Ref ref) throws SQLException {
        var statement = switch (ref.table()) {
            case "tenant" -> "select id from iam.tenant where id = ? and id = iam.current_tenant() for no key update nowait";
            case "person" -> "select id from iam.person where id = ? and tenant_id = iam.current_tenant() for no key update nowait";
            case "position" -> "select id from iam.position where id = ? and tenant_id = iam.current_tenant() for no key update nowait";
            default -> throw new IllegalArgumentException("unexpected test lock target");
        };
        try (var q = c.prepareStatement(statement)) {
            q.setObject(1, ref.id());
            try (var rows = q.executeQuery()) {
                assertTrue(rows.next());
                assertEquals(ref.id(), rows.getObject(1, UUID.class));
                assertFalse(rows.next());
            }
        }
    }

    private static void assertLockConflict(org.junit.jupiter.api.function.Executable op) {
        assertEquals("55P03", assertThrows(SQLException.class, op).getSQLState());
    }

    private static void reset(Connection c) throws SQLException {
        c.rollback();
        bind(c, TENANT);
    }

    private static Instant clock(Connection c) throws SQLException {
        try (var q = c.prepareStatement("select transaction_timestamp()"); var rows = q.executeQuery()) {
            assertTrue(rows.next());
            var now = rows.getObject(1, OffsetDateTime.class).toInstant();
            assertFalse(rows.next());
            return now;
        }
    }

    private static void bind(Connection c, UUID tenant) throws SQLException {
        try (var q = c.prepareStatement("select set_config('oa.tenant_id', ?, true)")) {
            q.setString(1, tenant.toString());
            q.execute();
        }
    }

    private static Connection open(UUID tenant) throws Exception {
        var dir = Path.of(System.getenv("OA_PM05_TARGETS_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm05-tgt-tmp-"));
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
            // PostgreSQL rejects row-locking SELECT in read-only transactions; the IT issues no DML.
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(false);
            bind(c, tenant);
            try (var q = c.prepareStatement("""
                    select current_database() = ? and current_user = ? and session_user = current_user
                        and iam.current_tenant() = ?::uuid and current_setting('server_version_num')::int = 170012
                        and current_setting('transaction_isolation') = 'read committed'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_catalog.pg_stat_ssl where pid = pg_backend_pid())
                        and exists (select from pg_catalog.pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                    """)) {
                q.setString(1, DATABASE);
                q.setString(2, OWNER);
                q.setObject(3, tenant);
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

    private static UUID id(int n) { return UUID.fromString("3a053000-0000-4000-8000-0000000000%02d".formatted(n)); }
}
