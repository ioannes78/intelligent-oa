package internal.intelligentoa.organization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import internal.intelligentoa.organization.OrganizationDirectory.Action;
import internal.intelligentoa.organization.OrganizationDirectory.Key;
import internal.intelligentoa.organization.OrganizationDirectory.Kind;
import internal.intelligentoa.organization.OrganizationDirectory.Row;
import internal.intelligentoa.organization.OrganizationDirectory.Slice;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Real PM-05 repository against the disposable PG17 appointment-window fixture, without an application clock. */
@EnabledIfEnvironmentVariable(named = "OA_PM05_NATIVE_WINDOW", matches = "disposable-pg17-only")
class JdbcPeopleAppointmentWindowPostgresIT {
    private static final String DATABASE = "pm05_window_fixture", OWNER = "pm05_window_owner";
    private static final UUID TENANT = id(1), COMPANY = id(2);
    private static final UUID DUAL = id(20), BOUNDED = id(21), OPEN = id(22), NEIGHBOR = id(23);
    private static final Instant FROM = Instant.parse("2026-01-02T03:04:05.123456Z");
    private static final Instant TO = Instant.parse("2026-01-02T03:04:05.123460Z");
    private static final Instant SECONDARY_TO = Instant.parse("2026-01-02T03:04:05.123462Z");
    private final JdbcOrganizationDirectory directory = new JdbcOrganizationDirectory();

    @Test void appointmentWindowIsHalfOpenAtPostgresMicrosecondPrecision() throws Exception {
        try (var c = openReadOnly()) {
            var fromTo = singleAppointmentWindow(c, BOUNDED);
            var fromOpen = singleAppointmentWindow(c, OPEN);
            assertEquals(new Window(FROM, TO), fromTo);
            assertEquals(new Window(FROM, null), fromOpen);
            var plan = plan(BOUNDED, OPEN);

            assertEquals(List.of(), ids(c, fromTo.from().minus(1, ChronoUnit.MICROS), plan, null, 2));
            assertEquals(List.of(BOUNDED, OPEN), ids(c, fromTo.from(), plan, null, 2));
            assertEquals(List.of(BOUNDED, OPEN), ids(c, fromTo.to().minus(1, ChronoUnit.MICROS), plan, null, 2));
            assertEquals(List.of(OPEN), ids(c, fromTo.to(), plan, null, 2));
            assertEquals(List.of(OPEN), ids(c, fromTo.to().plus(1, ChronoUnit.MICROS), plan, null, 2));
            c.rollback();
        }
        System.out.println("PM05_WINDOW_IT half-open from_minus_1us=0 at_from=2 to_minus_1us=2 at_to=1 to_plus_1us=1 bounded_at_to=0 open_at_to=1");
    }

    @Test void concurrentSameCompanyAppointmentsYieldOnePersonAcrossPages() throws Exception {
        try (var c = openReadOnly()) {
            var overlapAt = TO.minus(1, ChronoUnit.MICROS);
            // Confirm two physical rows, with distinct departments and positions and one primary flag.
            assertEquals(new Matches(2, 1, 2, 2), matchingDualAppointments(c, overlapAt));
            assertEquals(new Matches(1, 0, 1, 1), matchingDualAppointments(c, TO));
            assertEquals(new Matches(0, 0, 0, 0), matchingDualAppointments(c, SECONDARY_TO));

            var plan = plan(DUAL, BOUNDED, OPEN, NEIGHBOR);
            var first = directory.readRestrictedPeople(c, scope(overlapAt), plan, null, 2);
            assertEquals(List.of(DUAL, BOUNDED), first.stream().map(Row::key).map(Key::id).toList());
            var next = directory.readRestrictedPeople(c, scope(overlapAt), plan, first.getLast().key(), 2);
            assertEquals(List.of(OPEN, NEIGHBOR), next.stream().map(Row::key).map(Key::id).toList());
            assertEquals(List.of(), ids(c, overlapAt, plan, next.getLast().key(), 2));
            assertEquals(List.of(DUAL, OPEN, NEIGHBOR), ids(c, TO, plan, null, 4));
            assertEquals(List.of(OPEN, NEIGHBOR), ids(c, SECONDARY_TO, plan, null, 4));
            c.rollback();
        }
        System.out.println("PM05_WINDOW_IT same-company-dual physical_overlapping=2 people_first=2 people_next=2 exhausted=0 dual_unique=1 physical_at_primary_to=1 dual_at_primary_to=1 dual_at_secondary_to=0");
    }

    private record Window(Instant from, Instant to) {}
    private record Matches(int rows, int primaryRows, int departments, int positions) {}

    private static Window singleAppointmentWindow(Connection c, UUID person) throws Exception {
        try (var q = c.prepareStatement("""
                select valid_from, valid_to from iam.appointment
                where tenant_id = ? and company_id = ? and person_id = ? and state = 'ACTIVE'
                """)) {
            q.setObject(1, TENANT);
            q.setObject(2, COMPANY);
            q.setObject(3, person);
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                var to = r.getObject(2, OffsetDateTime.class);
                var result = new Window(r.getObject(1, OffsetDateTime.class).toInstant(), to == null ? null : to.toInstant());
                assertFalse(r.next());
                return result;
            }
        }
    }

    private static Matches matchingDualAppointments(Connection c, Instant at) throws Exception {
        try (var q = c.prepareStatement("""
                select count(*), count(*) filter (where a.primary_flag),
                       count(distinct a.department_id), count(distinct a.position_id)
                from iam.appointment a
                join iam.department d on (d.tenant_id,d.company_id,d.id)=(a.tenant_id,a.company_id,a.department_id)
                join iam.position p on (p.tenant_id,p.company_id,p.id)=(a.tenant_id,a.company_id,a.position_id)
                where a.tenant_id = ? and a.company_id = ? and a.person_id = ?
                  and a.state = 'ACTIVE' and d.state = 'ACTIVE' and p.state = 'ACTIVE'
                  and tstzrange(a.valid_from, a.valid_to, '[)') @> ?::timestamptz
                """)) {
            q.setObject(1, TENANT);
            q.setObject(2, COMPANY);
            q.setObject(3, DUAL);
            q.setObject(4, OffsetDateTime.ofInstant(at, java.time.ZoneOffset.UTC));
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                return new Matches(r.getInt(1), r.getInt(2), r.getInt(3), r.getInt(4));
            }
        }
    }

    private static Connection openReadOnly() throws Exception {
        var dir = Path.of(System.getenv("OA_PM05_WINDOW_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm05-w-tmp-"));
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
            c.setReadOnly(true);
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(false);
            try (var q = c.prepareStatement("select set_config('oa.tenant_id', ?, true)")) {
                q.setString(1, TENANT.toString());
                q.execute();
            }
            try (var q = c.prepareStatement("""
                    select current_database() = ? and current_user = ? and session_user = current_user
                        and iam.current_tenant() = ?::uuid
                        and current_setting('server_version_num')::int = 170012
                        and current_setting('transaction_isolation') = 'read committed'
                        and current_setting('transaction_read_only') = 'on'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_catalog.pg_stat_ssl where pid = pg_backend_pid())
                        and exists (select from pg_catalog.pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                    """)) {
                q.setString(1, DATABASE);
                q.setString(2, OWNER);
                q.setObject(3, TENANT);
                try (var r = q.executeQuery()) {
                    assertTrue(r.next());
                    assertTrue(r.getBoolean(1));
                    assertFalse(r.next());
                }
            }
            ready = true;
            return c;
        } finally {
            if (!ready) c.close();
        }
    }

    private List<UUID> ids(Connection c, Instant at, PeopleVisibility.Plan plan, Key after, int limit) throws Exception {
        return directory.readRestrictedPeople(c, scope(at), plan, after, limit).stream().map(Row::key).map(Key::id).toList();
    }

    private static Slice scope(Instant at) { return new Slice(TENANT, COMPANY, Action.PEOPLE, at); }
    private static PeopleVisibility.Plan plan(UUID... ids) { return new PeopleVisibility.Plan(Set.of(ids), Set.of()); }
    private static UUID id(int last) { return UUID.fromString("3a051000-0000-4000-8000-0000000000%02d".formatted(last)); }
}
