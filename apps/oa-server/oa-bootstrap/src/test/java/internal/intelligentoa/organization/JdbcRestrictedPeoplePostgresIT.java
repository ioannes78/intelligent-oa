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
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Exercises the package-private repository on a disposable PG17 fixture; no role or policy authority is simulated. */
@EnabledIfEnvironmentVariable(named = "OA_PM05_NATIVE_PEOPLE", matches = "disposable-pg17-only")
class JdbcRestrictedPeoplePostgresIT {
    private static final String DATABASE = "pm05_people_fixture", OWNER = "pm05_people_owner";
    private static final Instant AT = Instant.parse("2026-01-02T03:04:05.123456Z");
    private static final UUID TENANT = id(1), COMPANY = id(2), SISTER = id(5);
    private static final UUID FIRST = id(21), SECOND = id(23), SISTER_ONLY = id(24), THIRD = id(26), FOURTH = id(27);
    private static final Set<UUID> VISIBLE = Set.of(FIRST, SECOND, THIRD, FOURTH);
    private static final Slice SCOPE = new Slice(TENANT, COMPANY, Action.PEOPLE, AT);
    private final JdbcOrganizationDirectory directory = new JdbcOrganizationDirectory();

    @Test void rowWhitelistFillsBothPagesBeforeLimit() throws Exception {
        try (var c = openReadOnly()) {
            var plan = new PeopleVisibility.Plan(VISIBLE, Set.of(FIRST, THIRD));
            var first = directory.readRestrictedPeople(c, SCOPE, plan, null, 2);
            assertEquals(List.of(row(FIRST, "Synthetic 21"), row(SECOND, null)), first);
            var next = directory.readRestrictedPeople(c, SCOPE, plan, first.getLast().key(), 2);
            assertEquals(List.of(row(THIRD, "Synthetic 26"), row(FOURTH, null)), next);
            assertEquals(List.of(), directory.readRestrictedPeople(c, SCOPE, plan, next.getLast().key(), 2));
            // Positive control: the excluded, lower-key rows really have current appointments in this company.
            var wide = new PeopleVisibility.Plan(Set.of(id(20), FIRST, id(22), SECOND, id(25), THIRD, FOURTH), Set.of());
            assertEquals(List.of(row(id(20), null), row(FIRST, null), row(id(22), null), row(SECOND, null),
                    row(id(25), null), row(THIRD, null), row(FOURTH, null)),
                    directory.readRestrictedPeople(c, SCOPE, wide, null, 8));
            assertMinimalServerProjection(c);
            c.rollback();
        }
        System.out.println("PM05_IT pages first=2 continuation=2 exhausted=0 hidden_current_appointments=3 sql_projection=smallint,uuid,varchar");
    }

    @Test void namesVaryIndependentlyOfVisibleIds() throws Exception {
        try (var c = openReadOnly()) {
            for (var named : List.of(Set.of(FIRST), Set.of(SECOND), Set.<UUID>of())) {
                var result = directory.readRestrictedPeople(c, SCOPE,
                        new PeopleVisibility.Plan(Set.of(FIRST, SECOND), named), null, 2);
                assertEquals(List.of(row(FIRST, named.contains(FIRST) ? "Synthetic 21" : null),
                        row(SECOND, named.contains(SECOND) ? "Synthetic 23" : null)), result);
            }
            c.rollback();
        }
        System.out.println("PM05_IT names first_only=1 second_only=1 empty=0 visible_each=2");
    }

    @Test void sameTenantSisterIsolatedEvenWhenBothIdsAndNamesAllowed() throws Exception {
        try (var c = openReadOnly()) {
            var ids = Set.of(FIRST, SISTER_ONLY);
            var plan = new PeopleVisibility.Plan(ids, ids);
            assertEquals(List.of(row(FIRST, "Synthetic 21")), directory.readRestrictedPeople(c, SCOPE, plan, null, 2));
            var sisterScope = new Slice(TENANT, SISTER, Action.PEOPLE, AT);
            assertEquals(List.of(row(SISTER_ONLY, "Synthetic 24")),
                    directory.readRestrictedPeople(c, sisterScope, plan, null, 2));
            c.rollback();
        }
        System.out.println("PM05_IT sisters same_tenant=true permitted_ids=2 own=1 sister=1 other_company_rows_each=0");
    }

    private static void assertMinimalServerProjection(Connection c) throws SQLException {
        // PG17 reports the actual types sent over the wire, even if the row mapper ignores extra columns.
        var types = new ArrayList<String>();
        try (var s = c.createStatement(); var r = s.executeQuery("""
                select result_types::text from pg_catalog.pg_prepared_statements
                where not from_sql and parameter_types[1] = 'uuid[]'::regtype
                order by cardinality(parameter_types)
                """)) {
            while (r.next()) types.add(r.getString(1));
        }
        assertEquals(List.of("{smallint,uuid,\"character varying\"}", "{smallint,uuid,\"character varying\"}"), types);
    }

    private static Connection openReadOnly() throws Exception {
        var dir = Path.of(System.getenv("OA_PM05_PEOPLE_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm05-p-tmp-"));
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
        pg.setPrepareThreshold(1);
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
                    select current_database() = 'pm05_people_fixture' and current_user = 'pm05_people_owner'
                        and session_user = current_user and iam.current_tenant() = ?::uuid
                        and current_setting('server_version_num')::int = 170012
                        and current_setting('transaction_read_only') = 'on'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_catalog.pg_stat_ssl where pid = pg_backend_pid())
                        and exists (select from pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                    """)) {
                q.setObject(1, TENANT);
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

    private static Row row(UUID id, String name) { return new Row(new Key(Kind.PERSON, id), name); }
    private static UUID id(int last) { return UUID.fromString("3a050000-0000-4000-8000-0000000000%02d".formatted(last)); }
}
