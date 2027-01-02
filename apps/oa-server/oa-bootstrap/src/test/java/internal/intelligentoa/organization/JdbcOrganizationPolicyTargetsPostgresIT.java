package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationCommandAuthority.Action.*;
import static internal.intelligentoa.organization.OrganizationCommandAuthority.Decision.*;
import static internal.intelligentoa.organization.OrganizationTree.Kind.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.*;
import internal.intelligentoa.common.OrganizationPolicyFence;
import internal.intelligentoa.organization.JdbcOrganizationPolicyTargets.CreationScope;
import internal.intelligentoa.organization.OrganizationCommandAuthority.*;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.CreateOrg;
import internal.intelligentoa.organization.OrganizationCommands.DeactivateOrg;
import internal.intelligentoa.organization.OrganizationCommands.UpdateOrg;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Actual PM-04 target SQL in a disposable PG17 fixture; never invokes an organization write command handler. */
@EnabledIfEnvironmentVariable(named = "OA_PM04_NATIVE_TARGETS", matches = "disposable-pg17-only")
class JdbcOrganizationPolicyTargetsPostgresIT {
    private static final String DATABASE = "pm04_targets_fixture", OWNER = "pm04_targets_owner", PURPOSE = "PM-04";
    private static final UUID TENANT = id(1), OTHER_TENANT = id(2), HOME = id(3), SISTER = id(4), DISABLED_COMPANY = id(5);
    private static final UUID STORED_PARENT = id(6), REQUESTED_PARENT = id(7), CHILD = id(8), SISTER_PARENT = id(9),
            DISABLED_PARENT = id(10), INACTIVE_COMPANY_DEPT = id(11), FOREIGN_ONLY = id(12), UNCLASSIFIED = id(13),
            MISSING = id(14), SCOPE = id(15), GROUP = id(19);
    private static final Actor ACTOR = new Actor(TENANT, id(16), id(17), id(18), 0, 0, id(20));
    private static final VerifiedActor VERIFIED = new VerifiedActor(TENANT, ACTOR.account(), ACTOR.person(),
            ACTOR.appointment(), HOME, STORED_PARENT, new Epochs(0, 0, 0, 0, 77));
    private static final Set<String> UPDATE_FIELDS = Set.of("code", "name", "parent"), PARENT = Set.of("parent"),
            STATE = Set.of("state"), CREATE_FIELDS = Set.of("kind", "company", "parent", "code", "name");

    @Test void companyAndDepartmentTargetsUseExactStoredOwnership() throws Exception {
        try (var c = open(TENANT)) {
            var classifications = new ArrayList<Lookup>();
            var resolver = new JdbcOrganizationPolicyTargets(classify(c, classifications));
            var root = resolver.resolve(c, ACTOR, new UpdateOrg(GROUP, 0L, COMPANY, null, "SYN-GROUP", "Synthetic group"));
            assertEquals(new Command(ORG_UPDATE, PURPOSE, target(GROUP, GROUP, null, Level.L1, UPDATE_FIELDS),
                    NoDestination.INSTANCE), root);
            var company = resolver.resolve(c, ACTOR, new DeactivateOrg(HOME, 0L, COMPANY));
            assertEquals(new Command(ORG_DEACTIVATE, PURPOSE, target(HOME, HOME, null, Level.L1, STATE),
                    NoDestination.INSTANCE), company);
            assertEquals(ALLOW, decide(c, company, ORG_DEACTIVATE));
            var sister = resolver.resolve(c, ACTOR, new DeactivateOrg(SISTER_PARENT, 0L, DEPARTMENT));
            assertEquals(new Command(ORG_DEACTIVATE, PURPOSE, department(SISTER_PARENT, SISTER, Level.L1, STATE),
                    NoDestination.INSTANCE), sister);
            assertEquals(DENY, decide(c, sister, ORG_DEACTIVATE));
            assertEquals(List.of(new Lookup("company", GROUP), new Lookup("company", HOME),
                    new Lookup("department", SISTER_PARENT)), classifications);
            c.rollback();
        }
        System.out.println("PM04_TARGETS_IT facts company_root=1 company_deactivate=1 sister_primary_preserved=1 sister_policy_deny=1");
    }

    @Test void departmentMoveKeepsSeparateExactRequestedAndUnchangedParents() throws Exception {
        try (var c = open(TENANT)) {
            var classifications = new ArrayList<Lookup>();
            var resolver = new JdbcOrganizationPolicyTargets(classify(c, classifications));
            for (var parent : List.of(REQUESTED_PARENT, STORED_PARENT)) {
                var result = resolver.resolve(c, ACTOR, move(parent));
                var level = parent.equals(REQUESTED_PARENT) ? Level.L3 : Level.L2;
                assertEquals(new Command(ORG_UPDATE, PURPOSE, department(CHILD, HOME, Level.L1, UPDATE_FIELDS),
                        new RequiredDestination(department(parent, HOME, level, PARENT))), result);
                assertEquals(ALLOW, decide(c, result, ORG_UPDATE));
            }
            assertEquals(List.of(new Lookup("department", CHILD), new Lookup("department", REQUESTED_PARENT),
                    new Lookup("department", CHILD), new Lookup("department", STORED_PARENT)), classifications);
            assertNull(resolver.resolve(c, ACTOR, move(null)), "stored non-root row cannot detach to an unapproved root");
            assertNull(resolver.resolve(c, ACTOR, move(CHILD)), "self attachment cannot resolve");
            c.rollback();
        }
        System.out.println("PM04_TARGETS_IT move exact_requested=1 exact_unchanged=1 independent_level=1 detach_denied=1 self_denied=1");
    }

    @Test void invalidTargetsStayUnresolvedEvenWithSyntheticCompanyAllow() throws Exception {
        try (var c = open(TENANT)) {
            var classifications = new ArrayList<Lookup>();
            var resolver = new JdbcOrganizationPolicyTargets(classify(c, classifications));
            assertEquals(ALLOW, decide(c, resolver.resolve(c, ACTOR, move(REQUESTED_PARENT)), ORG_UPDATE));
            for (var parent : List.of(SISTER_PARENT, DISABLED_PARENT, INACTIVE_COMPANY_DEPT, FOREIGN_ONLY, HOME, MISSING, UNCLASSIFIED)) {
                classifications.clear();
                var result = resolver.resolve(c, ACTOR, move(parent));
                assertEquals(new Command(ORG_UPDATE, PURPOSE, department(CHILD, HOME, Level.L1, UPDATE_FIELDS),
                        new RequiredDestination(null)), result, () -> "destination " + parent);
                assertEquals(DENY, decide(c, result, ORG_UPDATE));
                assertEquals(parent.equals(UNCLASSIFIED) ? List.of(new Lookup("department", CHILD),
                        new Lookup("department", UNCLASSIFIED)) : List.of(new Lookup("department", CHILD)), classifications);
            }
            classifications.clear();
            assertNull(resolver.resolve(c, ACTOR, new UpdateOrg(FOREIGN_ONLY, 0L, DEPARTMENT, null, "SYN-X", "Synthetic")));
            for (var bad : List.of(DISABLED_PARENT, INACTIVE_COMPANY_DEPT, FOREIGN_ONLY, HOME, MISSING)) {
                var result = resolver.resolve(c, ACTOR, new DeactivateOrg(bad, 0L, DEPARTMENT));
                assertEquals(new Command(ORG_DEACTIVATE, PURPOSE, null, NoDestination.INSTANCE), result);
                assertEquals(DENY, decide(c, result, ORG_DEACTIVATE));
            }
            var disabledCompany = resolver.resolve(c, ACTOR, new DeactivateOrg(DISABLED_COMPANY, 0L, COMPANY));
            assertEquals(new Command(ORG_DEACTIVATE, PURPOSE, null, NoDestination.INSTANCE), disabledCompany);
            assertEquals(DENY, decide(c, disabledCompany, ORG_DEACTIVATE));
            assertTrue(classifications.isEmpty());
            c.rollback();
        }
        try (var c = open(OTHER_TENANT)) {
            // FOREIGN_ONLY really exists in the other tenant. That tenant also has a row sharing CHILD's UUID.
            var otherActor = new Actor(OTHER_TENANT, ACTOR.account(), ACTOR.person(), ACTOR.appointment(), 0, 0, ACTOR.sessionId());
            var resolver = new JdbcOrganizationPolicyTargets((actual, actor, kind, resource) -> {
                assertSame(c, actual);
                assertEquals(otherActor, actor);
                assertEquals(new Lookup("department", FOREIGN_ONLY), new Lookup(kind, resource));
                return Level.L1;
            });
            var foreign = resolver.resolve(c, otherActor, new DeactivateOrg(FOREIGN_ONLY, 0L, DEPARTMENT));
            assertEquals(new Target(OTHER_TENANT, FOREIGN_ONLY, "org", id(21), FOREIGN_ONLY, null,
                    Level.L1, true, false, STATE), foreign.primary());
            assertNull(resolver.resolve(c, ACTOR, new DeactivateOrg(CHILD, 0L, DEPARTMENT)).primary());
            c.rollback();
        }
        System.out.println("PM04_TARGETS_IT invalid destinations_deny=7 primary_deny=6 foreign_positive_control=1 mismatched_tenant_collision=1");
    }

    @Test void departmentCreationRequiresExactLiveSameCompanyParentAndIndependentScope() throws Exception {
        try (var c = open(TENANT)) {
            var now = databaseTime(c);
            var lookups = new ArrayList<Lookup>();
            var scopes = new ArrayList<UUID>();
            var resolver = new JdbcOrganizationPolicyTargets(classify(c, lookups), (actual, actor, company, parent, revision, at) -> {
                assertSame(c, actual);
                assertEquals(ACTOR, actor);
                assertEquals(HOME, company);
                assertEquals(REQUESTED_PARENT, parent);
                assertEquals(77, revision);
                assertEquals(now, at);
                scopes.add(parent);
                return new CreationScope(actor, SCOPE, company, parent, revision, Level.L2, true, at, at.plusSeconds(1));
            });
            var result = resolver.resolve(c, ACTOR, create(REQUESTED_PARENT), 77, now);
            assertEquals(new Command(ORG_CREATE, PURPOSE, target(SCOPE, HOME, REQUESTED_PARENT, Level.L2, CREATE_FIELDS),
                    new RequiredDestination(department(REQUESTED_PARENT, HOME, Level.L3, PARENT))), result);
            assertEquals(ALLOW, decide(c, result, ORG_CREATE));
            assertNull(new JdbcOrganizationPolicyTargets(classify(c, lookups)).resolve(c, ACTOR, create(REQUESTED_PARENT), 77, now));
            for (var parent : List.of(SISTER_PARENT, DISABLED_PARENT, INACTIVE_COMPANY_DEPT, FOREIGN_ONLY, HOME, MISSING)) {
                assertNull(resolver.resolve(c, ACTOR, create(parent), 77, now), () -> "parent " + parent);
            }
            // Parent belongs to the requested company, but that company itself is disabled.
            assertNull(resolver.resolve(c, ACTOR,
                    new CreateOrg(DEPARTMENT, DISABLED_COMPANY, INACTIVE_COMPANY_DEPT, "SYN-NEW", "Synthetic new"), 77, now));
            assertEquals(List.of(REQUESTED_PARENT), scopes);
            assertEquals(List.of(new Lookup("department", REQUESTED_PARENT)), lookups);
            c.rollback();
        }
        System.out.println("PM04_TARGETS_IT create exact_parent=1 distinct_scope=1 no_scope_deny=1 invalid_parents_deny=7");
    }

    private record Lookup(String kind, UUID id) {}

    private static JdbcOrganizationPolicyTargets.ResourceClassification classify(Connection c, List<Lookup> lookups) {
        var levels = Map.of(new Lookup("company", GROUP), Level.L1, new Lookup("company", HOME), Level.L1,
                new Lookup("department", CHILD), Level.L1, new Lookup("department", STORED_PARENT), Level.L2,
                new Lookup("department", REQUESTED_PARENT), Level.L3, new Lookup("department", SISTER_PARENT), Level.L1);
        return (actual, actor, kind, resource) -> {
            assertSame(c, actual);
            assertEquals(ACTOR, actor);
            var lookup = new Lookup(kind, resource);
            lookups.add(lookup);
            if (lookup.equals(new Lookup("department", UNCLASSIFIED))) return null;
            assertTrue(levels.containsKey(lookup), () -> "unavailable row reached classification: " + lookup);
            return levels.get(lookup);
        };
    }

    private static Target target(UUID resource, UUID company, UUID department, Level level, Set<String> fields) {
        return new Target(TENANT, resource, "org", company, department, null, level, true, false, fields);
    }

    private static Target department(UUID resource, UUID company, Level level, Set<String> fields) {
        return target(resource, company, resource, level, fields);
    }

    private static UpdateOrg move(UUID parent) { return new UpdateOrg(CHILD, 0L, DEPARTMENT, parent, "SYN-CHILD", "Synthetic child"); }
    private static CreateOrg create(UUID parent) { return new CreateOrg(DEPARTMENT, HOME, parent, "SYN-NEW", "Synthetic new"); }

    private static Instant databaseTime(Connection c) throws SQLException {
        try (var q = c.prepareStatement("select transaction_timestamp()"); var rows = q.executeQuery()) {
            assertTrue(rows.next());
            return rows.getTimestamp(1).toInstant();
        }
    }

    private static OrganizationCommandAuthority.Decision decide(Connection c, Command command, Action action) throws SQLException {
        var now = databaseTime(c);
        var rule = new Rule(TENANT, SubjectKind.HUMAN, ACTOR.appointment(), false, action.code(), Operation.WRITE,
                "org", Scope.COMPANY, null, HOME, Level.L3, PURPOSE, action == ORG_DEACTIVATE ? STATE : CREATE_FIELDS,
                new Window(now.minusSeconds(1), null), true);
        return OrganizationCommandAuthority.authorize(VERIFIED, command, new Assignment(VERIFIED, true, true, List.of(rule)), now);
    }

    private static Connection open(UUID tenant) throws Exception {
        var dir = Path.of(System.getenv("OA_PM04_TARGETS_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm04-t-tmp-"));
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
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(false);
            try (var q = c.prepareStatement("select set_config('oa.tenant_id', ?, true)")) {
                q.setString(1, tenant.toString());
                q.execute();
            }
            try (var q = c.prepareStatement("""
                    select current_database() = ? and current_user = ? and session_user = current_user
                        and iam.current_tenant() = ?::uuid and current_setting('server_version_num')::int = 170012
                        and current_setting('transaction_isolation') = 'read committed'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_catalog.pg_stat_ssl where pid = pg_backend_pid())
                        and exists (select from pg_catalog.pg_roles where rolname = current_user
                                    and not rolsuper and not rolbypassrls)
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
            // The real fence is SELECT FOR NO KEY UPDATE NOWAIT. The IT itself issues no mutation SQL.
            OrganizationPolicyFence.write(c, tenant);
            ready = true;
            return c;
        } finally {
            if (!ready) c.close();
        }
    }

    private static UUID id(int n) { return UUID.fromString("3a042000-0000-4000-8000-0000000000%02d".formatted(n)); }
}
