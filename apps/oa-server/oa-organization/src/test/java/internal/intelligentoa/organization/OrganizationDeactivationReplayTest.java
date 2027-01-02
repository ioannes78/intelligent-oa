package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static internal.intelligentoa.organization.OrganizationCommands.*;
import static internal.intelligentoa.organization.OrganizationTree.Kind.DEPARTMENT;
import static internal.intelligentoa.organization.OrganizationTree.State.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.*;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Epochs;
import internal.intelligentoa.organization.OrganizationCommandAuthority.VerifiedActor;
import internal.intelligentoa.organization.OrganizationReplayVisibility.Field;
import internal.intelligentoa.organization.OrganizationReplayVisibility.FieldRead;
import internal.intelligentoa.organization.OrganizationReplayVisibility.ReadEvidence;
import internal.intelligentoa.organization.OrganizationRuleSnapshot.*;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

/** Real coordinator, policy, target SQL, mutation, receipt and read-gate adapters; only JDBC I/O and authority evidence are fixtures. */
class OrganizationDeactivationReplayTest {
    private static final UUID TENANT = id(1), ACCOUNT = id(2), PERSON = id(3), APPOINTMENT = id(4), SESSION = id(5),
            COMPANY = id(6), SELECTED_DEPARTMENT = id(7), TARGET = id(8), OTHER = id(9);
    private static final long BEFORE = 8, AFTER = 9, POLICY_REVISION = 18;
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final String KEY = "deactivate-1";
    private static final DeactivateOrg REQUEST = new DeactivateOrg(TARGET, BEFORE, DEPARTMENT);
    private static final RequestIds IDS = new RequestIds("request-SYN", id(50).toString());

    @Test void committedDeactivationReplaysWithCurrentEpochAndIndependentExactReadGrant() {
        var f = new Fixture();
        Effect original = f.deactivate();
        assertEquals(DISABLED, f.db.state);
        assertEquals(AFTER, f.db.version);
        assertEquals(1, f.db.epoch);
        assertEquals(0, f.visibilityChecks, "First write must not borrow or require the replay read grant");
        f.readAction = "org.read";
        assertEquals(original, f.execute(new DeactivateOrg(TARGET, BEFORE, DEPARTMENT), KEY));
        assertEquals(1, f.visibilityChecks);
        assertEquals(3, f.writePolicyLoads, "Authorize before reading the receipt and again for the persisted effect");
        assertEquals(2, f.db.receiptLookups);
        assertEquals(0, f.db.denials);
        f.assertWroteOnlyOnce();
    }

    @Test void missingMismatchedAndInvisibleReceiptsHaveTheSameSafePublicDenial() {
        var f = new Fixture();
        f.deactivate();
        f.denied(ACCESS_DENIED, REQUEST, KEY); // exact receipt, but the separate read action is absent
        f.readAction = "org.deactivate";
        f.denied(ACCESS_DENIED, REQUEST, KEY); // a write action cannot stand in for org.read
        f.readAction = "org.read";
        f.denied(ACCESS_DENIED, REQUEST, "new-key");
        var receipt = f.db.receipts.get(KEY);
        for (var changed : List.of(
                new Stored("org.update", receipt.digest(), TARGET, AFTER),
                new Stored(receipt.action(), new byte[32], TARGET, AFTER),
                new Stored(receipt.action(), receipt.digest(), OTHER, AFTER),
                new Stored(receipt.action(), receipt.digest(), TARGET, BEFORE),
                new Stored(receipt.action(), receipt.digest(), TARGET, Long.MAX_VALUE))) {
            f.db.receipts.put(KEY, changed);
            f.denied(ACCESS_DENIED, REQUEST, KEY);
        }
        f.db.receipts.put(KEY, receipt);
        assertEquals(2, f.visibilityChecks, "Missing or nonmatching receipts never reach visibility policy");
        f.assertWroteOnlyOnce();
        assertEquals(8, f.db.denials);
    }

    @Test void disabledRowWithWrongVersionCompanyKindOrActionCannotLookUpAReceipt() {
        var f = new Fixture();
        f.deactivate();
        f.readAction = "org.read";
        f.denied(ACCESS_DENIED, new DeactivateOrg(TARGET, AFTER, DEPARTMENT), KEY);
        f.denied(ACCESS_DENIED, new DeactivateOrg(TARGET, BEFORE, OrganizationTree.Kind.COMPANY), KEY);
        f.denied(ACCESS_DENIED, new UpdateOrg(TARGET, AFTER, DEPARTMENT, null, "SYN-NEW", "Synthetic"), KEY);
        f.db.version = AFTER + 1;
        f.denied(ACCESS_DENIED, REQUEST, KEY);
        f.db.version = AFTER;
        f.db.company = OTHER;
        f.denied(ACCESS_DENIED, REQUEST, KEY);
        f.db.company = COMPANY;
        f.denied(VERSION_CONFLICT, () -> new DeactivateOrg(TARGET, 9_007_199_254_740_991L, DEPARTMENT));
        f.denied(INVALID_REQUEST, () -> new DeactivateOrg(TARGET, Long.MAX_VALUE, DEPARTMENT));
        assertEquals(1, f.db.receiptLookups);
        assertEquals(0, f.visibilityChecks);
        f.assertWroteOnlyOnce();
    }

    @Test void lostSessionCurrentWriteGrantOrExplicitDenialStopsBeforeReceiptLookup() {
        var f = new Fixture();
        f.deactivate();
        f.readAction = "org.read";
        f.denied(CONTEXT_INVALID, () -> f.commands.execute(f.actor(0), REQUEST, KEY, IDS));
        f.writeGrant = GrantState.REVOKED;
        f.denied(ACCESS_DENIED, REQUEST, KEY);
        f.writeGrant = GrantState.ACTIVE;
        f.explicitDeny = true;
        f.denied(ACCESS_DENIED, REQUEST, KEY);
        assertEquals(1, f.db.receiptLookups);
        assertEquals(0, f.visibilityChecks);
        assertEquals(2, f.db.denials);
        f.assertWroteOnlyOnce();
    }

    private static final class Fixture {
        final Jdbc db = new Jdbc();
        final OrganizationCommands commands;
        String readAction;
        GrantState writeGrant = GrantState.ACTIVE;
        boolean explicitDeny;
        int visibilityChecks, plans;

        Fixture() {
            var targets = new JdbcOrganizationPolicyTargets((c, a, kind, resource) -> {
                assertEquals("department", kind);
                assertEquals(TARGET, resource);
                return Level.L1;
            });
            var visibility = new OrganizationReplayVisibility((c, target, now) -> {
                ++visibilityChecks;
                assertEquals(new OrganizationReplayVisibility.Target(verified(), SESSION, "org.deactivate",
                        OrganizationReplayVisibility.Kind.DEPARTMENT, TARGET, AFTER, POLICY_REVISION), target);
                assertEquals(NOW, now);
                if (readAction == null) return null;
                return new ReadEvidence(target, readAction, 23, id(30), id(31), id(32), id(33), true,
                        OrganizationReplayVisibility.Decision.ALLOW, List.of(
                            new FieldRead(Field.RESOURCE_ID, Level.L1, OrganizationReplayVisibility.Decision.ALLOW),
                            new FieldRead(Field.ROW_VERSION, Level.L1, OrganizationReplayVisibility.Decision.ALLOW)),
                        now.minusSeconds(1), now.plusSeconds(1));
            });
            var authority = new OrganizationAuthorityAdapter(new LockedOrganizationAuthoritySource(targets,
                    (c, a) -> new LockedOrganizationAuthoritySource.ActorEvidence(verified(), SESSION, NOW),
                    (c, a, action) -> snapshot(a.actor(), action), visibility));
            var facts = proxy(OrganizationMutationPlans.Facts.class, (p, m, a) -> switch (m.getName()) {
                case "tree" -> {
                    ++plans;
                    yield new OrganizationTree(TENANT, List.of(
                            new OrganizationTree.Node(TENANT, OrganizationTree.Kind.COMPANY, COMPANY, null, null,
                                    "SYN-CO", "Synthetic company", ACTIVE, 0),
                            new OrganizationTree.Node(TENANT, DEPARTMENT, TARGET, COMPANY, null,
                                    "SYN-DEPT", "Synthetic department", db.state, db.version)));
                }
                case "deactivation" -> (OrganizationTree.DeactivationGuard) row -> assertEquals(TARGET, row.id());
                default -> throw new AssertionError(m.getName());
            });
            commands = new OrganizationCommands(new TenantTransactions(db.source), new JdbcOrganizationCommandStore(facts),
                    (c, a) -> a.equals(actor(db.epoch)), authority, new JdbcOrganizationAudit(() -> id(55)));
        }

        Actor actor(long epoch) { return new Actor(TENANT, ACCOUNT, PERSON, APPOINTMENT, 3, epoch, SESSION); }
        VerifiedActor verified() {
            return new VerifiedActor(TENANT, ACCOUNT, PERSON, APPOINTMENT, COMPANY, SELECTED_DEPARTMENT,
                    new Epochs(db.epoch, 3, 0, 0, 0));
        }
        int writePolicyLoads;
        Snapshot snapshot(VerifiedActor actor, OrganizationCommandAuthority.Action action) {
            ++writePolicyLoads;
            var key = new SnapshotKey(POLICY_REVISION, TENANT, APPOINTMENT, action);
            var window = new Window(NOW.minusSeconds(1), NOW.plusSeconds(1));
            var role = new Versioned(id(11), 1L); var releasedAction = new Versioned(id(12), 1L);
            var config = new Versioned(id(13), 1L); var grant = new Versioned(id(14), 1L);
            var published = Publication.ACTIVE_IMMUTABLE_PUBLISHED;
            var requester = new NaturalPerson(TENANT, PERSON); var approver = new NaturalPerson(TENANT, id(15));
            var rule = new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, false, action.code(), Operation.WRITE, "org",
                    Scope.COMPANY, null, COMPANY, Level.L1, "PM-04", Set.of("state", "parent", "code", "name"), window, true);
            var allow = new GrantEvidence(key, grant, new PublishedRole(key, role, "R02", published),
                    new PublishedAction(key, role, releasedAction, action, Operation.WRITE, published),
                    new PublishedConfiguration(key, config, role, releasedAction, rule, published),
                    new GrantApproval(key, id(16), grant, config, requester, approver, ApprovalState.APPROVED),
                    new ConfigurationApproval(key, id(17), config, requester, approver, ApprovalState.APPROVED), window, writeGrant);
            var deny = new Rule(TENANT, SubjectKind.HUMAN, APPOINTMENT, true, action.code(), Operation.WRITE, "org",
                    Scope.EXACT_RESOURCE, TARGET, COMPANY, Level.L1, "PM-04", Set.of("state"), window, true);
            return new Snapshot(POLICY_REVISION, actor, action, Coverage.COMPLETE, ActorState.CURRENT, List.of(allow),
                    explicitDeny ? List.of(new DenyEvidence(key, deny)) : List.of());
        }

        Effect execute(Command command, String key) { return commands.execute(actor(db.epoch), command, key, IDS); }
        Effect deactivate() {
            Effect result = execute(REQUEST, KEY);
            assertEquals(new Effect(TARGET, AFTER), result);
            return result;
        }
        void denied(ErrorCode expected, Command command, String key) { denied(expected, () -> execute(command, key)); }
        void denied(ErrorCode expected, Runnable operation) {
            assertEquals(expected, assertThrows(Failure.class, operation::run).code());
        }
        void assertWroteOnlyOnce() {
            assertEquals(1, plans);
            assertEquals(1, db.businessWrites);
            assertEquals(1, db.epoch);
            assertEquals(1, db.successes);
            assertEquals(1, db.receiptWrites);
            assertEquals(1, db.receipts.size());
            assertEquals(DISABLED, db.state);
            assertEquals(AFTER, db.version);
        }
    }

    private record Stored(String action, byte[] digest, UUID resource, long version) {
        Map<Object, Object> columns() { return Map.of(1, action, 2, digest, 3, resource, 4, version); }
    }

    private static final class Jdbc {
        OrganizationTree.State state = ACTIVE;
        UUID company = COMPANY;
        long version = BEFORE, epoch;
        int businessWrites, receiptWrites, receiptLookups, successes, denials;
        final Map<String, Stored> receipts = new HashMap<>();
        final DataSource source = proxy(DataSource.class, (p, m, a) -> {
            assertEquals("getConnection", m.getName());
            return connection();
        });

        Connection connection() {
            class Tx {
                boolean auto = true, bound, fenced;
                final java.util.ArrayList<Runnable> pending = new java.util.ArrayList<>();
            }
            var tx = new Tx();
            return proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
                case "getAutoCommit" -> tx.auto;
                case "setAutoCommit" -> { tx.auto = (boolean) a[0]; yield null; }
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "commit" -> { tx.pending.forEach(Runnable::run); tx.pending.clear(); yield null; }
                case "rollback", "close" -> { tx.pending.clear(); yield null; }
                case "prepareStatement" -> {
                    assertFalse(tx.auto);
                    String sql = (String) a[0];
                    Map<Integer, Object> b = new HashMap<>();
                    yield proxy(PreparedStatement.class, (s, sm, v) -> switch (sm.getName()) {
                        case "setObject", "setString", "setBytes", "setLong" -> { b.put((Integer) v[0], v[1]); yield null; }
                        case "setNull" -> { b.put((Integer) v[0], null); yield null; }
                        case "execute" -> {
                            assertTrue(sql.contains("pg_catalog.set_config"));
                            assertEquals(TENANT.toString(), b.get(1));
                            tx.bound = true;
                            yield true;
                        }
                        case "executeQuery" -> {
                            if (sql.contains("pg_catalog.current_setting")) yield rows(Map.of(1, true));
                            assertTrue(tx.bound);
                            if (sql.contains("from iam.org_write_guard")) {
                                assertTrue(sql.contains("for no key update nowait"));
                                assertEquals(TENANT, b.get(1));
                                tx.fenced = true;
                                yield rows(Map.of("tenant_id", TENANT));
                            }
                            if (!sql.contains("ops.append_org_audit") || "ALLOW".equals(b.get(8))) assertTrue(tx.fenced);
                            if (sql.contains("ops.append_org_audit")) {
                                tx.pending.add(() -> audit(b));
                                yield rows(Map.of());
                            }
                            yield query(sql, b);
                        }
                        case "executeUpdate" -> {
                            assertTrue(tx.fenced);
                            tx.pending.add(() -> write(sql, b));
                            yield 1;
                        }
                        case "close" -> null;
                        default -> throw new AssertionError(sm.getName());
                    });
                }
                default -> throw new AssertionError(m.getName());
            });
        }

        ResultSet query(String sql, Map<Integer, Object> b) {
            if (sql.contains("from iam.department d")) {
                assertEquals(Map.of(1, TENANT, 2, TARGET), b);
                assertTrue(sql.contains("c.state = 'ACTIVE'"));
                return rows(Map.of("tenant_id", TENANT, "id", TARGET, "company_id", company, "department_id", TARGET,
                        "state", state.name(), "row_version", version));
            }
            if (sql.contains("from iam.company c")) return rows(null);
            if (sql.contains("from ops.org_command_receipt")) {
                ++receiptLookups;
                assertScope(b);
                var old = receipts.get(b.get(4));
                return rows(old == null ? null : old.columns());
            }
            throw new AssertionError(sql);
        }

        void audit(Map<Integer, Object> b) {
            assertEquals(ACCOUNT, b.get(2)); assertEquals(APPOINTMENT, b.get(3));
            assertEquals(POLICY_REVISION, b.get(7));
            if ("ALLOW".equals(b.get(8))) {
                ++successes;
                assertEquals(TARGET, b.get(5)); assertEquals(AFTER, b.get(6));
            } else {
                ++denials;
                assertEquals("DENY", b.get(8)); assertEquals("ACCESS_DENIED", b.get(9));
                assertNull(b.get(5)); assertNull(b.get(6));
            }
        }

        void write(String sql, Map<Integer, Object> b) {
            if (sql.contains("update iam.department")) {
                assertTrue(sql.contains("and state='ACTIVE'"));
                assertEquals(List.of(TENANT, COMPANY, TARGET, BEFORE), List.of(b.get(7), b.get(8), b.get(9), b.get(10)));
                assertEquals(ACTIVE, state); assertEquals(BEFORE, version);
                ++businessWrites;
                state = OrganizationTree.State.valueOf((String) b.get(4));
                version = (long) b.get(5);
            } else if (sql.contains("update iam.tenant")) {
                assertEquals(Map.of(1, TENANT, 2, epoch), b);
                ++epoch;
            } else if (sql.contains("insert into ops.org_command_receipt")) {
                ++receiptWrites;
                assertScope(b);
                assertNull(receipts.put((String) b.get(4), new Stored((String) b.get(5), ((byte[]) b.get(6)).clone(),
                        (UUID) b.get(7), (long) b.get(8))));
            } else throw new AssertionError(sql);
        }
    }

    private static void assertScope(Map<Integer, Object> b) {
        assertEquals(TENANT, b.get(1)); assertEquals(ACCOUNT, b.get(2)); assertEquals(APPOINTMENT, b.get(3));
    }

    private static ResultSet rows(Map<Object, Object> columns) {
        class Cursor { boolean advanced, missing; }
        var cursor = new Cursor();
        return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
            case "next" -> {
                boolean next = columns != null && !cursor.advanced;
                cursor.advanced = true;
                yield next;
            }
            case "getObject", "getString", "getLong", "getBytes", "getBoolean" -> {
                var value = columns.get(a[0]);
                cursor.missing = value == null;
                yield value;
            }
            case "wasNull" -> cursor.missing;
            case "close" -> null;
            default -> throw new AssertionError(m.getName());
        });
    }
    private static <T> T proxy(Class<T> type, InvocationHandler run) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, run));
    }
    private static UUID id(int n) { return new UUID(0, n); }
}
