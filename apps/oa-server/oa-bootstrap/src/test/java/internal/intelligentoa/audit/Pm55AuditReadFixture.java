package internal.intelligentoa.audit;

import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.audit.AuditAccess.*;
import internal.intelligentoa.bootstrap.pm01.Pm55AuthorizedAuditRead;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Types;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.sql.DataSource;

/** Test-only bridge to the package-private audit boundary and JDBC projection caller. */
public final class Pm55AuditReadFixture implements AuditHumanSessions<AuthenticatedSession>, Authority, Exports {
    public static final Instant FROM = Instant.parse("2026-01-01T00:00:00Z"), TO = FROM.plusSeconds(86_400);
    public static final UUID TENANT = id(1), COMPANY = id(2), OTHER_COMPANY = id(3);
    // Identical timestamps, with UUIDs on opposite sides of Java's signed ordering boundary.
    public static final UUID FIRST = new UUID(Long.MAX_VALUE, -1), SECOND = new UUID(Long.MIN_VALUE, 0);
    private final VerifiedHuman expectedHuman;
    private final List<String> events = new ArrayList<>();
    private final AuditAccess<AuthenticatedSession> access = new AuditAccess<>(transactions(false), this, this,
            new JdbcAuditGrantRows(), new AuditPageHandles(4, Duration.ofMinutes(1), () -> 0), this,
            (c, effect, ids) -> fail("Export audit must not run"), transactions(true), (c, event) -> {
                assertEquals(AuditAccessDenial.AttemptedAction.READ, event.action());
                assertEquals(TENANT, event.tenant());
                events.add("deny audit");
                return 1;
            }, () -> fail("Denial audit health reported a failure"));
    private UUID company = COMPANY;
    private boolean revoked;

    public Pm55AuditReadFixture(String issuer) { expectedHuman = new VerifiedHuman(issuer, "alpha"); }
    public void revoke() { revoked = true; }
    public void selectOtherCompanyWithAnExactGrant() { company = OTHER_COMPANY; revoked = false; }
    public List<String> takeEvents() { var result = List.copyOf(events); events.clear(); return result; }

    public Pm55AuthorizedAuditRead port() {
        return (human, from, to, size, cursor, ids) -> {
            var page = access.read(human, new Criteria(Scope.CURRENT_COMPANY, from, to), size, cursor, ids);
            return new Pm55AuthorizedAuditRead.Page(page.entries().stream().map(row -> new Pm55AuthorizedAuditRead.Entry(
                    row.id(), row.action(), row.outcome().name(), row.occurredAt())).toList(), page.nextCursor());
        };
    }

    @Override public UUID key(AuthenticatedSession verified) { return verified.key(); }
    @Override public UUID tenantFor(AuthenticatedSession verified) {
        return expectedHuman.equals(verified.human()) ? TENANT : null;
    }
    @Override public Selected readLocked(Connection tx, AuthenticatedSession verified, UUID boundTenant) {
        assertEquals(expectedHuman, verified.human());
        assertEquals(TENANT, boundTenant);
        events.add("session");
        return new Selected(TENANT, verified.key(), id(4), id(5), id(6), company, 1, 2, 3, TO);
    }

    @Override public Grant find(Connection c, Target target, Instant at) {
        events.add("authorize " + target.context().company());
        assertEquals(Action.READ, target.action());
        assertEquals(TENANT, target.context().tenant());
        assertEquals(company, target.context().company());
        assertEquals(Set.of(Field.ID, Field.ACTION, Field.OUTCOME, Field.OCCURRED_AT), target.fields());
        assertEquals(TO, at);
        if (!new Criteria(Scope.CURRENT_COMPANY, FROM, TO).equals(target.criteria())) return null;
        return new Grant(target, "R19", id(7), true, revoked, FROM, TO.plusSeconds(1), null);
    }
    @Override public Approval approval(Connection c, UUID ref, Target export, Instant at) { return fail("Export approval"); }
    @Override public JobVisibility visibility(Connection c, Target export, UUID id, Instant at) { return fail("Export visibility"); }
    @Override public Receipt lockAndFind(Connection c, Current current, String key) { return fail("Export replay"); }
    @Override public int insertQueuedJobAndReceipt(Connection c, Current current, String key, Receipt receipt) { return fail("Export enqueue"); }

    private TenantTransactions transactions(boolean security) {
        return new TenantTransactions(proxy(DataSource.class, (p, m, a) -> {
            if (!m.getName().equals("getConnection")) throw new AssertionError(m.getName());
            if (security) assertEquals("close", events.getLast(), "business connection closed before denial audit");
            else events.add("borrow");
            var autoCommit = new boolean[] {true};
            return proxy(Connection.class, (conn, method, args) -> switch (method.getName()) {
                case "getAutoCommit" -> autoCommit[0];
                case "setAutoCommit" -> { autoCommit[0] = (boolean) args[0]; yield null; }
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> statement((String) args[0], security);
                case "commit", "rollback", "close" -> {
                    if (!security) events.add(method.getName());
                    yield null;
                }
                default -> throw new AssertionError(method.getName());
            });
        }));
    }

    private PreparedStatement statement(String sql, boolean security) {
        if (sql.startsWith("select nullif(pg_catalog.current_setting('oa.tenant_id', true)")) {
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "executeQuery" -> proxy(ResultSet.class, (r, read, args) -> switch (read.getName()) {
                    case "next", "getBoolean" -> true;
                    case "close" -> null;
                    default -> throw new AssertionError(read.getName());
                });
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
        if (sql.equals("select pg_catalog.set_config('oa.tenant_id', ?, true)")) {
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "setString" -> { assertEquals(TENANT.toString(), a[1]); yield null; }
                case "execute" -> false;
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
        assertFalse(security, "denial audit must not query page rows");
        assertTrue(sql.contains("from ops.read_grant_audit_page("), sql);
        assertTrue(sql.contains("order by a.occurred_at, a.id"), sql);
        events.add("prepare rows");
        var bindings = new HashMap<Integer, Object>();
        return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
            case "setObject", "setInt", "setNull" -> { bindings.put((Integer) a[0], a[1]); yield null; }
            case "executeQuery" -> {
                events.add("execute rows");
                var from = FROM.atOffset(ZoneOffset.UTC);
                var to = TO.atOffset(ZoneOffset.UTC);
                // Emulate the fixed projection's two pages, rejecting absent or wrong keyset bindings.
                var initial = bindings.equals(Map.of(1, TENANT, 2, COMPANY, 3, from, 4, to,
                        5, Types.TIMESTAMP_WITH_TIMEZONE, 6, Types.OTHER, 7, 2));
                if (!initial) assertEquals(Map.of(1, TENANT, 2, COMPANY, 3, from, 4, to, 5, from, 6, FIRST, 7, 2), bindings);
                yield rows(initial ? List.of(FIRST, SECOND) : List.of(SECOND));
            }
            case "close" -> null;
            default -> throw new AssertionError(m.getName());
        });
    }

    private static ResultSet rows(List<UUID> rows) {
        var index = new int[] {-1};
        return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
            case "next" -> ++index[0] < rows.size();
            case "getObject", "getString" -> switch ((String) a[0]) {
                case "tenant_id" -> TENANT;
                case "scoped_company" -> COMPANY.toString();
                case "id" -> rows.get(index[0]);
                case "action_code" -> FIRST.equals(rows.get(index[0])) ? "grant.activate" : "grant.revoke";
                case "outcome" -> "ALLOW";
                case "occurred_at" -> FROM.atOffset(ZoneOffset.UTC);
                default -> throw new AssertionError(a[0]);
            };
            case "close" -> null;
            default -> throw new AssertionError(m.getName());
        });
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
