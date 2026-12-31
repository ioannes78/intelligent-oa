package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static internal.intelligentoa.organization.OrganizationCommands.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class OrganizationCommandsTest {
    private static final Actor ACTOR = new Actor(id(1), id(2), id(3), id(4), 7, 8, id(99));
    private static final UUID GENERATED = id(10), ANOTHER = id(11);
    private static final Command COMMAND = new CreatePerson("SYN-1", "Synthetic person");
    private static final String KEY = "write-1";
    private static final RequestIds IDS = new RequestIds("request-SYN", "trace-SYN");

    @Test
    void mutationReceiptAndCriticalAuditCommitInOrderAndUseOneTenantConnection() {
        Lab lab = new Lab();
        assertEquals(new Effect(GENERATED, 0), lab.run(COMMAND));
        assertEquals(List.of("bind", "lock", "session", "auth:person.create", "receipt", "prepare", "apply", "save", "success", "commit"), lab.events);
        assertEquals(new ReceiptKey(ACTOR.tenant(), ACTOR.account(), ACTOR.appointment(), KEY), lab.key);
        assertEquals(Action.PERSON_CREATE, lab.receipt.action());
        assertEquals(32, lab.receipt.digest().length);
    }

    @Test
    void sameCommandReturnsPersistedEffectOnlyAfterRecheckingBothAuthorizations() {
        Lab lab = new Lab(); Effect effect = lab.run(COMMAND);
        lab.events.clear();
        assertEquals(effect, lab.run(new CreatePerson("SYN-1", "Synthetic person")));
        assertEquals(List.of("bind", "lock", "session", "auth:person.create", "receipt", "auth:replay", "commit"), lab.events);
    }

    @Test
    void revokedOrForeignReplayIncludesNoEffectAndWritesDenialOnNewConnection() {
        Lab lab = new Lab(); lab.run(COMMAND); lab.events.clear();
        lab.replayAllowed = false;
        denied(ACCESS_DENIED, () -> lab.run(COMMAND));
        assertEquals(List.of("bind", "lock", "session", "auth:person.create", "receipt", "auth:replay", "rollback", "bind", "denial:ACCESS_DENIED", "commit"), lab.events);
        assertNotSame(lab.business, lab.denialConnection);
        assertEquals(32, lab.denialPolicy);
        assertNotNull(lab.receipt);
    }

    @Test
    void unauthorizedWriteCannotObserveReceiptTargetOrMutate() {
        Lab lab = new Lab(); lab.allowed = false;
        denied(ACCESS_DENIED, () -> lab.run(COMMAND));
        assertEquals(List.of("bind", "lock", "session", "auth:person.create", "rollback", "bind", "denial:ACCESS_DENIED", "commit"), lab.events);
    }

    @Test
    void keyCannotBeUsedForChangedFieldsOrDifferentAction() {
        Lab lab = new Lab(); lab.run(COMMAND); lab.events.clear();
        denied(IDEMPOTENCY_CONFLICT, () -> lab.run(new CreatePerson("SYN-1", "Different")));
        denied(IDEMPOTENCY_CONFLICT, () -> lab.run(new UpdateAccount(ANOTHER, 4L, AccountLifecycle.State.DISABLED)));
        assertFalse(lab.events.contains("apply"));
        assertFalse(lab.events.contains("auth:replay"));
        assertEquals(2, lab.events.stream().filter("denial:IDEMPOTENCY_CONFLICT"::equals).count());
    }

    @Test
    void missingOrConflictingExpectedVersionCannotPerformAnUnversionedWrite() {
        Lab lab = new Lab();
        denied(INVALID_REQUEST, () -> lab.run(new UpdateAccount(ANOTHER, null, AccountLifecycle.State.DISABLED)));
        denied(VERSION_CONFLICT, () -> lab.run(new UpdateAccount(ANOTHER, 9_007_199_254_740_991L, AccountLifecycle.State.DISABLED)));
        assertTrue(lab.events.isEmpty());
        lab.precondition = VERSION_CONFLICT;
        denied(VERSION_CONFLICT, () -> lab.run(new UpdateAccount(ANOTHER, 4L, AccountLifecycle.State.DISABLED)));
        assertEquals(List.of("bind", "lock", "session", "auth:account.update", "receipt", "prepare", "rollback", "bind", "denial:VERSION_CONFLICT", "commit"), lab.events);
    }

    @Test
    void auditFailureRollsBackBusinessAndReceipt() {
        Lab lab = new Lab(); lab.failSuccessAudit = true;
        denied(AUDIT_UNAVAILABLE, () -> lab.run(COMMAND));
        assertEquals(List.of("bind", "lock", "session", "auth:person.create", "receipt", "prepare", "apply", "save", "success", "rollback"), lab.events);
        assertNull(lab.receipt);
        assertFalse(lab.effectCommitted);
    }

    @Test
    void unavailableDenialAuditNeverTurnsIntoPermissionOrShowsOriginalDecision() {
        Lab lab = new Lab(); lab.allowed = false; lab.failDenialAudit = true;
        denied(AUDIT_UNAVAILABLE, () -> lab.run(COMMAND));
        assertEquals(2, lab.events.stream().filter("rollback"::equals).count());
        assertFalse(lab.events.contains("apply"));
    }

    @Test
    void inconsistentMutationResultRollsBackWithoutReceiptOrSuccessAudit() {
        Lab lab = new Lab(); lab.wrongEffect = true;
        denied(DEPENDENCY_UNAVAILABLE, () -> lab.run(new UpdateAccount(ANOTHER, 4L, AccountLifecycle.State.DISABLED)));
        assertEquals(List.of("bind", "lock", "session", "auth:account.update", "receipt", "prepare", "apply", "rollback"), lab.events);
        assertNull(lab.receipt);
    }

    @Test
    void receiptDigestIsDefensiveAndCorruptStoredResultFailsClosed() {
        Lab lab = new Lab(); lab.run(COMMAND);
        var digest = lab.receipt.digest(); digest[0] ^= 1;
        assertNotEquals(digest[0], lab.receipt.digest()[0]);
        lab.receipt = new Receipt(lab.receipt.action(), lab.receipt.digest(), new Effect(GENERATED, 1));
        lab.events.clear();
        denied(DEPENDENCY_UNAVAILABLE, () -> lab.run(COMMAND));
        assertEquals(List.of("bind", "lock", "session", "auth:person.create", "receipt", "rollback"), lab.events);
    }

    @Test
    void missingPolicyDecisionCannotReachReceiptOrFabricateAuditVersion() {
        Lab lab = new Lab(); lab.unavailableAuthority = true;
        denied(DEPENDENCY_UNAVAILABLE, () -> lab.run(COMMAND));
        assertEquals(List.of("bind", "lock", "session", "auth:person.create", "rollback"), lab.events);
    }

    @Test
    void staleSelectedSessionStopsBeforeAuthorizationAndReceiptEvenOnReplay() {
        Lab lab = new Lab(); lab.run(COMMAND); lab.events.clear();
        lab.sessionCurrent = false;
        denied(CONTEXT_INVALID, () -> lab.run(COMMAND));
        assertEquals(List.of("bind", "lock", "session", "rollback"), lab.events);
        assertNotNull(lab.receipt);
    }

    @Test
    void sessionStoreFailureRollsBackWithoutPolicyOrEffect() {
        Lab lab = new Lab(); lab.sessionUnavailable = true;
        denied(DEPENDENCY_UNAVAILABLE, () -> lab.run(COMMAND));
        assertEquals(List.of("bind", "lock", "session", "rollback"), lab.events);
        assertFalse(lab.effectCommitted);
    }

    @Test
    void authenticatedActorIsResolvedOnlyAfterFenceOnSameConnection() {
        Lab f = new Lab();
        assertEquals(new Effect(GENERATED, 0), f.runAuthenticated(ACTOR, ACTOR.tenant()));
        assertEquals(List.of("issuer", "bind", "lock", "resolve", "auth:person.create", "receipt", "prepare", "apply", "save", "success", "commit"), f.events);
        assertEquals(ACTOR.appointment(), f.key.appointment());
    }

    @Test
    void unmappedIssuerOrReboundTenantOrSessionStopsBeforePolicyAndReceipts() {
        Lab unmapped = new Lab();
        denied(CONTEXT_INVALID, () -> unmapped.runAuthenticated(ACTOR, null));
        assertEquals(List.of("issuer"), unmapped.events);
        var foreign = new Actor(id(88), ACTOR.account(), ACTOR.person(), ACTOR.appointment(), 7, 8, ACTOR.sessionId());
        var rebound = new Actor(ACTOR.tenant(), ACTOR.account(), ACTOR.person(), ACTOR.appointment(), 7, 8, id(88));
        for (Actor resolved : java.util.Arrays.asList(foreign, rebound, null)) {
            Lab f = new Lab();
            denied(CONTEXT_INVALID, () -> f.runAuthenticated(resolved, ACTOR.tenant()));
            assertEquals(List.of("issuer", "bind", "lock", "resolve", "rollback"), f.events);
        }
    }

    private static void denied(ErrorCode code, Runnable operation) {
        assertEquals(code, assertThrows(Failure.class, operation::run).code());
    }

    private static final class Lab implements Store, Audit {
        final List<String> events = new ArrayList<>();
        final OrganizationCommands service;
        Connection business, denialConnection;
        Receipt receipt;
        ReceiptKey key;
        boolean allowed = true, replayAllowed = true, failSuccessAudit, failDenialAudit, wrongEffect, effectCommitted, unavailableAuthority;
        boolean sessionCurrent = true, sessionUnavailable;
        long denialPolicy;
        ErrorCode precondition;

        Lab() {
            DataSource ds = fake(DataSource.class, (p, m, a) -> {
                if (m.getName().equals("getConnection")) return connection();
                throw new UnsupportedOperationException(m.getName());
            });
            service = new OrganizationCommands(new TenantTransactions(ds), this, (c, actor) -> {
                assertSame(business, c); assertSame(ACTOR, actor); events.add("session");
                if (sessionUnavailable) throw new SQLException("synthetic session store unavailable");
                return sessionCurrent;
            }, (c, actor, command, replay) -> {
                assertSame(business, c); assertSame(ACTOR, actor);
                events.add(replay == null ? "auth:" + command.action().code() : "auth:replay");
                if (replay != null) assertEquals(GENERATED, replay);
                if (unavailableAuthority) return null;
                return new AuthorityDecision(replay == null ? allowed : replayAllowed, replay == null ? 31 : 32);
            }, this);
        }

        Effect run(Command command) { return service.execute(ACTOR, command, KEY, IDS); }

        Effect runAuthenticated(Actor resolved, UUID mapped) {
            var session = new AuthenticatedSession(new VerifiedHuman("https://issuer.invalid", "synthetic"), ACTOR.sessionId());
            return service.executeAuthenticated(session, new AuthenticatedActors() {
                @Override public UUID tenantFor(AuthenticatedSession who) {
                    assertSame(session, who); events.add("issuer"); return mapped;
                }
                @Override public Actor current(Connection c, UUID tenant, AuthenticatedSession who) {
                    assertSame(business, c); assertEquals(mapped, tenant); assertSame(session, who);
                    events.add("resolve"); return resolved;
                }
            }, COMMAND, KEY, IDS);
        }

        Connection connection() {
            class Tx { Receipt pending; boolean mutated; }
            var tx = new Tx();
            return fake(Connection.class, (p, m, a) -> switch (m.getName()) {
                case "getAutoCommit" -> true;
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "setAutoCommit", "close" -> null;
                case "commit" -> {
                    events.add("commit"); if (tx.pending != null) receipt = tx.pending;
                    effectCommitted |= tx.mutated; yield null;
                }
                case "rollback" -> { events.add("rollback"); tx.pending = null; tx.mutated = false; yield null; }
                case "createStatement" -> throw new UnsupportedOperationException();
                case "prepareStatement" -> {
                    String sql = (String) a[0];
                    if (!sql.contains("pg_catalog")) throw new AssertionError("Unexpected internal SQL");
                    yield fake(PreparedStatement.class, (s, sm, sa) -> switch (sm.getName()) {
                        case "setString" -> { assertEquals(ACTOR.tenant().toString(), sa[1]); yield null; }
                        case "execute" -> { events.add("bind"); yield true; }
                        case "close" -> null;
                        case "executeQuery" -> fake(ResultSet.class, (r, rm, ra) -> switch (rm.getName()) {
                            case "next", "getBoolean" -> true;
                            case "close" -> null;
                            default -> throw new UnsupportedOperationException(rm.getName());
                        });
                        default -> throw new UnsupportedOperationException(sm.getName());
                    });
                }
                case "setClientInfo" -> {
                    if (a[1].equals("mutation")) tx.mutated = true;
                    else tx.pending = pendingCandidate;
                    yield null;
                }
                default -> throw new UnsupportedOperationException(m.getName());
            });
        }

        private Receipt pendingCandidate;
        @Override public void lock(Connection c, UUID tenant) { assertEquals(ACTOR.tenant(), tenant); business = c; events.add("lock"); }
        @Override public Receipt readReceipt(Connection c, ReceiptKey key) { assertSame(business, c); events.add("receipt"); return receipt; }
        @Override public Mutation prepare(Connection c, Actor actor, Command command) throws Precondition {
            assertSame(business, c); events.add("prepare");
            if (precondition != null) throw new Precondition(precondition);
            return write -> {
                assertSame(c, write); events.add("apply"); write.setClientInfo("test", "mutation");
                return new Effect(wrongEffect || command.target() == null ? GENERATED : command.target(), command.version() == null ? 0 : command.version() + 1);
            };
        }
        @Override public void saveReceipt(Connection c, ReceiptKey key, Receipt receipt) throws SQLException {
            assertSame(business, c); events.add("save"); this.key = key; pendingCandidate = receipt; c.setClientInfo("test", "receipt");
        }
        @Override public void success(Connection c, Actor actor, Action action, Effect effect, long policyVersion, RequestIds ids) throws SQLException {
            assertSame(business, c); assertSame(IDS, ids); assertEquals(31, policyVersion); events.add("success");
            if (failSuccessAudit) throw new SQLException("synthetic audit error");
        }
        @Override public void denial(Connection c, Actor actor, Action action, ErrorCode code, long policyVersion, RequestIds ids) throws SQLException {
            denialConnection = c; denialPolicy = policyVersion; assertSame(IDS, ids); events.add("denial:" + code.name());
            if (failDenialAudit) throw new SQLException("synthetic audit error");
        }
    }

    private static <T> T fake(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
    private static UUID id(long n) { return new UUID(0, n); }
}
