package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static internal.intelligentoa.audit.AuditExportExecution.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.UnaryOperator;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

final class AuditExportExecutionTest {
    private static final Instant AT = Instant.parse("2026-12-30T20:00:00Z"), LO = AT.minusSeconds(60), HI = AT.plusSeconds(60);
    private static final UUID JOB = id(10), ATTEMPT = id(11), REF = id(12), APPROVAL = id(13), APPROVER = id(14);
    private static final VerifiedWorker WORKER = new VerifiedWorker(id(1), id(16), id(17));
    private static final Current CURRENT = new Current(id(1), id(2), id(3), id(4), id(5), id(6), 7, 8, 9);
    private static final Target TARGET = new Target(CURRENT, Action.EXPORT, new Criteria(Scope.CURRENT_COMPANY, LO, AT), PROJECTION);
    private static final Receipt RECEIPT = new Receipt(new Command(TARGET, REF, APPROVAL, APPROVER, id(21), id(22), 23L), JOB);

    @Test void exactServiceAndLiveHumanProofPrecedeSingleProtectedStepAndCommit() {
        var f = new Fixture(); f.run();
        assertEquals(List.of("attempt", "human", "worker", "READ", "EXPORT", "approval", "visibility", "stage", "consume", "commit"), f.steps);
        assertTrue(f.consumed);
        f.steps.clear(); denied(f);
        assertEquals(List.of("attempt", "rollback"), f.steps);
    }

    @Test void crossTenantOrWrongAttemptNeverReachesHumanOrData() {
        for (var change : List.<UnaryOperator<Attempt>>of(a -> null,
                a -> new Attempt(id(40), WORKER, RECEIPT, LO, HI),
                a -> new Attempt(ATTEMPT, new VerifiedWorker(id(2), id(16), id(17)), RECEIPT, LO, HI),
                a -> new Attempt(ATTEMPT, WORKER, new Receipt(RECEIPT.command(), id(40)), LO, HI))) {
            var f = new Fixture(); f.attempt = change; denied(f);
            assertEquals(List.of("attempt", "rollback"), f.steps);
        }
    }

    @Test void expiredAttemptOrRevokedOrChangedSessionCannotReachWorkerOrData() {
        for (var context : List.of(new LiveRequester(null, AT, HI),
                new LiveRequester(new Current(id(1), id(2), id(3), id(4), id(5), id(6), 7, 9, 9), AT, HI),
                new LiveRequester(new Current(id(1), id(2), id(3), id(4), id(5), id(99), 8, 8, 9), AT, HI),
                new LiveRequester(CURRENT, AT, AT), new LiveRequester(CURRENT, HI, HI.plusSeconds(1)))) {
            var f = new Fixture(); f.human = context; denied(f);
            assertEquals(List.of("attempt", "human", "rollback"), f.steps);
        }
    }

    @Test void servicePermissionMustMatchIdentityPurposeAttemptJobAndCurrentPolicy() {
        for (var change : List.<UnaryOperator<WorkerPermission>>of(p -> null,
                p -> new WorkerPermission(new VerifiedWorker(id(1), id(16), id(70)), JOB, ATTEMPT, TARGET, p.purpose(), id(25), Decision.ALLOW, LO, HI),
                p -> new WorkerPermission(WORKER, JOB, ATTEMPT, TARGET, null, id(25), Decision.ALLOW, LO, HI),
                p -> new WorkerPermission(WORKER, id(71), ATTEMPT, TARGET, p.purpose(), id(25), Decision.ALLOW, LO, HI),
                p -> new WorkerPermission(WORKER, JOB, id(71), TARGET, p.purpose(), id(25), Decision.ALLOW, LO, HI),
                p -> new WorkerPermission(WORKER, JOB, ATTEMPT, TARGET, p.purpose(), id(25), Decision.DENY, LO, HI),
                p -> new WorkerPermission(WORKER, JOB, ATTEMPT, TARGET, p.purpose(), id(25), Decision.ALLOW, LO, AT))) {
            var f = new Fixture(); f.permission = change; denied(f);
            assertEquals(List.of("attempt", "human", "worker", "rollback"), f.steps);
        }
    }

    @Test void authorizationAndApprovalMustStillMatchSavedRevisionsBeforeStaging() {
        var f = new Fixture(); f.grantDenied = true; denied(f); assertFalse(f.steps.contains("approval"));
        f.grantDenied = false; f.exportPolicyRevision = 24L; f.steps.clear(); denied(f); assertFalse(f.steps.contains("approval"));
        f.exportPolicyRevision = 23L; f.approvalRevision = id(52); f.steps.clear(); denied(f); assertFalse(f.steps.contains("visibility"));
        f.approvalRevision = APPROVAL; f.approvalState = ApprovalState.REVOKED; f.steps.clear(); denied(f); assertFalse(f.steps.contains("visibility"));
        f.approvalState = ApprovalState.APPROVED; f.visibility = Decision.DENY; f.steps.clear(); denied(f);
        assertFalse(f.steps.contains("stage")); assertFalse(f.consumed);
    }

    @Test void stagingReceivesEarliestDeadlineIncludingIndependentApproverEligibility() {
        var f = new Fixture();
        f.human = new LiveRequester(CURRENT, AT, AT.plusSeconds(20));
        f.eligibilityUntil = AT.plusSeconds(10);
        f.run();
        assertEquals(AT.plusSeconds(10), f.stageDeadline);
    }

    @Test void stagingFailurePoisonsTransactionAndNeverConsumesAttempt() {
        for (int result : List.of(-1, 0, 2)) {
            var f = new Fixture(); f.stageResult = result;
            var ex = assertThrows(Failure.class, f::run); assertEquals(DEPENDENCY_UNAVAILABLE, ex.code()); assertNull(ex.getCause());
            assertEquals(List.of("stage", "rollback"), f.steps.subList(f.steps.size() - 2, f.steps.size()));
            assertFalse(f.consumed);
        }
    }

    @Test void unsuccessfulFinalConsumeRollsBackStagedEffectAndDoesNotSpendAttempt() {
        for (int count : List.of(-1, 0, 2)) {
            var f = new Fixture(); f.consumeResult = count;
            assertEquals(DEPENDENCY_UNAVAILABLE, assertThrows(Failure.class, f::run).code());
            assertEquals(List.of("stage", "consume", "rollback"), f.steps.subList(f.steps.size() - 3, f.steps.size()));
            assertFalse(f.consumed); assertFalse(f.staged);
        }
    }

    @Test void jdbcConsumeAtExclusiveDeadlineRollsBackEvenWhileLeaseIsStillActive() {
        var deadline = AT.plusSeconds(10);
        for (var atDeadline : List.of(false, true)) {
            var f = new Fixture();
            f.eligibilityUntil = deadline;
            f.consumeDbTime = atDeadline ? deadline : deadline.minusNanos(1_000);
            if (atDeadline) {
                var error = assertThrows(Failure.class, f::run);
                assertEquals(DEPENDENCY_UNAVAILABLE, error.code());
                assertNull(error.getCause());
            } else {
                f.run();
            }
            assertEquals(deadline, f.stageDeadline);
            assertEquals(List.of("attempt", "human", "worker", "READ", "EXPORT", "approval", "visibility",
                    "stage", "consume", "jdbc-consume", atDeadline ? "rollback" : "commit"), f.steps);
            assertEquals(!atDeadline, f.consumed);
            assertFalse(f.staged);
        }
    }

    private static void denied(Fixture f) {
        var ex = assertThrows(Failure.class, f::run); assertEquals(ACCESS_DENIED, ex.code()); assertNull(ex.getCause());
        assertFalse(f.steps.contains("stage"));
    }
    private static UUID id(long value) { return new UUID(0, value); }
    private static <T> T proxy(Class<T> type, InvocationHandler body) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, body));
    }

    private static final class Fixture implements Authority {
        final List<String> steps = new ArrayList<>();
        final Connection c = proxy(Connection.class, this::connection);
        boolean auto = true, grantDenied, staged, spent, consumed;
        int stageResult = 1, consumeResult = 1;
        long exportPolicyRevision = 23L;
        UUID approvalRevision = APPROVAL;
        ApprovalState approvalState = ApprovalState.APPROVED;
        Decision visibility = Decision.ALLOW;
        LiveRequester human = new LiveRequester(CURRENT, AT, HI);
        Instant eligibilityUntil = HI, stageDeadline, consumeDbTime;
        final JdbcAuditExportAttemptStore attemptStore = new JdbcAuditExportAttemptStore();
        UnaryOperator<Attempt> attempt = a -> a;
        UnaryOperator<WorkerPermission> permission = p -> p;
        final AuditExportExecution service = new AuditExportExecution(new TenantTransactions(proxy(DataSource.class, (p,m,a) -> c)),
                (conn, w, j, a) -> { hit(conn, "attempt"); assertEquals(WORKER, w); assertEquals(JOB, j); assertEquals(ATTEMPT, a);
                    return consumed ? null : attempt.apply(new Attempt(a, w, RECEIPT, LO, HI)); },
                (conn, ref) -> { hit(conn, "human"); assertEquals(CURRENT, ref); return human; }, this,
                (conn, w, j, a, target, at) -> { hit(conn, "worker"); assertEquals(AT, at);
                    return permission.apply(new WorkerPermission(w, j, a, target, Purpose.GENERATE_FIXED_METADATA, id(25), Decision.ALLOW, LO, HI)); },
                (conn, j, a, target, deadline) -> { hit(conn, "stage"); assertEquals(JOB, j); assertEquals(ATTEMPT, a); assertEquals(TARGET, target);
                    stageDeadline = deadline; staged = true; if (stageResult == -1) throw new SQLException("synthetic failure"); return stageResult; },
                 (conn, worker, j, a, deadline) -> {
                     hit(conn, "consume"); assertTrue(staged); assertEquals(WORKER, worker); assertEquals(JOB, j);
                     assertEquals(ATTEMPT, a); assertEquals(stageDeadline, deadline);
                     if (consumeDbTime != null) return attemptStore.consume(conn, worker, j, a, deadline);
                     if (consumeResult == -1) throw new SQLException("synthetic consumption failure");
                     spent = consumeResult == 1;
                     return consumeResult;
                 });
        void run() { service.run(WORKER, JOB, ATTEMPT); }
        void hit(Connection conn, String label) { assertSame(c, conn); assertFalse(auto); steps.add(label); }
        @Override public Grant find(Connection conn, Target target, Instant at) {
            hit(conn, target.action().name()); boolean read = target.action() == Action.READ;
            assertEquals(TARGET.criteria(), target.criteria()); assertEquals(CURRENT, target.context()); assertEquals(AT, at);
            return new Grant(target, "R19", id(read ? 21 : 22), true, grantDenied, LO, HI, read ? null : exportPolicyRevision);
        }
        @Override public Approval approval(Connection conn, UUID ref, Target target, Instant at) {
            hit(conn, "approval"); assertEquals(REF, ref); assertEquals(TARGET, target); assertEquals(AT, at);
            return new Approval(ref, target, approvalRevision, APPROVER, approvalState, LO, HI,
                    new ApproverEligibility(APPROVER, target, ref, approvalRevision, id(27), Decision.ALLOW, LO, eligibilityUntil));
        }
        @Override public JobVisibility visibility(Connection conn, Target target, UUID job, Instant at) {
            hit(conn, "visibility"); assertEquals(TARGET, target); assertEquals(JOB, job); assertEquals(AT, at);
            return new JobVisibility(job, target, id(28), visibility, LO, HI);
        }
        Object connection(Object p, java.lang.reflect.Method m, Object[] a) {
            return switch (m.getName()) {
                case "getAutoCommit" -> auto;
                case "setAutoCommit" -> { auto = (boolean)a[0]; yield null; }
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> ((String) a[0]).contains("ops.consume_audit_export_attempt(")
                        ? consumeStatement() : proxy(PreparedStatement.class, (q, method, args) -> switch (method.getName()) {
                    case "setString", "close" -> null;
                    case "execute" -> true;
                    case "executeQuery" -> proxy(ResultSet.class, (r, rm, ra) -> switch (rm.getName()) {
                        case "next", "getBoolean" -> true;
                        case "close" -> null;
                        default -> throw new AssertionError(rm.getName());
                    });
                    default -> throw new AssertionError(method.getName());
                });
                case "commit" -> { steps.add("commit"); consumed |= spent; staged = false; spent = false; yield null; }
                case "rollback" -> { steps.add("rollback"); staged = false; spent = false; yield null; }
                case "close" -> { auto = true; yield null; }
                default -> throw new AssertionError(m.getName());
            };
        }
        PreparedStatement consumeStatement() {
            var binds = new HashMap<Integer, Object>();
            return proxy(PreparedStatement.class, (q, method, args) -> switch (method.getName()) {
                case "setObject" -> { binds.put((Integer) args[0], args[1]); yield null; }
                case "executeQuery" -> {
                    hit(c, "jdbc-consume");
                    assertTrue(staged);
                    assertEquals(Map.of(1, WORKER.tenant(), 2, JOB, 3, ATTEMPT, 4, WORKER.service(),
                            5, WORKER.authenticationRevision(), 6, eligibilityUntil.atOffset(ZoneOffset.UTC)), binds);
                    // Model only the exclusive-time scalar response; this proxy does not run the SQL.
                    var boundDeadline = ((OffsetDateTime) binds.get(6)).toInstant();
                    spent = consumeDbTime.isBefore(boundDeadline);
                    var rows = new int[]{1};
                    yield proxy(ResultSet.class, (r, rm, ra) -> switch (rm.getName()) {
                        case "next" -> rows[0]-- > 0;
                        case "getInt" -> spent ? 1 : 0;
                        case "wasNull" -> false;
                        case "close" -> null;
                        default -> throw new AssertionError(rm.getName());
                    });
                }
                case "close" -> null;
                default -> throw new AssertionError(method.getName());
            });
        }
    }
}
