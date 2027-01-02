package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.Outcome.ALLOW;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.audit.AuditAccess.*;
import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.audit.AuditHumanSessions.Selected;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

final class AuditAccessTest {
    private static final Instant AT = Instant.parse("2026-12-29T20:00:00Z");
    private static final Criteria CRITERIA = new Criteria(Scope.CURRENT_COMPANY, AT.minusSeconds(3600), AT);
    private record VerifiedHuman(String issuer, String subject) {}
    private record SyntheticAuthenticatedSession(VerifiedHuman human, UUID key) {}
    private static final SyntheticAuthenticatedSession SESSION = new SyntheticAuthenticatedSession(
            new VerifiedHuman("https://audit-issuer.example.invalid", "synthetic-human"), id(2));
    private static final Current CURRENT = new Current(id(1), id(2), id(3), id(4), id(5), id(6), 1, 2, 3);
    private static final UUID OTHER_TENANT = id(70);
    private static final SyntheticAuthenticatedSession OTHER_TENANT_SESSION = new SyntheticAuthenticatedSession(
            new VerifiedHuman("https://another-audit-issuer.example.invalid", SESSION.human().subject()), SESSION.key());
    private static final UUID APPROVAL = id(7);
    private static final ScopedRow A = new ScopedRow(id(1), id(6), id(8), "grant.activate", ALLOW, AT.minusSeconds(60));
    private static final ScopedRow B = new ScopedRow(id(1), id(6), id(9), "grant.revoke", ALLOW, AT.minusSeconds(12));

    @Test void authorizesExactReadBeforeRowsAndReturnsOnlyProjection() {
        var f = new Fixture(); f.records = List.of(A);
        var page = f.read(SESSION, CRITERIA, null, null);
        assertEquals(List.of(new Entry(id(8), "grant.activate", ALLOW, A.occurredAt())), page.entries());
        assertNull(page.nextCursor());
        assertEquals(List.of("current", "READ", "rows", "commit"), f.events);
        assertEquals(21, f.limit);
    }

    @Test void cursorReauthenticatesAndBindsScopeVersionQueryAndPageSize() {
        var f = new Fixture(); f.records = List.of(A, B);
        var handle = f.read(SESSION, CRITERIA, 1, null).nextCursor();
        assertTrue(AuditPageHandles.valid(handle));
        deny(INVALID_REQUEST, () -> f.read(SESSION, CRITERIA, 2, handle));
        var other = new Criteria(Scope.CURRENT_COMPANY, CRITERIA.from().plusSeconds(1), CRITERIA.to());
        deny(INVALID_REQUEST, () -> f.read(SESSION, other, 1, handle));
        f.readVersion = id(22);
        deny(INVALID_REQUEST, () -> f.read(SESSION, CRITERIA, 1, handle));
        f.readDenied = true;
        deny(ACCESS_DENIED, () -> f.read(SESSION, CRITERIA, 1, handle));
        f.readDenied = false; f.readVersion = id(20); f.records = List.of(B);
        var page = f.read(SESSION, CRITERIA, 1, handle);
        assertEquals(new Key(A.occurredAt(), A.id()), f.lastAfter);
        assertEquals(List.of(new Entry(B.id(), B.action(), B.outcome(), B.occurredAt())), page.entries());
        assertNull(page.nextCursor());
        assertEquals(2, f.events.stream().filter("rows"::equals).count());
        f.ticks = Duration.ofSeconds(10).toNanos();
        deny(INVALID_REQUEST, () -> f.read(SESSION, CRITERIA, 1, handle));
    }

    @Test void continuationRequiresOriginalSelectionEvenWithAnExactGrantInTheNewContext() {
        var f = new Fixture();
        var first = new ScopedRow(CURRENT.tenant(), CURRENT.company(), A.id(), A.action(), ALLOW, CRITERIA.from());
        var second = new ScopedRow(CURRENT.tenant(), CURRENT.company(), B.id(), B.action(), ALLOW, CRITERIA.from());
        f.records = List.of(first, second);
        var page = f.read(SESSION, CRITERIA, 1, null);
        assertEquals(List.of(new Entry(first.id(), first.action(), ALLOW, first.occurredAt())), page.entries());
        var cursor = page.nextCursor();
        assertTrue(AuditPageHandles.valid(cursor));

        // Isolate each binding field, keeping the other IDs, epochs and the release identical.
        var anotherAppointment = new Current(CURRENT.tenant(), CURRENT.session(), CURRENT.account(), CURRENT.person(),
                id(71), CURRENT.company(), CURRENT.contextVersion(), CURRENT.accountEpoch(), CURRENT.tenantEpoch());
        var anotherCompany = new Current(CURRENT.tenant(), CURRENT.session(), CURRENT.account(), CURRENT.person(),
                CURRENT.appointment(), id(72), CURRENT.contextVersion(), CURRENT.accountEpoch(), CURRENT.tenantEpoch());
        var anotherTenant = new Current(OTHER_TENANT, CURRENT.session(), CURRENT.account(), CURRENT.person(),
                CURRENT.appointment(), CURRENT.company(), CURRENT.contextVersion(), CURRENT.accountEpoch(), CURRENT.tenantEpoch());
        for (var changed : List.of(anotherAppointment, anotherCompany, anotherTenant)) {
            f.current = changed;
            var who = changed.tenant().equals(OTHER_TENANT) ? OTHER_TENANT_SESSION : SESSION;
            f.events.clear();
            deny(INVALID_REQUEST, () -> f.read(who, CRITERIA, 1, cursor));
            assertEquals(List.of("current", "READ", "rollback"), f.events, changed::toString);
        }

        f.current = CURRENT;
        f.records = List.of(second);
        f.events.clear();
        var next = f.read(SESSION, CRITERIA, 1, cursor);
        assertEquals(new Key(first.occurredAt(), first.id()), f.lastAfter);
        assertEquals(List.of(new Entry(second.id(), second.action(), ALLOW, second.occurredAt())), next.entries());
        assertNull(next.nextCursor());
        assertEquals(List.of("current", "READ", "rows", "commit"), f.events);
    }

    @Test void cursorBindsEffectiveAuthorizationWindowEvenWhenReleaseIdIsUnchanged() {
        var f = new Fixture(); f.records = List.of(A, B);
        var cursor = f.read(SESSION, CRITERIA, 1, null).nextCursor();
        f.events.clear(); f.grantFrom = AT.minusSeconds(20);
        deny(INVALID_REQUEST, () -> f.read(SESSION, CRITERIA, 1, cursor));
        f.grantFrom = AT.minusSeconds(30); f.grantUntil = AT.plusSeconds(20);
        deny(INVALID_REQUEST, () -> f.read(SESSION, CRITERIA, 1, cursor));
        f.grantUntil = AT;
        deny(ACCESS_DENIED, () -> f.read(SESSION, CRITERIA, 1, cursor));
        assertFalse(f.events.contains("rows"));
        assertEquals(1, f.denials.size());
    }

    @Test void validatesHalfOpenBoundedWindowAndRejectsStaleContext() {
        var f = new Fixture();
        for (var window : List.of(new Criteria(null, AT.minusSeconds(10), AT), new Criteria(Scope.CURRENT_COMPANY, AT, AT),
                new Criteria(Scope.CURRENT_COMPANY, AT.minus(Duration.ofDays(31)).minusSeconds(1), AT),
                new Criteria(Scope.CURRENT_COMPANY, AT.minusSeconds(10).plusNanos(1), AT))) {
            deny(INVALID_REQUEST, () -> f.read(SESSION, window, 1, null));
        }
        assertTrue(f.events.isEmpty());
        deny(AUTH_REQUIRED, () -> f.read(null, CRITERIA, 1, null));
        f.current = null;
        deny(CONTEXT_INVALID, () -> f.read(SESSION, CRITERIA, 1, null));
        assertEquals(List.of("current", "rollback"), f.events);
    }

    @Test void issuerMappingAndExactHumanPrecedeBothActions() {
        var f = new Fixture();
        var wrongIssuer = new SyntheticAuthenticatedSession(new VerifiedHuman("https://other.example.invalid", SESSION.human().subject()), SESSION.key());
        deny(ACCESS_DENIED, () -> f.read(wrongIssuer, CRITERIA, null, null));
        deny(ACCESS_DENIED, () -> f.service.requestExport(wrongIssuer, CRITERIA, APPROVAL, "export-01", ApiProtocol.requestIds(null)));
        assertEquals(0, f.borrows);
        var wrongSubject = new SyntheticAuthenticatedSession(new VerifiedHuman(SESSION.human().issuer(), "Synthetic-human"), SESSION.key());
        deny(CONTEXT_INVALID, () -> f.read(wrongSubject, CRITERIA, null, null));
        deny(CONTEXT_INVALID, () -> f.service.requestExport(wrongSubject, CRITERIA, APPROVAL, "export-01", ApiProtocol.requestIds(null)));
        assertEquals(List.of("current", "rollback", "current", "rollback"), f.events);
    }

    @Test void rejectsMalformedPagesIncludingCrossCompanyAndUntrustedAction() {
        var f = new Fixture();
        for (var bad : List.of(new ScopedRow(id(10), id(6), id(8), A.action(), ALLOW, A.occurredAt()),
                new ScopedRow(id(1), id(10), id(8), A.action(), ALLOW, A.occurredAt()),
                new ScopedRow(id(1), id(6), id(8), "context.switch", ALLOW, A.occurredAt()),
                new ScopedRow(id(1), id(6), id(8), A.action(), Outcome.DENY, A.occurredAt()),
                new ScopedRow(id(1), id(6), id(8), A.action(), ALLOW, AT))) {
            f.records = List.of(bad);
            deny(DEPENDENCY_UNAVAILABLE, () -> f.read(SESSION, CRITERIA, 1, null));
        }
        f.records = List.of(B, A);
        deny(DEPENDENCY_UNAVAILABLE, () -> f.read(SESSION, CRITERIA, 1, null));
    }

    @Test void exportNeedsIndependentActionGrantsAndIndependentExactApprovalBeforeAnyReceipt() {
        var f = new Fixture();
        f.exportDenied = true;
        deny(ACCESS_DENIED, f::export);
        assertEquals(List.of("current", "READ", "EXPORT", "rollback"), f.events);
        f.exportDenied = false; f.readDenied = true; f.events.clear();
        deny(ACCESS_DENIED, f::export);
        assertEquals(List.of("current", "READ", "rollback"), f.events);
        f.readDenied = false; f.events.clear(); f.approver = CURRENT.person();
        deny(ACCESS_DENIED, f::export);
        assertEquals(List.of("current", "READ", "EXPORT", "approval", "rollback"), f.events);
        f.approver = id(30); f.wrongApproval = true;
        deny(ACCESS_DENIED, f::export);
        assertEquals(0, f.events.stream().filter("receipt"::equals).count());
    }

    @Test void exportQueuesOneJobAndCriticalAuditWithoutReadingOrDeliveringRows() {
        var f = new Fixture();
        var accepted = f.export();
        assertEquals(f.durable.jobId(), accepted.jobId());
        assertEquals(APPROVAL, f.durable.command().approvalRef());
        assertEquals(id(32), f.durable.command().approvalVersion());
        assertEquals(AuditAccess.PROJECTION, f.durable.command().target().fields());
        assertEquals(List.of("current", "READ", "EXPORT", "approval", "receipt", "queue", "audit", "commit"), f.events);
    }

    @Test void replayRequiresFreshApprovalAndVisibilityAndNeverEnqueuesAgain() {
        var f = new Fixture(); var first = f.export(); f.events.clear();
        assertEquals(first, f.export());
        assertEquals(List.of("current", "READ", "EXPORT", "approval", "receipt", "visible", "commit"), f.events);
        f.visibility = false;
        deny(ACCESS_DENIED, f::export);
        f.visibility = true; f.wrongApproval = true; f.events.clear();
        deny(ACCESS_DENIED, f::export);
        assertFalse(f.events.contains("receipt"));
        f.wrongApproval = false; f.readVersion = id(23);
        deny(IDEMPOTENCY_CONFLICT, f::export);
        assertFalse(f.events.contains("queue"));
    }

    @Test void missingOrExpiredApprovalNeverChecksReceiptAndReplacementGrantIsNotOldApproval() {
        var f = new Fixture();
        f.approvalVersion = null;
        deny(ACCESS_DENIED, f::export);
        assertFalse(f.events.contains("receipt"));
        f.approvalVersion = id(32);
        var original = f.export(); f.events.clear();
        f.approvalExpiresAt = AT;
        deny(ACCESS_DENIED, f::export);
        assertFalse(f.events.contains("receipt"));
        f.approvalExpiresAt = AT.plusSeconds(30); f.approvalVersion = id(33);
        deny(IDEMPOTENCY_CONFLICT, f::export);
        assertFalse(f.events.contains("queue"));
        assertEquals(original.jobId(), f.durable.jobId());
    }

    @Test void revokedAndPendingApprovalNeverReachReceiptsEvenWithEligibleApprover() {
        var f = new Fixture(); var first = f.export();
        for (var state : List.of(ApprovalState.REVOKED, ApprovalState.PENDING)) {
            f.events.clear(); f.approvalState = state;
            deny(ACCESS_DENIED, f::export);
            assertEquals(List.of("current", "READ", "EXPORT", "approval", "rollback"), f.events);
            assertEquals(first.jobId(), f.durable.jobId());
        }
    }

    @Test void approvalEligibilityRequiresExactActiveIndependentEvidence() {
        var f = new Fixture();
        for (var change : List.<java.util.function.UnaryOperator<ApproverEligibility>>of(
                e -> null,
                e -> new ApproverEligibility(id(70), e.target(), e.approvalRef(), e.approvalVersion(), e.authorityRevision(), e.decision(), e.from(), e.until()),
                e -> new ApproverEligibility(e.person(), e.target(), id(70), e.approvalVersion(), e.authorityRevision(), e.decision(), e.from(), e.until()),
                e -> new ApproverEligibility(e.person(), e.target(), e.approvalRef(), id(70), e.authorityRevision(), e.decision(), e.from(), e.until()),
                e -> new ApproverEligibility(e.person(), new Target(e.target().context(), Action.READ, CRITERIA, e.target().fields()), e.approvalRef(), e.approvalVersion(), e.authorityRevision(), e.decision(), e.from(), e.until()),
                e -> new ApproverEligibility(e.person(), e.target(), e.approvalRef(), e.approvalVersion(), null, e.decision(), e.from(), e.until()),
                e -> new ApproverEligibility(e.person(), e.target(), e.approvalRef(), e.approvalVersion(), e.authorityRevision(), Decision.INCOMPLETE, e.from(), e.until()),
                e -> new ApproverEligibility(e.person(), e.target(), e.approvalRef(), e.approvalVersion(), e.authorityRevision(), Decision.DENY, e.from(), e.until()),
                e -> new ApproverEligibility(e.person(), e.target(), e.approvalRef(), e.approvalVersion(), e.authorityRevision(), e.decision(), e.from(), AT))) {
            f.events.clear(); f.eligibilityChange = change;
            deny(ACCESS_DENIED, f::export);
            assertEquals(List.of("current", "READ", "EXPORT", "approval", "rollback"), f.events);
        }
        assertNull(f.durable);
    }

    @Test void staleOrMismatchedVisibilityDoesNotRevealConflictingReceipt() {
        var f = new Fixture(); f.export(); f.readVersion = id(70); // would conflict after a valid visibility check
        for (var change : List.<java.util.function.UnaryOperator<JobVisibility>>of(
                e -> null,
                e -> new JobVisibility(id(72), e.target(), e.authorityRevision(), e.decision(), e.from(), e.until()),
                e -> new JobVisibility(e.jobId(), new Target(e.target().context(), e.target().action(), CRITERIA, java.util.Set.of(Field.ID)), e.authorityRevision(), e.decision(), e.from(), e.until()),
                e -> new JobVisibility(e.jobId(), e.target(), null, e.decision(), e.from(), e.until()),
                e -> new JobVisibility(e.jobId(), e.target(), e.authorityRevision(), Decision.INCOMPLETE, e.from(), e.until()),
                e -> new JobVisibility(e.jobId(), e.target(), e.authorityRevision(), e.decision(), e.from(), AT))) {
            f.events.clear(); f.visibilityChange = change;
            deny(ACCESS_DENIED, f::export);
            assertEquals(List.of("current", "READ", "EXPORT", "approval", "receipt", "visible", "rollback"), f.events);
        }
    }

    @Test void visibilityUsesSavedCriteriaAndNotTheNewRequestsCriteria() {
        var f = new Fixture(); f.export();
        f.visibilityChange = e -> { assertEquals(CRITERIA, e.target().criteria()); return e; };
        var changed = new Criteria(Scope.CURRENT_COMPANY, CRITERIA.from().plusSeconds(1), CRITERIA.to());
        deny(IDEMPOTENCY_CONFLICT, () -> f.service.requestExport(SESSION, changed, APPROVAL,
                "export-01", ApiProtocol.requestIds(null)));
    }

    @Test void foreignReceiptSubjectStopsBeforeVisibilityAndConflict() {
        var f = new Fixture(); var original = f.export(); var cmd = f.durable.command();
        var wrongCompany = new Current(CURRENT.tenant(), CURRENT.session(), CURRENT.account(), CURRENT.person(),
                CURRENT.appointment(), id(80), CURRENT.contextVersion(), CURRENT.accountEpoch(), CURRENT.tenantEpoch());
        f.durable = new Receipt(new Command(new Target(wrongCompany, Action.EXPORT, CRITERIA, AuditAccess.PROJECTION),
                cmd.approvalRef(), cmd.approvalVersion(), cmd.approverPerson(), cmd.readVersion(), cmd.exportVersion(),
                cmd.exportPolicyRevision()), original.jobId());
        f.events.clear();
        deny(ACCESS_DENIED, f::export);
        assertEquals(List.of("current", "READ", "EXPORT", "approval", "receipt", "rollback"), f.events);
    }

    @Test void exportRevisionMustBeAuthoritativeAndReplayedExactly() {
        var f = new Fixture();
        f.policyRevision = null;
        deny(ACCESS_DENIED, f::export);
        f.policyRevision = -1L;
        deny(ACCESS_DENIED, f::export);
        assertFalse(f.events.contains("approval"));
        assertFalse(f.events.contains("receipt"));
        f.policyRevision = 81L;
        var original = f.export();
        assertEquals(81L, f.durable.command().exportPolicyRevision());
        f.events.clear(); f.policyRevision = 82L;
        deny(IDEMPOTENCY_CONFLICT, f::export);
        assertEquals(original.jobId(), f.durable.jobId());
        assertFalse(f.events.contains("queue"));
        assertFalse(f.events.contains("audit"));
    }

    @Test void queueOrCriticalAuditFailureRollsBackAndDoesNotLeaveAReceipt() {
        var f = new Fixture(); f.auditFails = true;
        deny(AUDIT_UNAVAILABLE, f::export);
        assertNull(f.durable);
        assertEquals(List.of("queue", "audit", "rollback"), f.events.subList(f.events.size() - 3, f.events.size()));
        f.auditFails = false; f.queueFails = true; f.events.clear();
        deny(DEPENDENCY_UNAVAILABLE, f::export);
        assertNull(f.durable);
        assertFalse(f.events.contains("audit"));
    }

    @Test void deniedReadAndExportAppendOnlyVerifiedAttributionAfterRollback() {
        var f = new Fixture(); f.readDenied = true;
        deny(ACCESS_DENIED, () -> f.read(SESSION, CRITERIA, 1, null));
        deny(ACCESS_DENIED, f::export); // An export lacking read permission is still an attempted export.
        assertEquals(List.of("current", "READ", "rollback", "current", "READ", "rollback"), f.events);
        for (var action : AuditAccessDenial.AttemptedAction.values()) {
            var event = f.denials.get(action.ordinal());
            assertEquals(new AuditAccessDenial(CURRENT.tenant(), CURRENT.person(), CURRENT.appointment(), action,
                    UUID.fromString(f.correlation.traceId())), event);
            assertEquals("DENY", event.outcome()); assertEquals("ACCESS_DENIED", event.reasonCode());
            assertFalse(event.toString().contains(f.correlation.requestId()));
        }
        assertEquals(2, f.securityBorrows); assertEquals(2, f.securityCommits); assertEquals(0, f.securityRollbacks);
    }

    @Test void invalidContextLookupOrOperationalFailureNeverBecomesAttributedDenial() {
        var f = new Fixture(); f.current = null;
        deny(CONTEXT_INVALID, f::export);
        deny(AUTH_REQUIRED, () -> f.read(null, CRITERIA, 1, null));
        var wrongIssuer = new SyntheticAuthenticatedSession(new VerifiedHuman("https://unknown.example.invalid", "synthetic"), SESSION.key());
        deny(ACCESS_DENIED, () -> f.read(wrongIssuer, CRITERIA, 1, null));
        deny(INVALID_REQUEST, () -> f.service.read(SESSION, CRITERIA, 1, null,
                new ApiProtocol.RequestIds("request", "client-text")));
        f.current = CURRENT; f.auditFails = true;
        deny(AUDIT_UNAVAILABLE, f::export);
        assertEquals(0, f.securityBorrows);
        assertNull(f.durable);
    }

    @Test void denialAppendFailureCannotAuthorizeOrChangePublicDenial() {
        var f = new Fixture(); f.exportDenied = true;
        for (var count : List.of(0, 2)) {
            f.denialCount = count;
            deny(ACCESS_DENIED, f::export);
        }
        f.denialThrows = true; f.healthThrows = true;
        deny(ACCESS_DENIED, f::export);
        assertEquals(3, f.denials.size()); assertEquals(3, f.securityRollbacks);
        assertEquals(3, f.healthFailures); assertEquals(0, f.securityCommits);
        assertFalse(f.events.contains("queue")); assertNull(f.durable);
    }

    private static void deny(ErrorCode expected, Runnable work) {
        var problem = assertThrows(Failure.class, work::run);
        assertEquals(expected, problem.code());
        assertNull(problem.getCause());
    }

    private static UUID id(long n) { return new UUID(0, n); }

    private static final class Fixture implements Authority, Exports {
        private final List<String> events = new ArrayList<>();
        private boolean auto = true;
        private final Connection c = proxy(Connection.class, this::connection);
        private Current current = CURRENT;
        private boolean readDenied, exportDenied, wrongApproval, auditFails, queueFails;
        private boolean visibility = true;
        private UUID approver = id(30), readVersion = id(20), approvalVersion = id(32);
        private Instant approvalExpiresAt = AT.plusSeconds(30);
        private Instant grantFrom = AT.minusSeconds(30), grantUntil = AT.plusSeconds(30);
        private ApprovalState approvalState = ApprovalState.APPROVED;
        private java.util.function.UnaryOperator<ApproverEligibility> eligibilityChange = e -> e;
        private java.util.function.UnaryOperator<JobVisibility> visibilityChange = e -> e;
        private Long policyRevision = 81L;
        private long ticks;
        private Receipt staged, durable;
        private int limit, borrows, securityBorrows, securityRollbacks, securityCommits, healthFailures;
        private boolean securityAuto = true;
        private int denialCount = 1;
        private boolean denialThrows, healthThrows;
        private final List<AuditAccessDenial> denials = new ArrayList<>();
        private final ApiProtocol.RequestIds correlation = ApiProtocol.requestIds("synthetic-client-request");
        private final Connection security = proxy(Connection.class, (p, m, a) -> switch (m.getName()) {
            case "getAutoCommit" -> securityAuto;
            case "setAutoCommit" -> { securityAuto = (boolean) a[0]; yield null; }
            case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
            case "prepareStatement" -> tenantStatement((String) a[0]);
            case "commit" -> { securityCommits++; yield null; }
            case "rollback" -> { securityRollbacks++; yield null; }
            case "close" -> { securityAuto = true; yield null; }
            default -> throw new AssertionError(m.getName());
        });
        private Key lastAfter;
        private List<ScopedRow> records = List.of();
        private final AuditAccess<SyntheticAuthenticatedSession> service = new AuditAccess<>(new TenantTransactions(proxy(DataSource.class, (p, m, a) -> { borrows++; return c; })),
                new AuditHumanSessions<>() {
                     @Override public UUID key(SyntheticAuthenticatedSession verified) { return verified.key(); }
                     @Override public UUID tenantFor(SyntheticAuthenticatedSession verified) {
                         assertTrue(auto, "map verified issuer before borrowing the transaction");
                         if (SESSION.human().issuer().equals(verified.human().issuer())) return CURRENT.tenant();
                         return OTHER_TENANT_SESSION.human().issuer().equals(verified.human().issuer()) ? OTHER_TENANT : null;
                     }
                     @Override public Selected readLocked(Connection conn, SyntheticAuthenticatedSession verified, UUID tenant) {
                         same(conn); events.add("current");
                         var expected = OTHER_TENANT.equals(tenant) ? OTHER_TENANT_SESSION : SESSION;
                         if (!expected.equals(verified) || current == null) return null;
                         assertEquals(current.tenant(), tenant);
                         return new Selected(current.tenant(), current.session(), current.account(), current.person(),
                                 current.appointment(), current.company(), current.contextVersion(), current.accountEpoch(), current.tenantEpoch(), AT);
                     }
                 }, this,
                (conn, target, after, max) -> { same(conn); events.add("rows"); assertEquals(Action.READ, target.action());
                    limit = max; lastAfter = after; return records; },
                new AuditPageHandles(4, Duration.ofSeconds(10), () -> ticks), this,
                (conn, effect, ids) -> { same(conn); events.add("audit"); assertEquals(staged, effect);
                    if (auditFails) throw new SQLException("synthetic log failure"); return 1; },
                 new TenantTransactions(proxy(DataSource.class, (p, m, a) -> {
                     assertTrue(auto, "security transaction must borrow after business connection closes");
                     assertEquals("rollback", events.getLast()); securityBorrows++; return security;
                 })), (conn, event) -> {
                     assertSame(security, conn); assertFalse(securityAuto); denials.add(event);
                     if (denialThrows) throw new SQLException("synthetic denial audit failure");
                     return denialCount;
                 }, () -> { healthFailures++; if (healthThrows) throw new IllegalStateException("synthetic monitor failure"); });

        Page read(SyntheticAuthenticatedSession who, Criteria window, Integer size, String cursor) {
            return service.read(who, window, size, cursor, correlation);
        }
        Accepted export() { return service.requestExport(SESSION, CRITERIA, APPROVAL, "export-01", correlation); }

        private PreparedStatement tenantStatement(String sql) {
            assertTrue(sql.contains("oa.tenant_id"));
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "executeQuery" -> proxy(ResultSet.class, (r, op, args) -> switch (op.getName()) {
                    case "next", "getBoolean" -> true;
                    case "close" -> null;
                    default -> throw new AssertionError(op.getName());
                });
                case "setString" -> { assertEquals(CURRENT.tenant().toString(), a[1]); yield null; }
                case "execute" -> true;
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
        private void same(Connection conn) { assertSame(c, conn); assertFalse(auto); }

        @Override public Grant find(Connection conn, Target target, Instant at) {
            same(conn); events.add(target.action().name());
            assertEquals(current, target.context()); assertEquals(CRITERIA.scope(), target.criteria().scope());
            assertEquals(AuditAccess.PROJECTION, target.fields()); assertEquals(AT, at);
            boolean reading = target.action() == Action.READ;
            return new Grant(target, "R19", reading ? readVersion : id(21), true, reading ? readDenied : exportDenied,
                    grantFrom, grantUntil, reading ? null : policyRevision);
        }
        @Override public Approval approval(Connection conn, UUID ref, Target target, Instant at) {
            same(conn); events.add("approval");
            var eligibility = eligibilityChange.apply(new ApproverEligibility(approver, target, ref, approvalVersion,
                    id(39), Decision.ALLOW, AT.minusSeconds(30), AT.plusSeconds(30)));
            return new Approval(wrongApproval ? id(31) : ref, target, approvalVersion, approver, approvalState,
                    AT.minusSeconds(30), approvalExpiresAt, eligibility);
        }
        @Override public JobVisibility visibility(Connection conn, Target target, UUID job, Instant at) {
            same(conn); events.add("visible");
            return visibilityChange.apply(new JobVisibility(job, target, id(41), visibility ? Decision.ALLOW : Decision.DENY,
                    AT.minusSeconds(30), AT.plusSeconds(30)));
        }
        @Override public Receipt lockAndFind(Connection conn, Current ctx, String key) {
            same(conn); events.add("receipt"); assertEquals(CURRENT, ctx); assertEquals("export-01", key); return durable;
        }
        @Override public int insertQueuedJobAndReceipt(Connection conn, Current ctx, String key, Receipt effect) {
            same(conn); events.add("queue"); staged = effect; return queueFails ? 0 : 1;
        }
        private Object connection(Object p, java.lang.reflect.Method m, Object[] a) {
            return switch (m.getName()) {
                case "getAutoCommit" -> auto;
                case "setAutoCommit" -> { auto = (boolean) a[0]; yield null; }
                case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                case "prepareStatement" -> proxy(PreparedStatement.class, (x, method, args) -> switch (method.getName()) {
                    case "executeQuery" -> proxy(ResultSet.class, (r, rmethod, ra) -> switch (rmethod.getName()) {
                        case "next", "getBoolean" -> true;
                        case "close" -> null;
                        default -> throw new AssertionError(rmethod.getName());
                    });
                    case "setString", "close" -> null;
                    case "execute" -> true;
                    default -> throw new AssertionError(method.getName());
                });
                case "commit" -> { events.add("commit"); if (staged != null) durable = staged; staged = null; yield null; }
                case "rollback" -> { events.add("rollback"); staged = null; yield null; }
                case "close" -> { auto = true; yield null; }
                default -> throw new AssertionError(m.getName());
            };
        }
    }

    private static <T> T proxy(Class<T> t, InvocationHandler h) { return t.cast(Proxy.newProxyInstance(t.getClassLoader(), new Class<?>[]{t}, h)); }
}
