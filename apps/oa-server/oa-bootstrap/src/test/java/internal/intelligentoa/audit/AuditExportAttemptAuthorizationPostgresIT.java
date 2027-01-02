package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static internal.intelligentoa.audit.AuditExportExecution.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Real JDBC/SQL, synthetic authority and service proof only. No Worker or artifact. */
@EnabledIfEnvironmentVariable(named = "OA_PM55_NATIVE_ATTEMPT_AUTHORIZATION", matches = "disposable-pg17-only")
class AuditExportAttemptAuthorizationPostgresIT {
    private static final String DATABASE = "pm55_attempt_auth_fixture", OWNER = "pm55_attempt_auth_owner";
    private static final UUID TENANT = fixtureId(1);
    private static final Current REQUESTER = new Current(TENANT, fixtureId(10), fixtureId(6), fixtureId(5),
            fixtureId(7), fixtureId(2), 3, 7, 9);
    private static final VerifiedWorker SERVICE_PROOF = new VerifiedWorker(TENANT, fixtureId(61), fixtureId(62));
    private static final Instant FIRST = Instant.parse("2026-01-01T12:00:00.123456Z");

    @Test void revokedOriginalExportLeavesLiveAttemptUnspentWhileIndependentControlConsumes() throws Exception {
        var tx = new TenantTransactions(source(), AuditExportAttemptAuthorizationPostgresIT::checkConnection);
        var jobs = new JdbcAuditExportJobs();
        var audit = new JdbcAuditExportQueuedAudit();
        var store = new JdbcAuditExportAttemptStore();
        var attempts = new JdbcAuditExportAttempts(store);
        // Same original requester, distinct exact criteria and independent approvals/grant identities.
        var denied = new Scenario(20, FIRST);
        var control = new Scenario(40, FIRST.plusSeconds(3_600));

        tx.run(TENANT, c -> {
            var at = dbNow(c);
            for (var s : List.of(denied, control)) {
                assertFalse(s.exportRevoked);
                requireExactGrant(s.grant(s.export(), at), s.export(), at);
                assertEquals(1, jobs.insertQueuedJobAndReceipt(c, REQUESTER, "pm55-exec-auth-" + s.job(), s.receipt));
                assertEquals(1, audit.recordQueued(c, s.receipt, new RequestIds("synthetic-exec-auth", s.trace.toString())));
            }
            return null;
        });
        var window = tx.run(TENANT, c -> {
            var at = dbNow(c);
            var lease = new Window(at.minusSeconds(10), at.plusSeconds(240));
            seedAttempt(c, denied, lease);
            seedAttempt(c, control, lease);
            return lease;
        });

        tx.run(TENANT, observer -> {
            // This connection observes committed rows and is never used for either execution.
            var observerPid = scalar(observer, "select pg_backend_pid()::text");
            var queueBefore = queueSnapshot(observer);
            var deniedBefore = state(observer, denied);
            var controlBefore = state(observer, control);
            assertAvailable(deniedBefore);
            assertAvailable(controlBefore);
            assertCounts(observer, "2/2/2/0");

            // Only the original requester's exact independent EXPORT permission changes after enqueue.
            // READ, scope, revisions, live requester, service proof, approval and visibility are not withdrawn.
            denied.exportRevoked = true;
            var at = dbNow(observer);
            var revoked = denied.grant(denied.export(), at);
            assertEquals(denied.command().exportVersion(), revoked.version());
            assertEquals(denied.command().exportPolicyRevision(), revoked.policyRevision().longValue());
            assertTrue(revoked.explicitDeny());
            requireExactGrant(denied.grant(denied.read(), at), denied.read(), at);
            AuditExportEvidence.requireApproval(denied.approvalEvidence(at), denied.command().approvalRef(), denied.export(), at);
            AuditExportEvidence.requireVisibility(denied.visibilityEvidence(at), denied.export(), denied.job(), at);

            var candidate = execution(tx, attempts, store, denied, window, observerPid);
            assertEquals(ACCESS_DENIED, assertThrows(Failure.class,
                    () -> candidate.run(SERVICE_PROOF, denied.job(), denied.attempt)).code());
            assertEquals(List.of("attempt", "requester", "service", "READ", "EXPORT_DENY"), denied.steps);
            assertEquals(deniedBefore, state(observer, denied));
            assertEquals(controlBefore, state(observer, control));
            assertEquals(queueBefore, queueSnapshot(observer));
            assertCounts(observer, "2/2/2/0");
            System.out.println("ATTEMPT_AUTH_IT revoked locked_exact_live_attempt=true original_read=ALLOW original_export=EXPLICIT_DENY result=ACCESS_DENIED stage=0 cas=0 attempt=AVAILABLE consumed_at=null same_row_and_xmin=true queue_audit_unchanged=true");

            execution(tx, attempts, store, control, window, observerPid).run(SERVICE_PROOF, control.job(), control.attempt);
            assertEquals(List.of("attempt", "requester", "service", "READ", "EXPORT_ALLOW", "approval", "visibility", "stage", "cas=1"),
                    control.steps);
            var committed = state(observer, control);
            assertEquals("CONSUMED", committed.state());
            assertNotNull(committed.consumedAt());
            assertTrue(active(window.from(), window.deadline(), committed.consumedAt()));
            assertNotEquals(controlBefore.rowXid(), committed.rowXid());
            assertEquals(deniedBefore, state(observer, denied));
            assertEquals(queueBefore, queueSnapshot(observer));
            assertCounts(observer, "2/2/2/1");
            System.out.println("ATTEMPT_AUTH_IT control distinct_exact_attempt=true stage_stub=1 v016_cas=1 independent_connection=CONSUMED denied_still_unchanged=true queue_audit_unchanged=true counts=2/2/2/1");
            return null;
        });
    }

    private static AuditExportExecution execution(TenantTransactions tx, JdbcAuditExportAttempts attempts,
            JdbcAuditExportAttemptStore store, Scenario s, Window window, String observerPid) {
        return new AuditExportExecution(tx, (c, worker, job, attempt) -> {
            assertNotEquals(observerPid, scalar(c, "select pg_backend_pid()::text"));
            var locked = attempts.lock(c, worker, job, attempt);
            assertEquals(new Attempt(s.attempt, SERVICE_PROOF, s.receipt, window.from(), window.until()), locked);
            s.steps.add("attempt");
            return locked;
        }, (c, original) -> {
            assertEquals(REQUESTER, original);
            var at = dbNow(c);
            assertTrue(active(window.from(), window.deadline(), at));
            s.steps.add("requester");
            return new LiveRequester(original, at, window.deadline());
        }, s, (c, worker, job, attempt, target, at) -> {
            assertEquals(SERVICE_PROOF, worker);
            assertEquals(s.job(), job);
            assertEquals(s.attempt, attempt);
            assertEquals(s.export(), target);
            assertTrue(active(window.from(), window.until(), at));
            s.steps.add("service");
            return new WorkerPermission(worker, job, attempt, target, Purpose.GENERATE_FIXED_METADATA,
                    fixtureId(63), Decision.ALLOW, window.from(), window.until());
        }, (c, job, attempt, target, deadline) -> {
            assertFalse(s.exportRevoked, "revoked attempt must not reach stage");
            assertEquals(s.job(), job);
            assertEquals(s.attempt, attempt);
            assertEquals(s.export(), target);
            assertEquals(window.deadline(), deadline);
            assertTrue(dbNow(c).isBefore(deadline));
            assertAvailable(state(c, s));
            s.steps.add("stage");
            return 1; // In-memory observation only. No export, file, or staged SQL write.
        }, (c, worker, job, attempt, deadline) -> {
            assertFalse(s.exportRevoked, "revoked attempt must not reach V016");
            assertEquals("stage", s.steps.getLast());
            var changed = store.consume(c, worker, job, attempt, deadline);
            s.steps.add("cas=" + changed);
            return changed;
        });
    }

    private static final class Scenario implements Authority {
        final Receipt receipt;
        final UUID attempt, trace, eligibilityRevision, visibilityRevision;
        final List<String> steps = new ArrayList<>();
        boolean exportRevoked;

        Scenario(int base, Instant from) {
            var target = new Target(REQUESTER, Action.EXPORT, new Criteria(Scope.CURRENT_COMPANY, from, from.plusSeconds(3_600)), PROJECTION);
            var command = new Command(target, fixtureId(base + 3), fixtureId(base + 4), fixtureId(8),
                    fixtureId(base + 5), fixtureId(base + 6), 6_000_000_042L + base);
            receipt = new Receipt(command, fixtureId(base));
            attempt = fixtureId(base + 1);
            trace = fixtureId(base + 2);
            eligibilityRevision = fixtureId(base + 7);
            visibilityRevision = fixtureId(base + 8);
        }

        Command command() { return receipt.command(); }
        UUID job() { return receipt.jobId(); }
        Target export() { return command().target(); }
        Target read() { return new Target(REQUESTER, Action.READ, export().criteria(), PROJECTION); }

        Grant grant(Target target, Instant at) {
            boolean isExport = target.action() == Action.EXPORT;
            assertEquals(isExport ? export() : read(), target);
            return new Grant(target, "R19", isExport ? command().exportVersion() : command().readVersion(),
                    true, isExport && exportRevoked, at.minusSeconds(10), at.plusSeconds(300),
                    isExport ? command().exportPolicyRevision() : null);
        }

        @Override public Grant find(Connection c, Target target, Instant at) {
            var proof = grant(target, at);
            steps.add(target.action() == Action.READ ? "READ" : proof.explicitDeny() ? "EXPORT_DENY" : "EXPORT_ALLOW");
            return proof;
        }

        Approval approvalEvidence(Instant at) {
            var eligible = new ApproverEligibility(command().approverPerson(), export(), command().approvalRef(),
                    command().approvalVersion(), eligibilityRevision, Decision.ALLOW, at.minusSeconds(10), at.plusSeconds(300));
            return new Approval(command().approvalRef(), export(), command().approvalVersion(), command().approverPerson(),
                    ApprovalState.APPROVED, at.minusSeconds(10), at.plusSeconds(300), eligible);
        }

        @Override public Approval approval(Connection c, UUID ref, Target target, Instant at) {
            assertEquals(command().approvalRef(), ref);
            assertEquals(export(), target);
            steps.add("approval");
            return approvalEvidence(at);
        }

        JobVisibility visibilityEvidence(Instant at) {
            return new JobVisibility(job(), export(), visibilityRevision, Decision.ALLOW, at.minusSeconds(10), at.plusSeconds(300));
        }

        @Override public JobVisibility visibility(Connection c, Target target, UUID job, Instant at) {
            assertEquals(export(), target);
            assertEquals(job(), job);
            steps.add("visibility");
            return visibilityEvidence(at);
        }
    }

    private static void seedAttempt(Connection c, Scenario s, Window w) throws SQLException {
        try (var q = c.prepareStatement("""
                insert into ops.audit_export_attempt (tenant_id, job_id, attempt_id, service_id, authentication_revision,
                    state, available_from, available_until) values (?, ?, ?, ?, ?, 'AVAILABLE', ?, ?)
                """)) {
            bindAttempt(q, s);
            q.setObject(4, SERVICE_PROOF.service());
            q.setObject(5, SERVICE_PROOF.authenticationRevision());
            q.setObject(6, w.from().atOffset(ZoneOffset.UTC));
            q.setObject(7, w.until().atOffset(ZoneOffset.UTC));
            assertEquals(1, q.executeUpdate());
        }
    }

    private static void bindAttempt(java.sql.PreparedStatement q, Scenario s) throws SQLException {
        q.setObject(1, TENANT);
        q.setObject(2, s.job());
        q.setObject(3, s.attempt);
    }

    private static Row state(Connection c, Scenario s) throws SQLException {
        try (var q = c.prepareStatement("""
                select state, consumed_at, xmin::text, to_jsonb(a)::text from ops.audit_export_attempt a
                 where tenant_id = ? and job_id = ? and attempt_id = ?
                """)) {
            bindAttempt(q, s);
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                var at = r.getObject(2, OffsetDateTime.class);
                var result = new Row(r.getString(1), at == null ? null : at.toInstant(), r.getString(3), r.getString(4));
                assertFalse(r.next());
                return result;
            }
        }
    }

    private static void assertAvailable(Row row) {
        assertEquals("AVAILABLE", row.state());
        assertNull(row.consumedAt());
    }

    private static String queueSnapshot(Connection c) throws SQLException {
        return scalar(c, """
                select jsonb_build_array(
                    (select jsonb_agg(jsonb_build_array(xmin::text, to_jsonb(j)) order by id) from ops.audit_export_job j),
                    (select jsonb_agg(jsonb_build_array(xmin::text, to_jsonb(a)) order by id) from ops.audit_record a))::text
                """);
    }

    private static void assertCounts(Connection c, String expected) throws SQLException {
        assertEquals(expected, scalar(c, """
                select (select count(*) from ops.audit_export_job where status = 'QUEUED') || '/' ||
                       (select count(*) from ops.audit_record where stream_key = 'audit-export-queue-v1') || '/' ||
                       (select count(*) from ops.audit_export_attempt) || '/' ||
                       (select count(*) from ops.audit_export_attempt where state = 'CONSUMED')
                """));
    }

    private static Instant dbNow(Connection c) throws SQLException {
        try (var q = c.createStatement(); var r = q.executeQuery("select clock_timestamp()")) {
            assertTrue(r.next());
            return r.getObject(1, OffsetDateTime.class).toInstant();
        }
    }

    private static String scalar(Connection c, String sql) throws SQLException {
        try (var q = c.createStatement(); var r = q.executeQuery(sql)) {
            assertTrue(r.next());
            var result = r.getString(1);
            assertFalse(r.next());
            return result;
        }
    }

    private static void checkConnection(Connection c) throws SQLException {
        assertEquals("true", scalar(c, """
                select (current_user = session_user and current_user = 'pm55_attempt_auth_owner'
                        and current_database() = 'pm55_attempt_auth_fixture'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_stat_ssl where pid = pg_backend_pid())
                        and current_setting('server_version_num')::integer = 170012
                        and exists (select from pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                        and not pg_has_role('oa_runtime', current_user, 'MEMBER')
                        and not has_any_column_privilege('oa_runtime', 'ops.audit_export_attempt', 'SELECT,INSERT,UPDATE,REFERENCES')
                        and not has_function_privilege('oa_runtime', 'ops.has_audit_export_queue_proof(uuid,uuid)', 'EXECUTE')
                        and not has_function_privilege('oa_runtime',
                            'ops.consume_audit_export_attempt(uuid,uuid,uuid,uuid,uuid,timestamptz)', 'EXECUTE'))::text
                """));
    }

    private static PGSimpleDataSource source() throws Exception {
        var dir = Path.of(System.getenv("OA_PM55_ATTEMPT_AUTHORIZATION_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm55-auth-tmp-"));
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
        return pg;
    }

    private static UUID fixtureId(int last) {
        return UUID.fromString("3a550000-0000-4000-8000-0000000000%02d".formatted(last));
    }

    private record Row(String state, Instant consumedAt, String rowXid, String document) {}
    private record Window(Instant from, Instant until) {
        Instant deadline() { return until.minusSeconds(5); }
    }
}
