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
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Disposable owner-only fixture. All authority and worker identity inputs are synthetic; no export is produced. */
@EnabledIfEnvironmentVariable(named = "OA_PM55_NATIVE_ATTEMPT", matches = "disposable-pg17-only")
class AuditExportAttemptPostgresIT {
    private static final String DATABASE = "pm55_attempt_fixture", OWNER = "pm55_attempt_owner";
    private static final UUID TENANT = fixtureId(1), JOB = fixtureId(31), ATTEMPT = fixtureId(32),
            NO_AUDIT_JOB = fixtureId(33), NO_AUDIT_ATTEMPT = fixtureId(34);
    private static final VerifiedWorker WORKER = new VerifiedWorker(TENANT, fixtureId(35), fixtureId(36));
    private static final Current REQUESTER = new Current(TENANT, fixtureId(10), fixtureId(6), fixtureId(5),
            fixtureId(7), fixtureId(2), 3, 7, 9);
    private static final Criteria CRITERIA = new Criteria(Scope.CURRENT_COMPANY,
            Instant.parse("2026-01-01T12:00:00.123456Z"), Instant.parse("2026-01-01T13:00:00.123457Z"));
    private static final Command COMMAND = new Command(new Target(REQUESTER, Action.EXPORT, CRITERIA, PROJECTION),
            fixtureId(11), fixtureId(12), fixtureId(8), fixtureId(13), fixtureId(14), 6_000_000_042L);
    private static final Receipt QUEUED = new Receipt(COMMAND, JOB), NO_AUDIT = new Receipt(COMMAND, NO_AUDIT_JOB);

    @Test void requiresCommittedQueueAuditAndCommitsExactlyOneAttempt() throws Exception {
        var tx = new TenantTransactions(source(), AuditExportAttemptPostgresIT::checkConnection);
        var jobs = new JdbcAuditExportJobs();
        var audit = new JdbcAuditExportQueuedAudit();
        var store = new JdbcAuditExportAttemptStore();
        var attempts = new JdbcAuditExportAttempts(store);

        tx.run(TENANT, c -> {
            assertEquals(1, jobs.insertQueuedJobAndReceipt(c, REQUESTER, "pm55-attempt-positive", QUEUED));
            assertEquals(1, audit.recordQueued(c, QUEUED, new RequestIds("synthetic-attempt", fixtureId(37).toString())));
            assertEquals(1, jobs.insertQueuedJobAndReceipt(c, REQUESTER, "pm55-attempt-no-audit", NO_AUDIT));
            return null;
        });
        // Separate owner fixture transaction: the implementation neither issues leases nor writes V014 evidence.
        var window = tx.run(TENANT, c -> {
            var at = dbNow(c);
            var lease = new Window(at.minusSeconds(10), at.plusSeconds(240));
            seedSyntheticAttempt(c, JOB, ATTEMPT, lease);
            seedSyntheticAttempt(c, NO_AUDIT_JOB, NO_AUDIT_ATTEMPT, lease);
            return lease;
        });
        var queueBefore = tx.run(TENANT, AuditExportAttemptPostgresIT::queueSnapshot);

        tx.run(TENANT, c -> {
            assertNotNull(store.readLocked(c, WORKER, NO_AUDIT_JOB, NO_AUDIT_ATTEMPT));
            assertNull(attempts.lock(c, WORKER, NO_AUDIT_JOB, NO_AUDIT_ATTEMPT));
            assertEquals(0, store.consume(c, WORKER, NO_AUDIT_JOB, NO_AUDIT_ATTEMPT, window.until()));
            assertEquals(new Attempt(ATTEMPT, WORKER, QUEUED, window.from(), window.until()),
                    attempts.lock(c, WORKER, JOB, ATTEMPT));
            return null;
        });
        System.out.println("ATTEMPT_IT proof V014_pair=1 queue_without_audit=1 available_but_no_proof_lock=null consume=0");

        var wrong = new VerifiedWorker(TENANT, WORKER.service(), fixtureId(38));
        tx.run(TENANT, c -> {
            assertNull(attempts.lock(c, wrong, JOB, ATTEMPT));
            assertEquals(0, store.consume(c, wrong, JOB, ATTEMPT, window.until()));
            // Database clock samples in the CAS must exclude the caller deadline itself and later.
            assertEquals(0, store.consume(c, WORKER, JOB, ATTEMPT, dbNow(c)));
            assertEquals(new Row("AVAILABLE", null), state(c, JOB));
            return null;
        });
        System.out.println("ATTEMPT_IT deny wrong_auth_revision_lock=null consume=0 elapsed_deadline_consume=0 state=AVAILABLE");

        var forceRollback = new SQLException("synthetic rollback after confirmed CAS");
        assertSame(forceRollback, assertThrows(SQLException.class, () -> tx.run(TENANT, writer -> {
            assertNotNull(attempts.lock(writer, WORKER, JOB, ATTEMPT));
            assertEquals(1, store.consume(writer, WORKER, JOB, ATTEMPT, window.until()));
            assertEquals("CONSUMED", state(writer, JOB).state());
            var writerPid = scalar(writer, "select pg_backend_pid()::text");
            tx.run(TENANT, observer -> {
                assertNotEquals(writerPid, scalar(observer, "select pg_backend_pid()::text"));
                assertEquals(new Row("AVAILABLE", null), state(observer, JOB));
                return null;
            });
            throw forceRollback;
        })));
        assertEquals(new Row("AVAILABLE", null), tx.run(TENANT, c -> state(c, JOB)));
        System.out.println("ATTEMPT_IT rollback consume=1 inside=CONSUMED other_connection_before_and_after=AVAILABLE");

        var stages = new AtomicInteger();
        var authority = new SyntheticAuthority();
        var execution = new AuditExportExecution(tx, attempts, (c, saved) -> {
            assertEquals(REQUESTER, saved);
            var at = dbNow(c);
            return new LiveRequester(REQUESTER, at, window.until().minusSeconds(5));
        }, authority, (c, worker, job, attempt, target, at) -> {
            assertEquals(WORKER, worker);
            assertEquals(JOB, job);
            assertEquals(ATTEMPT, attempt);
            assertEquals(COMMAND.target(), target);
            return new WorkerPermission(worker, job, attempt, target, Purpose.GENERATE_FIXED_METADATA,
                    fixtureId(39), Decision.ALLOW, at.minusSeconds(5), window.until());
        }, (c, job, attempt, target, deadline) -> {
            assertEquals(JOB, job);
            assertEquals(ATTEMPT, attempt);
            assertEquals(COMMAND.target(), target);
            assertEquals(window.until().minusSeconds(5), deadline);
            assertTrue(dbNow(c).isBefore(deadline));
            stages.incrementAndGet();
            return 1; // In-memory observation only; no staged SQL effect, export, file or async task.
        }, store);
        execution.run(WORKER, JOB, ATTEMPT);
        var committed = tx.run(TENANT, c -> state(c, JOB));
        assertEquals("CONSUMED", committed.state());
        assertFalse(committed.at().isBefore(window.from()));
        assertTrue(committed.at().isBefore(window.until().minusSeconds(5)));
        assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> execution.run(WORKER, JOB, ATTEMPT)).code());
        assertEquals(1, stages.get());
        tx.run(TENANT, c -> {
            assertNull(attempts.lock(c, WORKER, JOB, ATTEMPT));
            assertEquals(0, store.consume(c, WORKER, JOB, ATTEMPT, window.until()));
            assertEquals(committed, state(c, JOB));
            assertEquals(new Row("AVAILABLE", null), state(c, NO_AUDIT_JOB));
            assertEquals(queueBefore, queueSnapshot(c));
            assertEquals("2/1/2/1", scalar(c, """
                    select (select count(*) from ops.audit_export_job where status = 'QUEUED') || '/' ||
                           (select count(*) from ops.audit_record where stream_key = 'audit-export-queue-v1') || '/' ||
                           (select count(*) from ops.audit_export_attempt) || '/' ||
                           (select count(*) from ops.audit_export_attempt where state = 'CONSUMED')
                    """));
            return null;
        });
        System.out.println("ATTEMPT_IT commit execution=1 replay=ACCESS_DENIED replay_consume=0 counts_jobs_audit_attempts_consumed=2/1/2/1 queue_unchanged=true");
    }

    private static void seedSyntheticAttempt(Connection c, UUID job, UUID attempt, Window w) throws SQLException {
        try (var q = c.prepareStatement("""
                insert into ops.audit_export_attempt (tenant_id, job_id, attempt_id, service_id, authentication_revision,
                    state, available_from, available_until) values (?, ?, ?, ?, ?, 'AVAILABLE', ?, ?)
                """)) {
            q.setObject(1, TENANT);
            q.setObject(2, job);
            q.setObject(3, attempt);
            q.setObject(4, WORKER.service());
            q.setObject(5, WORKER.authenticationRevision());
            q.setObject(6, w.from().atOffset(ZoneOffset.UTC));
            q.setObject(7, w.until().atOffset(ZoneOffset.UTC));
            assertEquals(1, q.executeUpdate());
        }
    }

    private static Row state(Connection c, UUID job) throws SQLException {
        try (var q = c.prepareStatement("select state, consumed_at from ops.audit_export_attempt where job_id = ?")) {
            q.setObject(1, job);
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                var at = r.getObject(2, OffsetDateTime.class);
                var result = new Row(r.getString(1), at == null ? null : at.toInstant());
                assertFalse(r.next());
                return result;
            }
        }
    }

    private static String queueSnapshot(Connection c) throws SQLException {
        return scalar(c, """
                select jsonb_build_array(
                    (select jsonb_agg(jsonb_build_array(xmin::text, to_jsonb(j)) order by id) from ops.audit_export_job j),
                    (select jsonb_agg(jsonb_build_array(xmin::text, to_jsonb(a)) order by id) from ops.audit_record a))::text
                """);
    }

    private static Instant dbNow(Connection c) throws SQLException {
        try (var s = c.createStatement(); var r = s.executeQuery("select clock_timestamp()")) {
            assertTrue(r.next());
            return r.getObject(1, OffsetDateTime.class).toInstant();
        }
    }

    private static String scalar(Connection c, String sql) throws SQLException {
        try (var q = c.createStatement(); var r = q.executeQuery(sql)) {
            assertTrue(r.next());
            var value = r.getString(1);
            assertFalse(r.next());
            return value;
        }
    }

    private static void checkConnection(Connection c) throws SQLException {
        assertEquals("true", scalar(c, """
                select (current_user = session_user and current_user = 'pm55_attempt_owner'
                        and current_database() = 'pm55_attempt_fixture'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_stat_ssl where pid = pg_backend_pid())
                        and current_setting('server_version_num')::integer = 170012
                        and exists (select from pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                        and not pg_has_role('oa_runtime', current_user, 'MEMBER')
                        and not has_table_privilege('oa_runtime', 'ops.audit_export_attempt', 'SELECT,INSERT,UPDATE')
                        and not has_function_privilege('oa_runtime', 'ops.has_audit_export_queue_proof(uuid,uuid)', 'EXECUTE')
                        and not has_function_privilege('oa_runtime',
                            'ops.consume_audit_export_attempt(uuid,uuid,uuid,uuid,uuid,timestamptz)', 'EXECUTE'))::text
                """));
    }

    private static PGSimpleDataSource source() throws Exception {
        var dir = Path.of(System.getenv("OA_PM55_ATTEMPT_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm55-a-tmp-"));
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

    private record Row(String state, Instant at) {}
    private record Window(Instant from, Instant until) {}

    private static final class SyntheticAuthority implements Authority {
        @Override public Grant find(Connection c, Target target, Instant at) {
            assertEquals(new Target(REQUESTER, target.action(), CRITERIA, PROJECTION), target);
            boolean read = target.action() == Action.READ;
            return new Grant(target, "R19", read ? COMMAND.readVersion() : COMMAND.exportVersion(), true, false,
                    at.minusSeconds(2), at.plusSeconds(270), read ? null : COMMAND.exportPolicyRevision());
        }

        @Override public Approval approval(Connection c, UUID ref, Target target, Instant at) {
            assertEquals(COMMAND.approvalRef(), ref);
            assertEquals(COMMAND.target(), target);
            var eligible = new ApproverEligibility(COMMAND.approverPerson(), target, ref, COMMAND.approvalVersion(),
                    fixtureId(15), Decision.ALLOW, at.minusSeconds(2), at.plusSeconds(270));
            return new Approval(ref, target, COMMAND.approvalVersion(), COMMAND.approverPerson(), ApprovalState.APPROVED,
                    at.minusSeconds(2), at.plusSeconds(270), eligible);
        }

        @Override public JobVisibility visibility(Connection c, Target target, UUID job, Instant at) {
            assertEquals(JOB, job);
            assertEquals(COMMAND.target(), target);
            return new JobVisibility(job, target, fixtureId(16), Decision.ALLOW, at.minusSeconds(2), at.plusSeconds(270));
        }
    }
}
