package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Real queue and critical audit in disposable PG17. Only the session and governance ports are synthetic. */
@EnabledIfEnvironmentVariable(named = "OA_PM55_NATIVE_QUEUE_CONTENTION", matches = "disposable-pg17-only")
class AuditExportQueueContentionPostgresIT {
    private static final String DATABASE = "pm55_race_fixture", OWNER = "pm55_race_owner";
    private static final UUID TENANT = uuid(1), COMPANY = uuid(2), PERSON = uuid(5), ACCOUNT = uuid(6),
            APPOINTMENT = uuid(7), APPROVER = uuid(8), SESSION = uuid(10), APPROVAL = uuid(11),
            APPROVAL_VERSION = uuid(12), READ_VERSION = uuid(13), EXPORT_VERSION = uuid(14),
            ELIGIBILITY_VERSION = uuid(15), VISIBILITY_VERSION = uuid(16);
    private static final long POLICY_REVISION = 6_000_000_042L;
    private static final Current CURRENT = new Current(TENANT, SESSION, ACCOUNT, PERSON, APPOINTMENT, COMPANY, 3, 7, 9);
    private static final Criteria CRITERIA = new Criteria(Scope.CURRENT_COMPANY,
            Instant.parse("2026-01-01T12:00:00.123456Z"), Instant.parse("2026-01-01T13:00:00.123457Z"));
    private static final Target EXPORT = new Target(CURRENT, Action.EXPORT, CRITERIA, PROJECTION);
    private static final String KEY = "pm55-queue-contention";
    private static final RequestIds FIRST = ids("first", 21), CONTENDER = ids("contender", 22),
            NO_VISIBILITY = ids("no-visibility", 23), REPLAY = ids("replay", 24);

    @Test void sameKeyFailsWithoutWaitingThenCommittedReplayRequiresVisibility() throws Exception {
        new Scenario(new TenantTransactions(source(), AuditExportQueueContentionPostgresIT::checkConnection)).verify();
    }

    private static final class Scenario implements AuditHumanSessions<UUID>, Authority, Exports {
        private final TenantTransactions tx;
        private final JdbcAuditExportJobs jobs = new JdbcAuditExportJobs();
        private final JdbcAuditExportQueuedAudit audit = new JdbcAuditExportQueuedAudit();
        private final AuditAccess<UUID> access;
        private RequestIds request;
        private String writerPid, competingPid, lockSqlState;
        private int reads, exports, approvals, visibilityChecks, insertCalls, criticalAppends, syntheticDenials;
        private UUID committedJob, authorizedJob;
        private Pair beforeCommit;

        Scenario(TenantTransactions tx) {
            this.tx = tx;
            access = new AuditAccess<>(tx, this, this, (c, target, after, limit) -> fail("No audit query"),
                    new AuditPageHandles(1, Duration.ofMinutes(1), System::nanoTime), this, this::appendAndCompete,
                    tx, (c, event) -> {
                        assertEquals(NO_VISIBILITY, request);
                        assertEquals(new AuditAccessDenial(TENANT, PERSON, APPOINTMENT,
                                AuditAccessDenial.AttemptedAction.EXPORT, UUID.fromString(NO_VISIBILITY.traceId())), event);
                        syntheticDenials++;
                        return 1; // Observe the unwired denial port; no additional audit stream is persisted.
                    }, () -> fail("Unexpected denial health signal"));
        }

        void verify() throws SQLException {
            var accepted = submit(FIRST);
            assertEquals(2, approvals);
            assertEquals(0, visibilityChecks, "The contender did not get a receipt or ask for visibility");
            assertEquals(0, syntheticDenials);
            committedJob = accepted.jobId();
            var committed = independentlyRead();
            assertEquals(beforeCommit, committed, "Both committed rows came from the first writer");
            System.out.println("CONTENTION_IT commit independent_after=1/1/0 same_writer_transaction_and_rows=true");

            assertEquals(ACCESS_DENIED, assertThrows(Failure.class, () -> submit(NO_VISIBILITY)).code());
            assertEquals(1, visibilityChecks);
            assertEquals(1, syntheticDenials);
            assertEquals(committed, independentlyRead());
            authorizedJob = committedJob; // Independent synthetic authority; not granted by command authorization or the queue.
            assertEquals(accepted, submit(REPLAY));
            assertEquals(2, visibilityChecks);
            assertEquals(4, reads);
            assertEquals(4, exports);
            assertEquals(4, approvals);
            assertEquals(1, insertCalls);
            assertEquals(1, criticalAppends);
            assertEquals(committed, independentlyRead(), "Replay must not rewrite either row or append a new event");
            System.out.println("CONTENTION_IT replay missing_visibility=ACCESS_DENIED exact_visibility=original_job"
                    + " reauthorizations=4 visibility_checks=2 queue_inserts=1 critical_appends=1 rows_unchanged=true");
        }

        private Accepted submit(RequestIds ids) {
            var previous = request;
            request = ids;
            try {
                return access.requestExport(SESSION, CRITERIA, APPROVAL, KEY, ids);
            } finally {
                request = previous;
            }
        }

        private int appendAndCompete(Connection writer, Receipt receipt, RequestIds ids) throws SQLException {
            assertEquals(FIRST, ids);
            criticalAppends++;
            int appended = audit.recordQueued(writer, receipt, ids);
            assertEquals(1, appended);
            writerPid = pid(writer);
            assertCounts(writer, "1/1/0");
            beforeCommit = pair(writer, receipt.jobId());
            assertEquals(value(writer, "select pg_current_xact_id()::xid::text"), beforeCommit.jobXid());
            // The outer transaction cannot finish while the nested request is in progress. No threads or sleeps.
            var busy = assertThrows(Failure.class, () -> submit(CONTENDER));
            assertEquals(DEPENDENCY_UNAVAILABLE, busy.code());
            assertEquals(503, busy.code().status());
            assertEquals("55P03", lockSqlState);
            assertNotEquals(writerPid, competingPid);
            assertCounts(writer, "1/1/0");
            assertEquals(beforeCommit, pair(writer, receipt.jobId()));
            System.out.println("CONTENTION_IT busy different_backend=true independent_before=0/0/0 lock_timeout=disabled"
                    + " sqlstate=55P03 result=DEPENDENCY_UNAVAILABLE writer_still_uncommitted=true");
            return appended;
        }

        @Override public Receipt lockAndFind(Connection c, Current current, String key) throws SQLException {
            assertEquals(CURRENT, current);
            assertEquals(KEY, key);
            if (!CONTENDER.equals(request)) return jobs.lockAndFind(c, current, key);
            competingPid = pid(c);
            assertNotEquals(writerPid, competingPid);
            assertCounts(c, "0/0/0");
            // A waiting SQL lock would hit statement_timeout (57014), not lock_timeout (55P03).
            value(c, "select set_config('lock_timeout', '0', true)");
            value(c, "select set_config('statement_timeout', '4s', true)");
            assertEquals("0", value(c, "show lock_timeout"));
            try {
                return jobs.lockAndFind(c, current, key);
            } catch (SQLException busy) {
                lockSqlState = busy.getSQLState();
                throw busy;
            }
        }

        @Override public int insertQueuedJobAndReceipt(Connection c, Current current, String key, Receipt effect)
                throws SQLException {
            assertEquals(FIRST, request, "Only the first request may insert");
            insertCalls++;
            return jobs.insertQueuedJobAndReceipt(c, current, key, effect);
        }

        private Pair independentlyRead() throws SQLException {
            return tx.run(TENANT, c -> {
                assertNotEquals(writerPid, pid(c));
                assertCounts(c, "1/1/0");
                return pair(c, committedJob);
            });
        }

        @Override public UUID key(UUID verified) { return SESSION.equals(verified) ? verified : null; }
        @Override public UUID tenantFor(UUID verified) { return SESSION.equals(verified) ? TENANT : null; }
        @Override public Selected readLocked(Connection c, UUID verified, UUID tenant) throws SQLException {
            assertEquals(TENANT, tenant);
            assertEquals(SESSION, verified);
            try (var q = c.createStatement(); var r = q.executeQuery("select statement_timestamp()")) {
                assertTrue(r.next());
                return new Selected(tenant, SESSION, ACCOUNT, PERSON, APPOINTMENT, COMPANY, 3, 7, 9,
                        r.getObject(1, OffsetDateTime.class).toInstant());
            }
        }

        @Override public Grant find(Connection c, Target target, Instant at) {
            assertEquals(new Target(CURRENT, target.action(), CRITERIA, PROJECTION), target);
            boolean read = target.action() == Action.READ;
            if (read) reads++; else exports++;
            return new Grant(target, "R19", read ? READ_VERSION : EXPORT_VERSION, true, false,
                    at.minusSeconds(60), at.plusSeconds(60), read ? null : POLICY_REVISION);
        }

        @Override public Approval approval(Connection c, UUID ref, Target target, Instant at) {
            assertEquals(EXPORT, target);
            assertEquals(APPROVAL, ref);
            approvals++;
            return new Approval(ref, target, APPROVAL_VERSION, APPROVER, ApprovalState.APPROVED,
                    at.minusSeconds(60), at.plusSeconds(60), new ApproverEligibility(APPROVER, target, ref,
                    APPROVAL_VERSION, ELIGIBILITY_VERSION, Decision.ALLOW, at.minusSeconds(60), at.plusSeconds(60)));
        }

        @Override public JobVisibility visibility(Connection c, Target target, UUID job, Instant at) {
            assertTrue(NO_VISIBILITY.equals(request) || REPLAY.equals(request));
            assertEquals(EXPORT, target);
            assertEquals(committedJob, job);
            visibilityChecks++;
            return authorizedJob != null && authorizedJob.equals(job)
                    ? new JobVisibility(job, target, VISIBILITY_VERSION, Decision.ALLOW, at.minusSeconds(60), at.plusSeconds(60))
                    : null;
        }
    }

    private static Pair pair(Connection c, UUID job) throws SQLException {
        try (var q = c.prepareStatement("""
                select j.id, j.xmin::text, a.xmin::text, to_jsonb(j)::text, to_jsonb(a)::text,
                       (j.status = 'QUEUED' and a.action_code = 'audit.export' and a.outcome = 'ALLOW'
                        and a.stream_key = 'audit-export-queue-v1' and a.seq = 1 and a.trace_id = ?
                        and a.resource_ref = jsonb_build_object('jobId', j.id, 'companyId', j.company_id))
                  from ops.audit_export_job j join ops.audit_record a using (tenant_id, id)
                 where j.tenant_id = iam.current_tenant() and j.command_key = ?
                """)) {
            q.setString(1, FIRST.traceId());
            q.setString(2, KEY);
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                assertEquals(job, r.getObject(1, UUID.class));
                assertEquals(r.getString(2), r.getString(3), "Queue and audit must share one transaction ID");
                assertTrue(r.getBoolean(6));
                var result = new Pair(r.getString(2), r.getString(4), r.getString(5));
                assertFalse(r.next());
                return result;
            }
        }
    }

    private static void assertCounts(Connection c, String expected) throws SQLException {
        assertEquals(expected, value(c, """
                select (select count(*) from ops.audit_export_job)::text || '/' ||
                       (select count(*) from ops.audit_record)::text || '/' ||
                       (select count(*) from ops.audit_export_attempt)::text
                """));
    }

    private static String pid(Connection c) throws SQLException { return value(c, "select pg_backend_pid()::text"); }

    private static String value(Connection c, String sql) throws SQLException {
        try (var q = c.createStatement(); var r = q.executeQuery(sql)) {
            assertTrue(r.next());
            var result = r.getString(1);
            assertFalse(r.next());
            return result;
        }
    }

    private static void checkConnection(Connection c) throws SQLException {
        assertEquals("true", value(c, """
                select (current_user = session_user and current_user = 'pm55_race_owner'
                        and current_database() = 'pm55_race_fixture'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_stat_ssl where pid = pg_backend_pid())
                        and current_setting('server_version_num')::integer = 170012
                        and exists (select from pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                        and not pg_has_role('oa_runtime', current_user, 'MEMBER')
                        and not has_table_privilege('oa_runtime', 'ops.audit_export_job', 'SELECT,INSERT')
                        and not has_function_privilege('oa_runtime', 'ops.append_audit_export_queued(uuid,uuid,text)', 'EXECUTE'))::text
                """));
    }

    private static PGSimpleDataSource source() throws Exception {
        var dir = Path.of(System.getenv("OA_PM55_QUEUE_CONTENTION_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm55-r-tmp-"));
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

    private static UUID uuid(int last) { return UUID.fromString("3a550000-0000-4000-8000-0000000000%02d".formatted(last)); }
    private static RequestIds ids(String name, int trace) { return new RequestIds("synthetic-contention-" + name, uuid(trace).toString()); }
    private record Pair(String jobXid, String jobRow, String auditRow) {}
}
