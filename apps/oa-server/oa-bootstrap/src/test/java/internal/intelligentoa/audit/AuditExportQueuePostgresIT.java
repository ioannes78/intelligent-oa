package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUDIT_UNAVAILABLE;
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

/** Test-only owner connection in a disposable cluster; never an application runtime role. No HTTP or Worker. */
@EnabledIfEnvironmentVariable(named = "OA_PM55_NATIVE_QUEUE", matches = "disposable-pg17-only")
class AuditExportQueuePostgresIT {
    private static final String DATABASE = "pm55_queue_fixture", OWNER = "pm55_queue_owner";
    private static final UUID TENANT = id(1), COMPANY = id(2), PERSON = id(5), ACCOUNT = id(6),
            APPOINTMENT = id(7), APPROVER = id(8), SESSION = id(10), APPROVAL = id(11), APPROVAL_VERSION = id(12),
            READ_VERSION = id(13), EXPORT_VERSION = id(14), ELIGIBILITY_VERSION = id(15), VISIBILITY_VERSION = id(16);
    private static final long POLICY_REVISION = 6_000_000_042L;
    private static final Current CURRENT = new Current(TENANT, SESSION, ACCOUNT, PERSON, APPOINTMENT, COMPANY, 3, 7, 9);
    private static final Criteria CRITERIA = new Criteria(Scope.CURRENT_COMPANY,
            Instant.parse("2026-01-01T12:00:00.123456Z"), Instant.parse("2026-01-01T13:00:00.123457Z"));
    private static final String KEY = "pm55-queue-commit", FAILURE_KEY = "pm55-queue-rollback";
    private static final RequestIds FIRST = new RequestIds("synthetic-queue-first", id(21).toString()),
            BLOCKED = new RequestIds("synthetic-queue-failure", id(22).toString()),
            REPLAY = new RequestIds("synthetic-queue-replay", id(23).toString());
    private static final Command EXPECTED = new Command(new Target(CURRENT, Action.EXPORT, CRITERIA, PROJECTION),
            APPROVAL, APPROVAL_VERSION, APPROVER, READ_VERSION, EXPORT_VERSION, POLICY_REVISION);
    private static final String PAIR = """
            select j.id, j.xmin::text as job_xid, a.xmin::text as audit_xid,
                   to_jsonb(j)::text as job_snapshot, to_jsonb(a)::text as audit_snapshot,
                   j.status, j.requested_account_id, j.requested_appointment_id, j.requested_person_id,
                   j.requested_session_id, j.company_id, j.context_version, j.account_epoch, j.tenant_epoch,
                   j.window_from, j.window_to, j.approval_ref, j.approval_version, j.approver_person_id,
                   j.read_version, j.export_version, j.export_policy_revision,
                   a.actor_id, a.assignment_id, a.actor_type, a.action_code, a.policy_version,
                   a.outcome, a.reason_code, a.trace_id, a.stream_key, a.seq,
                   a.resource_ref = jsonb_build_object('jobId', j.id, 'companyId', j.company_id) as exact_refs
              from ops.audit_export_job j join ops.audit_record a using (tenant_id, id)
             where j.tenant_id = iam.current_tenant() and j.command_key = ?
            """;

    @Test void commitsQueueAndCriticalAuditRollsBackOnDatabaseFailureAndNeverRewritesReplay() throws Exception {
        var transactions = new TenantTransactions(source(), AuditExportQueuePostgresIT::checkConnection);
        var state = new SyntheticPorts();
        var realAudit = new JdbcAuditExportQueuedAudit();
        var access = new AuditAccess<>(transactions, state, state,
                (c, t, k, l) -> fail("No audit query in queue slice"),
                new AuditPageHandles(1, Duration.ofMinutes(1), System::nanoTime), new JdbcAuditExportJobs(),
                (c, effect, ids) -> {
                    // Observe, then delegate without changing any data, connection, or return value.
                    assertEquals(EXPECTED, effect.command());
                    state.appendCalls++;
                    assertTrue(exists(c, "select 1 from ops.audit_export_job where id = ?", effect.jobId()));
                    assertFalse(exists(c, "select 1 from ops.audit_record where id = ?", effect.jobId()));
                    if (ids.equals(BLOCKED)) state.failedJob = effect.jobId();
                    else assertEquals(FIRST, ids);
                    try {
                        int confirmed = realAudit.recordQueued(c, effect, ids);
                        assertEquals(1, confirmed);
                        assertEquals(FIRST, ids);
                        state.beforeCommit = pair(c, effect.jobId());
                        assertEquals(scalar(c, "select pg_current_xact_id()::xid::text"), state.beforeCommit.xid());
                        transactions.run(TENANT, observer -> {
                            assertNotEquals(pid(c), pid(observer));
                            assertCounts(observer, "0/0");
                            return null;
                        });
                        return confirmed;
                    } catch (SQLException ex) {
                        state.appendSqlState = ex.getSQLState();
                        throw ex;
                    }
                }, transactions, (c, e) -> fail("Not a governed ACCESS_DENIED test"), () -> fail("Unexpected denial health signal"));

        transactions.run(TENANT, c -> { assertCounts(c, "0/0"); return null; });
        var accepted = access.requestExport(SESSION, CRITERIA, APPROVAL, KEY, FIRST);
        assertTrue(AuditAccess.id(accepted.jobId()));
        var committed = transactions.run(TENANT, c -> {
            assertCounts(c, "1/1");
            return pair(c, accepted.jobId());
        });
        assertEquals(state.beforeCommit, committed);
        System.out.printf("QUEUE_IT commit job=%s writer_xid=%s outside_before=0/0 outside_after=1/1%n",
                accepted.jobId(), committed.xid());

        transactions.run(TENANT, blocker -> {
            assertTrue(exists(blocker, "select 1 from iam.org_write_guard where tenant_id = ? for no key update", TENANT));
            assertEquals(AUDIT_UNAVAILABLE, assertThrows(Failure.class,
                    () -> access.requestExport(SESSION, CRITERIA, APPROVAL, FAILURE_KEY, BLOCKED)).code());
            assertEquals("55P03", state.appendSqlState);
            assertTrue(AuditAccess.id(state.failedJob));
            assertNotEquals(accepted.jobId(), state.failedJob);
            return null;
        });
        transactions.run(TENANT, c -> {
            assertCounts(c, "1/1");
            assertFalse(exists(c, "select 1 from ops.audit_export_job where command_key = ?", FAILURE_KEY));
            assertFalse(exists(c, "select 1 from ops.audit_export_job where id = ?", state.failedJob));
            assertFalse(exists(c, "select 1 from ops.audit_record where id = ?", state.failedJob));
            assertFalse(exists(c, "select 1 from ops.audit_record where trace_id = ?", BLOCKED.traceId()));
            assertEquals(committed, pair(c, accepted.jobId()));
            return null;
        });
        System.out.printf("QUEUE_IT rollback job=%s preappend_writer=1/0 sqlstate=55P03 result=AUDIT_UNAVAILABLE outside_failed_pair=0/0%n",
                state.failedJob);

        state.visibleJob = accepted.jobId();
        assertEquals(accepted, access.requestExport(SESSION, CRITERIA, APPROVAL, KEY, REPLAY));
        transactions.run(TENANT, c -> {
            assertCounts(c, "1/1");
            assertEquals(committed, pair(c, accepted.jobId()));
            assertFalse(exists(c, "select 1 from ops.audit_record where trace_id = ?", REPLAY.traceId()));
            return null;
        });
        assertEquals(3, state.readGrants);
        assertEquals(3, state.exportGrants);
        assertEquals(3, state.approvals);
        assertEquals(1, state.visibilities);
        assertEquals(2, state.appendCalls);
        System.out.printf("QUEUE_IT replay job=%s same_row_versions_and_payloads=true outside_after=1/1 approvals=3 visibility=1 append_calls_total=2%n",
                accepted.jobId());
    }

    private static Pair pair(Connection c, UUID job) throws SQLException {
        try (var q = c.prepareStatement(PAIR)) {
            q.setString(1, KEY);
            try (var r = q.executeQuery()) {
                assertTrue(r.next(), "Expected one joined job/receipt and critical audit row");
                assertEquals(job, r.getObject("id", UUID.class));
                assertEquals("QUEUED", r.getString("status"));
                assertEquals(ACCOUNT, r.getObject("requested_account_id", UUID.class));
                assertEquals(APPOINTMENT, r.getObject("requested_appointment_id", UUID.class));
                assertEquals(PERSON, r.getObject("requested_person_id", UUID.class));
                assertEquals(SESSION, r.getObject("requested_session_id", UUID.class));
                assertEquals(COMPANY, r.getObject("company_id", UUID.class));
                assertEquals(3L, r.getLong("context_version"));
                assertEquals(7L, r.getLong("account_epoch"));
                assertEquals(9L, r.getLong("tenant_epoch"));
                assertEquals(CRITERIA.from(), r.getObject("window_from", OffsetDateTime.class).toInstant());
                assertEquals(CRITERIA.to(), r.getObject("window_to", OffsetDateTime.class).toInstant());
                assertEquals(APPROVAL, r.getObject("approval_ref", UUID.class));
                assertEquals(APPROVAL_VERSION, r.getObject("approval_version", UUID.class));
                assertEquals(APPROVER, r.getObject("approver_person_id", UUID.class));
                assertEquals(READ_VERSION, r.getObject("read_version", UUID.class));
                assertEquals(EXPORT_VERSION, r.getObject("export_version", UUID.class));
                assertEquals(POLICY_REVISION, r.getLong("export_policy_revision"));
                assertEquals(ACCOUNT, r.getObject("actor_id", UUID.class));
                assertEquals(APPOINTMENT, r.getObject("assignment_id", UUID.class));
                assertEquals("HUMAN", r.getString("actor_type"));
                assertEquals("audit.export", r.getString("action_code"));
                assertEquals(POLICY_REVISION, r.getLong("policy_version"));
                assertEquals("ALLOW", r.getString("outcome"));
                assertEquals("AUTHORIZED", r.getString("reason_code"));
                assertEquals(FIRST.traceId(), r.getString("trace_id"));
                assertEquals("audit-export-queue-v1", r.getString("stream_key"));
                assertEquals(1L, r.getLong("seq"));
                assertTrue(r.getBoolean("exact_refs"));
                assertEquals(r.getString("job_xid"), r.getString("audit_xid"));
                var pair = new Pair(r.getString("job_xid"), r.getString("job_snapshot"), r.getString("audit_snapshot"));
                assertFalse(r.next());
                return pair;
            }
        }
    }

    private static void assertCounts(Connection c, String pair) throws SQLException {
        assertEquals(pair, scalar(c, """
                select (select count(*) from ops.audit_export_job)::text || '/' ||
                       (select count(*) from ops.audit_record)::text
                """));
    }

    private static String pid(Connection c) throws SQLException { return scalar(c, "select pg_backend_pid()::text"); }

    private static String scalar(Connection c, String sql) throws SQLException {
        try (var q = c.createStatement(); var r = q.executeQuery(sql)) {
            assertTrue(r.next());
            var value = r.getString(1);
            assertFalse(r.next());
            return value;
        }
    }

    private static boolean exists(Connection c, String sql, Object value) throws SQLException {
        try (var q = c.prepareStatement(sql)) {
            q.setObject(1, value);
            try (var r = q.executeQuery()) { return r.next(); }
        }
    }

    private static void checkConnection(Connection c) throws SQLException {
        assertEquals("true", scalar(c, """
                select (current_user = session_user and current_user = 'pm55_queue_owner'
                        and current_database() = 'pm55_queue_fixture'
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
        var dir = Path.of(System.getenv("OA_PM55_QUEUE_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm55-q-tmp-"));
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

    private static UUID id(int last) { return UUID.fromString("3a550000-0000-4000-8000-0000000000%02d".formatted(last)); }
    private record Pair(String xid, String jobSnapshot, String auditSnapshot) {}

    /** Only session and authority inputs are synthetic. Their answers are bounded to one exact target. */
    private static final class SyntheticPorts implements AuditHumanSessions<UUID>, Authority {
        int readGrants, exportGrants, approvals, visibilities, appendCalls;
        UUID visibleJob, failedJob;
        Pair beforeCommit;
        String appendSqlState;
        @Override public UUID key(UUID verified) { return SESSION.equals(verified) ? verified : null; }
        @Override public UUID tenantFor(UUID verified) { return SESSION.equals(verified) ? TENANT : null; }
        @Override public Selected readLocked(Connection c, UUID verified, UUID tenant) throws SQLException {
            assertEquals(SESSION, verified);
            assertEquals(TENANT, tenant);
            assertEquals(TENANT.toString(), scalar(c, "select iam.current_tenant()::text"));
            try (var q = c.createStatement(); var r = q.executeQuery("select statement_timestamp()")) {
                assertTrue(r.next());
                return new Selected(tenant, SESSION, ACCOUNT, PERSON, APPOINTMENT, COMPANY, 3, 7, 9,
                        r.getObject(1, OffsetDateTime.class).toInstant());
            }
        }
        @Override public Grant find(Connection c, Target target, Instant at) {
            assertEquals(new Target(CURRENT, target.action(), CRITERIA, PROJECTION), target);
            if (target.action() == Action.READ) {
                readGrants++;
                return new Grant(target, "R19", READ_VERSION, true, false, at.minusSeconds(60), at.plusSeconds(60), null);
            }
            exportGrants++;
            return new Grant(target, "R19", EXPORT_VERSION, true, false, at.minusSeconds(60), at.plusSeconds(60), POLICY_REVISION);
        }
        @Override public Approval approval(Connection c, UUID ref, Target target, Instant at) {
            assertEquals(APPROVAL, ref);
            assertEquals(EXPECTED.target(), target);
            approvals++;
            var eligible = new ApproverEligibility(APPROVER, target, ref, APPROVAL_VERSION, ELIGIBILITY_VERSION,
                    Decision.ALLOW, at.minusSeconds(60), at.plusSeconds(60));
            return new Approval(ref, target, APPROVAL_VERSION, APPROVER, ApprovalState.APPROVED,
                    at.minusSeconds(60), at.plusSeconds(60), eligible);
        }
        @Override public JobVisibility visibility(Connection c, Target target, UUID job, Instant at) {
            assertNotNull(visibleJob);
            assertEquals(visibleJob, job);
            assertEquals(EXPECTED.target(), target);
            visibilities++;
            return new JobVisibility(job, target, VISIBILITY_VERSION, Decision.ALLOW, at.minusSeconds(60), at.plusSeconds(60));
        }
    }
}
