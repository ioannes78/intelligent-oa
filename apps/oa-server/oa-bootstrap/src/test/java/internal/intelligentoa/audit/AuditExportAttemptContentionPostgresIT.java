package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.audit.AuditExportExecution.VerifiedWorker;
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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Owner-only V016 row-lock test; the synthetic lease never runs a worker or generates an export. */
@EnabledIfEnvironmentVariable(named = "OA_PM55_NATIVE_ATTEMPT_CONTENTION", matches = "disposable-pg17-only")
class AuditExportAttemptContentionPostgresIT {
    private static final String DATABASE = "pm55_attempt_race_fixture", OWNER = "pm55_attempt_race_owner";
    private static final UUID TENANT = fixtureId(1), JOB = fixtureId(31), ATTEMPT = fixtureId(32);
    private static final VerifiedWorker LEASE_IDENTITY = new VerifiedWorker(TENANT, fixtureId(35), fixtureId(36));
    private static final Current REQUESTER = new Current(TENANT, fixtureId(10), fixtureId(6), fixtureId(5),
            fixtureId(7), fixtureId(2), 3, 7, 9);
    private static final Criteria CRITERIA = new Criteria(Scope.CURRENT_COMPANY,
            Instant.parse("2026-01-01T12:00:00.123456Z"), Instant.parse("2026-01-01T13:00:00.123457Z"));
    private static final Receipt QUEUED = new Receipt(new Command(new Target(REQUESTER, Action.EXPORT, CRITERIA, PROJECTION),
            fixtureId(11), fixtureId(12), fixtureId(8), fixtureId(13), fixtureId(14), 6_000_000_042L), JOB);

    @Test void sameAttemptReadAndCasNeverWaitThenConsumeCommitsOnce() throws Exception {
        var tx = new TenantTransactions(source(), AuditExportAttemptContentionPostgresIT::checkConnection);
        var store = new JdbcAuditExportAttemptStore();
        tx.run(TENANT, c -> {
            assertEquals(1, new JdbcAuditExportJobs().insertQueuedJobAndReceipt(c, REQUESTER, "pm55-attempt-contention", QUEUED));
            assertEquals(1, new JdbcAuditExportQueuedAudit().recordQueued(c, QUEUED,
                    new RequestIds("synthetic-attempt-contention", fixtureId(37).toString())));
            return null;
        });
        // Already-committed V015 proof, then a separately committed synthetic lease. No issue/worker path.
        var window = tx.run(TENANT, c -> {
            try (var q = c.prepareStatement("select ops.has_audit_export_queue_proof(?, ?)")) {
                q.setObject(1, TENANT);
                q.setObject(2, JOB);
                try (var r = q.executeQuery()) {
                    assertTrue(r.next());
                    assertTrue(r.getBoolean(1));
                    assertFalse(r.next());
                }
            }
            var now = dbNow(c);
            var lease = new Window(now.minusSeconds(10), now.plusSeconds(240), now.plusSeconds(230));
            seedAttempt(c, lease);
            return lease;
        });
        var queueBefore = tx.run(TENANT, AuditExportAttemptContentionPostgresIT::queueSnapshot);
        var available = tx.run(TENANT, c -> {
            counts(c, "1/1/1/0");
            var row = state(c);
            assertEquals("AVAILABLE", row.state());
            assertNull(row.consumedAt());
            return row;
        });

        // The outer transaction cannot release this exact row lock until both contenders return.
        tx.run(TENANT, locker -> {
            var lockerPid = pid(locker);
            lockExactAttempt(locker);
            var busy = assertThrows(SQLException.class, () -> tx.run(TENANT, contender -> {
                configureContender(contender, lockerPid, window);
                return store.readLocked(contender, LEASE_IDENTITY, JOB, ATTEMPT);
            }));
            assertEquals("55P03", busy.getSQLState(), "NOWAIT, not statement_timeout (57014)");
            System.out.println("ATTEMPT_CONTENTION_IT read_busy different_backend=true lock_timeout=0 statement_timeout=4s sqlstate=55P03");

            tx.run(TENANT, contender -> {
                configureContender(contender, lockerPid, window);
                // No readLocked on this connection: exercise V016's internal NOWAIT independently.
                assertEquals(0, store.consume(contender, LEASE_IDENTITY, JOB, ATTEMPT, window.deadline()));
                // CAS caught lock_not_available internally; the transaction is still usable, not aborted.
                assertEquals(available, state(contender));
                counts(contender, "1/1/1/0");
                return null;
            });
            assertEquals(available, state(locker));
            System.out.println("ATTEMPT_CONTENTION_IT cas_busy different_backend=true lock_timeout=0 statement_timeout=4s"
                    + " changed=0 transaction_usable=true still_locked=true counts_jobs_audit_attempts_consumed=1/1/1/0");
            return null;
        });

        var consumed = tx.run(TENANT, writer -> {
            assertTrue(dbNow(writer).isBefore(window.deadline()));
            assertEquals(new JdbcAuditExportAttempts.Lease(LEASE_IDENTITY, JOB, ATTEMPT,
                            JdbcAuditExportAttempts.State.AVAILABLE, window.from(), window.until()),
                    store.readLocked(writer, LEASE_IDENTITY, JOB, ATTEMPT));
            assertEquals(1, store.consume(writer, LEASE_IDENTITY, JOB, ATTEMPT, window.deadline()));
            var row = state(writer);
            assertEquals("CONSUMED", row.state());
            assertNotNull(row.consumedAt());
            assertFalse(row.consumedAt().isBefore(window.from()));
            assertTrue(row.consumedAt().isBefore(window.deadline()));
            var writerPid = pid(writer);
            tx.run(TENANT, observer -> {
                assertNotEquals(writerPid, pid(observer));
                assertEquals(available, state(observer));
                counts(observer, "1/1/1/0");
                return null;
            });
            return row;
        });
        tx.run(TENANT, observer -> {
            assertEquals(consumed, state(observer));
            assertTrue(dbNow(observer).isBefore(window.deadline()), "Replay must not be rejected merely because of expiry");
            assertNull(store.readLocked(observer, LEASE_IDENTITY, JOB, ATTEMPT));
            assertEquals(0, store.consume(observer, LEASE_IDENTITY, JOB, ATTEMPT, window.deadline()));
            assertEquals(consumed, state(observer));
            assertEquals(queueBefore, queueSnapshot(observer));
            counts(observer, "1/1/1/1");
            return null;
        });
        System.out.println("ATTEMPT_CONTENTION_IT commit read=AVAILABLE changed=1 independent_before=AVAILABLE independent_after=CONSUMED"
                + " replay_read=null replay_cas=0 unchanged=true counts_jobs_audit_attempts_consumed=1/1/1/1");
    }

    private static void configureContender(Connection c, String lockerPid, Window window) throws SQLException {
        assertNotEquals(lockerPid, pid(c));
        scalar(c, "select set_config('lock_timeout', '0', true)");
        scalar(c, "select set_config('statement_timeout', '4s', true)");
        assertEquals("0", scalar(c, "show lock_timeout"));
        assertEquals("4s", scalar(c, "show statement_timeout"));
        var now = dbNow(c);
        assertFalse(now.isBefore(window.from()));
        assertTrue(now.isBefore(window.deadline()));
    }

    private static void lockExactAttempt(Connection c) throws SQLException {
        try (var q = c.prepareStatement("""
                select state from ops.audit_export_attempt
                 where tenant_id = ? and job_id = ? and attempt_id = ?
                 for update nowait
                """)) {
            bindKey(q);
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                assertEquals("AVAILABLE", r.getString(1));
                assertFalse(r.next());
            }
        }
    }

    private static void seedAttempt(Connection c, Window w) throws SQLException {
        try (var q = c.prepareStatement("""
                insert into ops.audit_export_attempt (tenant_id, job_id, attempt_id, service_id, authentication_revision,
                    state, available_from, available_until) values (?, ?, ?, ?, ?, 'AVAILABLE', ?, ?)
                """)) {
            bindKey(q);
            q.setObject(4, LEASE_IDENTITY.service());
            q.setObject(5, LEASE_IDENTITY.authenticationRevision());
            q.setObject(6, w.from().atOffset(ZoneOffset.UTC));
            q.setObject(7, w.until().atOffset(ZoneOffset.UTC));
            assertEquals(1, q.executeUpdate());
        }
    }

    private static void bindKey(java.sql.PreparedStatement q) throws SQLException {
        q.setObject(1, TENANT);
        q.setObject(2, JOB);
        q.setObject(3, ATTEMPT);
    }

    private static Row state(Connection c) throws SQLException {
        try (var q = c.prepareStatement("""
                select state, consumed_at, xmin::text, to_jsonb(a)::text from ops.audit_export_attempt a
                 where tenant_id = ? and job_id = ? and attempt_id = ?
                """)) {
            bindKey(q);
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                var at = r.getObject(2, OffsetDateTime.class);
                var result = new Row(r.getString(1), at == null ? null : at.toInstant(), r.getString(3), r.getString(4));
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

    private static void counts(Connection c, String expected) throws SQLException {
        assertEquals(expected, scalar(c, """
                select (select count(*) from ops.audit_export_job where status = 'QUEUED') || '/' ||
                       (select count(*) from ops.audit_record) || '/' ||
                       (select count(*) from ops.audit_export_attempt) || '/' ||
                       (select count(*) from ops.audit_export_attempt where state = 'CONSUMED')
                """));
    }

    private static String pid(Connection c) throws SQLException { return scalar(c, "select pg_backend_pid()::text"); }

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
                select (current_user = session_user and current_user = 'pm55_attempt_race_owner'
                        and current_database() = 'pm55_attempt_race_fixture'
                        and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                        and (select ssl from pg_stat_ssl where pid = pg_backend_pid())
                        and current_setting('server_version_num')::integer = 170012
                        and exists (select from pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                        and not pg_has_role('oa_runtime', current_user, 'MEMBER')
                        and not has_any_column_privilege('oa_runtime', 'ops.audit_export_attempt', 'SELECT,INSERT,UPDATE,REFERENCES')
                        and not has_function_privilege('oa_runtime',
                            'ops.consume_audit_export_attempt(uuid,uuid,uuid,uuid,uuid,timestamptz)', 'EXECUTE'))::text
                """));
    }

    private static PGSimpleDataSource source() throws Exception {
        var dir = Path.of(System.getenv("OA_PM55_ATTEMPT_CONTENTION_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm55-ar-tmp-"));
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
    private record Window(Instant from, Instant until, Instant deadline) {}
}
