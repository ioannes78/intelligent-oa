package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.*;
import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class JdbcAuditExportJobsTest {
    private static final Current CURRENT = new Current(id(1), id(2), id(3), id(4), id(5), id(6), 8, 9, 10);
    private static final Instant FROM = Instant.parse("2026-12-30T08:00:00.000001Z"), TO = FROM.plusSeconds(90);
    private static final Criteria WINDOW = new Criteria(Scope.CURRENT_COMPANY, FROM, TO);
    private static final Command COMMAND = new Command(new Target(CURRENT, Action.EXPORT, WINDOW, PROJECTION),
            id(11), id(12), id(13), id(14), id(15), 25L);
    private static final Receipt EFFECT = new Receipt(COMMAND, id(16));
    private static final String KEY = "Synth-export.1";
    private final JdbcAuditExportJobs store = new JdbcAuditExportJobs();

    @Test void capturesExactJobAndApprovalBindingsInOneRowAndNoUpsert() throws SQLException {
        var jdbc = new Jdbc();
        assertEquals(1, store.insertQueuedJobAndReceipt(jdbc.connection, CURRENT, KEY, EFFECT));
        assertEquals(List.of("lock", "insert"), jdbc.calls);
        assertEquals(Map.of(1, id(1), 2, id(3), 3, id(5), 4, KEY, 5, id(1)), jdbc.binds.getFirst());
        var expected = List.of(id(1), id(3), id(5), KEY, id(16), id(4), id(2), id(6), 8L, 9L, 10L,
                FROM.atOffset(ZoneOffset.UTC), TO.atOffset(ZoneOffset.UTC), id(11), id(12), id(13), id(14), id(15), 25L, id(1));
        for (int i = 0; i < expected.size(); i++) assertEquals(expected.get(i), jdbc.binds.getLast().get(i + 1));
        for (String no : List.of("ON CONFLICT", "UPDATE", "ops.audit_record", "reason", "payload", "artifact")) {
            assertFalse(jdbc.sql.getLast().contains(no));
        }
    }

    @Test void historicalReceiptUsesOriginalContextNotTheNewSessionEpochOrCompany() throws SQLException {
        var jdbc = new Jdbc(); jdbc.rows = List.of(row());
        var changed = new Current(id(1), id(99), id(3), id(42), id(5), id(71), 11, 12, 13);
        assertEquals(EFFECT, store.lockAndFind(jdbc.connection, changed, KEY));
        assertEquals(List.of("lock", "find"), jdbc.calls);
        assertEquals(Map.of(1, id(1), 2, id(3), 3, id(5), 4, KEY), jdbc.binds.getLast());
        assertTrue(jdbc.sql.getLast().contains("tenant_id = iam.current_tenant()"));
        assertFalse(jdbc.sql.getLast().contains("join"));
        assertNull(store.lockAndFind(new Jdbc().connection, CURRENT, KEY));
    }

    @Test void lockContentionAndMissingTenantAreNotCleanMissesAndNeverQueryJobs() {
        for (var state : List.of("55P03", "42501")) {
            var jdbc = new Jdbc(); jdbc.lockRows = state.equals("42501") ? List.of() : List.of(Map.of("locked", false));
            assertEquals(state, assertThrows(SQLException.class, () -> store.lockAndFind(jdbc.connection, CURRENT, KEY)).getSQLState());
            assertEquals(List.of("lock"), jdbc.calls);
        }
        for (var malformed : List.<List<Map<String, Object>>>of(List.of(Map.of()),
                List.of(Map.of("locked", true), Map.of("locked", true)))) {
            var jdbc = new Jdbc(); jdbc.lockRows = malformed;
            assertThrows(SQLException.class, () -> store.lockAndFind(jdbc.connection, CURRENT, KEY));
            assertEquals(List.of("lock"), jdbc.calls);
        }
    }

    @Test void malformedOrCrossScopeResultNeverYieldsAReceipt() {
        for (var mutation : List.of(Map.entry("tenant_id", id(40)), Map.entry("requested_account_id", id(40)),
                Map.entry("requested_appointment_id", id(40)), Map.entry("command_key", "wrong"), Map.entry("status", "DONE"),
                Map.entry("approval_version", new UUID(0,0)), Map.entry("approver_person_id", CURRENT.person()),
                Map.entry("context_version", 0L), Map.entry("export_policy_revision", -1L),
                Map.entry("window_to", FROM.atOffset(ZoneOffset.UTC)))) {
            var jdbc = new Jdbc(); var corrupt = row(); corrupt.put(mutation.getKey(), mutation.getValue()); jdbc.rows = List.of(corrupt);
            assertThrows(SQLException.class, () -> store.lockAndFind(jdbc.connection, CURRENT, KEY), mutation.getKey());
        }
        var duplicate = new Jdbc(); duplicate.rows = List.of(row(), row());
        assertThrows(SQLException.class, () -> store.lockAndFind(duplicate.connection, CURRENT, KEY));
    }

    @Test void verifiesTransactionAndFullEffectBeforeAcquiringLock() {
        var jdbc = new Jdbc();
        jdbc.auto = true;
        assertThrows(SQLException.class, () -> store.lockAndFind(jdbc.connection, CURRENT, KEY));
        jdbc.auto = false; jdbc.isolation = Connection.TRANSACTION_REPEATABLE_READ;
        assertThrows(SQLException.class, () -> store.lockAndFind(jdbc.connection, CURRENT, KEY));
        jdbc.isolation = Connection.TRANSACTION_READ_COMMITTED;
        assertThrows(SQLException.class, () -> store.lockAndFind(jdbc.connection, CURRENT, "key:unsafe"));
        var read = new Command(new Target(CURRENT, Action.READ, WINDOW, PROJECTION), id(11), id(12), id(13), id(14), id(15), 25L);
        var narrow = new Command(new Target(CURRENT, Action.EXPORT, WINDOW, Set.of(Field.ID)), id(11), id(12), id(13), id(14), id(15), 25L);
        for (var cmd : List.of(read, narrow, new Command(COMMAND.target(), id(11), null, id(13), id(14), id(15), 25L),
                new Command(COMMAND.target(), id(11), id(12), id(13), id(14), id(15), -1L))) {
            assertThrows(SQLException.class, () -> store.insertQueuedJobAndReceipt(jdbc.connection, CURRENT, KEY, new Receipt(cmd, id(16))));
        }
        assertTrue(jdbc.calls.isEmpty());
    }

    @Test void requiresExactlyOneWriteAndNeverRecoversThroughAnUpsertOrReplay() {
        for (int count : List.of(0, 2)) {
            var jdbc = new Jdbc(); jdbc.updated = count;
            assertThrows(SQLException.class, () -> store.insertQueuedJobAndReceipt(jdbc.connection, CURRENT, KEY, EFFECT));
            assertEquals(List.of("lock", "insert"), jdbc.calls);
        }
        var jdbc = new Jdbc(); jdbc.insertFailure = new SQLException("duplicate", "23505");
        assertSame(jdbc.insertFailure, assertThrows(SQLException.class,
                () -> store.insertQueuedJobAndReceipt(jdbc.connection, CURRENT, KEY, EFFECT)));
        assertEquals(List.of("lock", "insert"), jdbc.calls);
    }

    @Test void executionRequiresSameSnapshotQueueAuditPredicateThenExactLockedLease() throws SQLException {
        var jdbc = new Jdbc(); jdbc.rows = List.of(row());
        var worker = new AuditExportExecution.VerifiedWorker(id(1), id(40), id(41));
        var reader = new JdbcAuditExportAttempts((c, tenant, job, attempt) -> {
            assertSame(jdbc.connection, c); assertEquals(List.of("lock", "find"), jdbc.calls);
            assertEquals(id(1), tenant); assertEquals(EFFECT.jobId(), job); assertEquals(id(42), attempt);
            return new JdbcAuditExportAttempts.Lease(worker, job, attempt, JdbcAuditExportAttempts.State.AVAILABLE, FROM, TO);
        });
        var found = reader.lock(jdbc.connection, worker, EFFECT.jobId(), id(42));
        assertEquals(new AuditExportExecution.Attempt(id(42), worker, EFFECT, FROM, TO), found);
        assertTrue(jdbc.sql.getFirst().contains("'oa:audit-export-execution:v1:'"));
        assertEquals(Map.of(1, id(1), 2, EFFECT.jobId(), 3, id(1)), jdbc.binds.getFirst());
        assertEquals(Map.of(1, id(1), 2, EFFECT.jobId()), jdbc.binds.getLast());
        assertTrue(jdbc.sql.getLast().contains("ops.has_audit_export_queue_proof(tenant_id, id)"));
        assertFalse(jdbc.sql.getLast().contains("ops.audit_record"));
        assertFalse(jdbc.sql.getLast().contains("command_key"));
    }

    @Test void missingProofOrContentionNeverLooksUpLease() throws SQLException {
        var jdbc = new Jdbc();
        var worker = new AuditExportExecution.VerifiedWorker(id(1), id(40), id(41));
        var reader = new JdbcAuditExportAttempts((c, tenant, job, attempt) -> { fail("must not look up the lease"); return null; });
        assertNull(reader.lock(jdbc.connection, worker, EFFECT.jobId(), id(42)));
        assertEquals(List.of("lock", "find"), jdbc.calls);
        jdbc.calls.clear(); jdbc.lockRows = List.of(Map.of("locked", false));
        assertEquals("55P03", assertThrows(SQLException.class, () -> reader.lock(jdbc.connection, worker, EFFECT.jobId(), id(42))).getSQLState());
        assertEquals(List.of("lock"), jdbc.calls);
    }

    @Test void validQueueProofDoesNotGrantRevokedMismatchedOrMalformedLease() throws SQLException {
        var jdbc = new Jdbc(); jdbc.rows = List.of(row());
        var worker = new AuditExportExecution.VerifiedWorker(id(1), id(40), id(41));
        var job = EFFECT.jobId(); var attempt = id(42);
        assertNull(new JdbcAuditExportAttempts((c,t,j,a) -> null).lock(jdbc.connection, worker, job, attempt));
        for (var lease : List.of(
                new JdbcAuditExportAttempts.Lease(worker, job, attempt, JdbcAuditExportAttempts.State.CONSUMED, FROM, TO),
                new JdbcAuditExportAttempts.Lease(worker, job, attempt, JdbcAuditExportAttempts.State.REVOKED, FROM, TO),
                new JdbcAuditExportAttempts.Lease(new AuditExportExecution.VerifiedWorker(id(1), id(40), id(99)), job, attempt, JdbcAuditExportAttempts.State.AVAILABLE, FROM, TO),
                new JdbcAuditExportAttempts.Lease(worker, job, id(99), JdbcAuditExportAttempts.State.AVAILABLE, FROM, TO),
                new JdbcAuditExportAttempts.Lease(worker, id(99), attempt, JdbcAuditExportAttempts.State.AVAILABLE, FROM, TO),
                new JdbcAuditExportAttempts.Lease(worker, job, attempt, JdbcAuditExportAttempts.State.AVAILABLE, TO, FROM))) {
            var reader = new JdbcAuditExportAttempts((c,t,j,a) -> lease);
            assertNull(reader.lock(jdbc.connection, worker, job, attempt));
        }
    }

    @Test void crossTenantOrDuplicateStoredRowsNeverReachLeaseLookup() {
        var jdbc = new Jdbc();
        var worker = new AuditExportExecution.VerifiedWorker(id(1), id(40), id(41));
        var reader = new JdbcAuditExportAttempts((c, tenant, job, attempt) -> { fail("must not look up the lease"); return null; });
        var wrong = row(); wrong.put("tenant_id", id(50));
        for (var rows : List.of(List.of(wrong), List.of(row(), row()))) {
            jdbc.rows = rows;
            assertThrows(SQLException.class, () -> reader.lock(jdbc.connection, worker, EFFECT.jobId(), id(42)));
        }
    }

    @Test void persistentAttemptReadUsesExactNowaitLockAndValidatesTheTuple() throws SQLException {
        var jdbc = new Jdbc(); var store = new JdbcAuditExportAttemptStore();
        var worker = new AuditExportExecution.VerifiedWorker(id(1), id(40), id(41));
        var row = new HashMap<String, Object>(Map.of("tenant_id", id(1), "job_id", id(16), "attempt_id", id(42),
                "service_id", id(40), "authentication_revision", id(41), "state", "AVAILABLE",
                "available_from", FROM.atOffset(ZoneOffset.UTC), "available_until", TO.atOffset(ZoneOffset.UTC)));
        jdbc.rows = List.of(row);
        assertEquals(new JdbcAuditExportAttempts.Lease(worker, id(16), id(42), JdbcAuditExportAttempts.State.AVAILABLE, FROM, TO),
                store.readLocked(jdbc.connection, id(1), id(16), id(42)));
        assertTrue(jdbc.sql.getLast().contains("for update nowait"));
        assertEquals(Map.of(1, id(1), 2, id(16), 3, id(42)), jdbc.binds.getLast());
        row.put("available_until", FROM.plusSeconds(301).atOffset(ZoneOffset.UTC));
        assertThrows(SQLException.class, () -> store.readLocked(jdbc.connection, id(1), id(16), id(42)));
        row.put("available_until", TO.atOffset(ZoneOffset.UTC)); row.put("tenant_id", id(99));
        assertThrows(SQLException.class, () -> store.readLocked(jdbc.connection, id(1), id(16), id(42)));
        jdbc.rows = List.of(); assertNull(store.readLocked(jdbc.connection, id(1), id(16), id(42)));
    }

    @Test void consumeBindsWorkerRevisionAndAbsoluteDeadlineAndAcceptsOnlyScalarZeroOrOne() throws SQLException {
        var jdbc = new Jdbc(); var store = new JdbcAuditExportAttemptStore();
        var worker = new AuditExportExecution.VerifiedWorker(id(1), id(40), id(41));
        for (int result : List.of(0, 1)) {
            jdbc.rows = List.of(Map.of("scalar", result));
            assertEquals(result, store.consume(jdbc.connection, worker, id(16), id(42), TO));
            assertEquals(Map.of(1, id(1), 2, id(16), 3, id(42), 4, id(40), 5, id(41), 6, TO.atOffset(ZoneOffset.UTC)),
                    jdbc.binds.getLast());
            assertTrue(jdbc.sql.getLast().contains("ops.consume_audit_export_attempt(?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::uuid, ?::timestamptz)"));
        }
        for (var malformed : List.<List<Map<String, Object>>>of(List.of(), List.of(Map.of()), List.of(Map.of("scalar", 2)),
                List.of(Map.of("scalar", 1), Map.of("scalar", 1)))) {
            jdbc.rows = malformed;
            assertThrows(SQLException.class, () -> store.consume(jdbc.connection, worker, id(16), id(42), TO));
        }
        jdbc.calls.clear();
        assertThrows(SQLException.class, () -> store.consume(jdbc.connection, worker, id(16), id(42), TO.plusNanos(1)));
        jdbc.auto = true;
        assertThrows(SQLException.class, () -> store.consume(jdbc.connection, worker, id(16), id(42), TO));
        assertTrue(jdbc.calls.isEmpty());
    }

    private static Map<String, Object> row() {
        return new HashMap<>(Map.ofEntries(Map.entry("tenant_id", id(1)), Map.entry("requested_session_id", id(2)),
                Map.entry("requested_account_id", id(3)), Map.entry("requested_person_id", id(4)), Map.entry("requested_appointment_id", id(5)),
                Map.entry("company_id", id(6)), Map.entry("context_version", 8L), Map.entry("account_epoch", 9L), Map.entry("tenant_epoch", 10L),
                Map.entry("window_from", FROM.atOffset(ZoneOffset.UTC)), Map.entry("window_to", TO.atOffset(ZoneOffset.UTC)),
                Map.entry("approval_ref", id(11)), Map.entry("approval_version", id(12)), Map.entry("approver_person_id", id(13)),
                Map.entry("read_version", id(14)), Map.entry("export_version", id(15)), Map.entry("id", id(16)),
                Map.entry("command_key", KEY), Map.entry("status", "QUEUED"), Map.entry("export_policy_revision", 25L)));
    }

    private static final class Jdbc {
        final Connection connection = proxy(Connection.class, this::connection);
        final List<String> calls = new ArrayList<>(), sql = new ArrayList<>();
        final List<Map<Integer, Object>> binds = new ArrayList<>();
        List<Map<String, Object>> lockRows = List.of(Map.of("locked", true)), rows = List.of();
        boolean auto;
        int isolation = Connection.TRANSACTION_READ_COMMITTED, updated = 1;
        SQLException insertFailure;
        Object connection(Object p, java.lang.reflect.Method m, Object[] a) {
            return switch (m.getName()) {
                case "getAutoCommit" -> auto;
                case "getTransactionIsolation" -> isolation;
                case "prepareStatement" -> query((String) a[0]);
                default -> throw new AssertionError(m.getName());
            };
        }
        PreparedStatement query(String statement) {
            var type = statement.contains("pg_try_advisory_xact_lock") ? "lock" : statement.startsWith("insert into") ? "insert" : "find";
            var bindings = new HashMap<Integer, Object>(); calls.add(type); binds.add(bindings); sql.add(statement);
            return proxy(PreparedStatement.class, (p, m, a) -> switch (m.getName()) {
                case "setLong", "setString", "setObject" -> { bindings.put((Integer) a[0], a[1]); yield null; }
                case "executeQuery" -> result(type.equals("lock") ? lockRows : rows);
                case "executeUpdate" -> { if (insertFailure != null) throw insertFailure; yield updated; }
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
        ResultSet result(List<Map<String, Object>> result) {
            var at = new int[]{-1}; var wasNull = new boolean[1];
            return proxy(ResultSet.class, (p, m, a) -> switch (m.getName()) {
                case "next" -> ++at[0] < result.size();
                case "getObject", "getString" -> result.get(at[0]).get(a[0]);
                case "getBoolean" -> {
                    var val = result.get(at[0]).get(a[0]); wasNull[0] = val == null; yield Boolean.TRUE.equals(val);
                }
                case "getInt" -> {
                    var val = result.get(at[0]).get("scalar"); wasNull[0] = val == null; yield val == null ? 0 : (int) val;
                }
                case "wasNull" -> wasNull[0];
                case "close" -> null;
                default -> throw new AssertionError(m.getName());
            });
        }
    }
    private static UUID id(long value) { return new UUID(0, value); }
    private static <T> T proxy(Class<T> type, InvocationHandler body) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, body));
    }
}
