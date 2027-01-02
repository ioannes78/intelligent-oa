package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantExecution.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.IdentityDirectory.VerifiedHuman;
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

/** Scoped JDBC qualification only: real V008–V011, synthetic session, policy, reason and no-write enqueue. */
@EnabledIfEnvironmentVariable(named = "OA_PM08_NATIVE_EXECUTION", matches = "disposable-pg17-only")
class Pm08GrantExecutionPostgresIT {
    private static final String OWNER = "pm08_execution_owner", DB = "pm08_execution_fixture";
    private static final UUID TENANT = id(1), COMPANY = id(2), REQUESTER = id(5), BENEFICIARY_APPOINTMENT = id(7),
            APPROVER = id(8), EXECUTOR = id(9), BENEFICIARY = id(10), ACCOUNT = id(13), APPOINTMENT = id(14), RELEASE = id(16);
    private static final VerifiedHuman HUMAN = new VerifiedHuman("https://fixture.invalid/pm08", "synthetic-executor");
    private static final AuthenticatedSession SESSION = new AuthenticatedSession(HUMAN, id(15));
    private static final Performer ACTOR = new Performer(TENANT, ACCOUNT, EXECUTOR, APPOINTMENT);
    private static final JdbcVersionedGrantStore STORE = new JdbcVersionedGrantStore();
    private static final JdbcGrantExecutionReceipts RECEIPTS = new JdbcGrantExecutionReceipts();
    private static final JdbcGrantExecutionAudit AUDIT = new JdbcGrantExecutionAudit();
    private static final long POLICY = 7_000_000_042L;

    @Test void deniesBeforeApprovalWithoutWriting() throws Exception {
        var tx = transactions();
        var f = tx.run(TENANT, c -> seed(c, 20, null, false));
        tx.run(TENANT, observer -> {
            var before = snapshot(observer, f);
            assertEquals(List.of(), before.history());
            assertNull(before.head());
            var ports = new Ports(f, observer, before);
            assertEquals(ErrorCode.ACCESS_DENIED, assertThrows(Failure.class,
                    () -> ports.service(tx).execute(SESSION, f.command(), f.key().key(), f.trace())).code());
            assertEquals(List.of("session"), ports.calls);
            assertEquals(before, snapshot(observer, f));
            System.out.printf("PM08_IT preapproval ACCESS_DENIED writer=%d observer=%d effects_unchanged=true%n",
                    ports.writerPid, pid(observer));
            return null;
        });
    }

    @Test void commitsActivationAndRevocationWithRealAuditAndReceipts() throws Exception {
        var tx = transactions();
        var issue = tx.run(TENANT, c -> seed(c, 40, null, true));
        var activated = exercise(tx, issue, null, null);
        var revoke = tx.run(TENANT, c -> seed(c, 60, issue, true));
        var revoked = exercise(tx, revoke, activated, null);
        assertEquals(new Head(issue.command().grant(), 1, State.REVOKED, issue.command().request(),
                activated.issueTransition(), issue.proposal().terms()), revoked);
        tx.run(TENANT, c -> {
            assertEquals(new Receipt(issue.command(), new Effect(activated.id(), 0, State.ACTIVE,
                    activated.issueTransition())), RECEIPTS.read(c, issue.key()));
            return null;
        });
    }

    @Test void realAuditAccountLockFailureRollsBackJournalCasAndEpoch() throws Exception {
        var tx = transactions();
        var f = tx.run(TENANT, c -> seed(c, 80, null, true));
        tx.run(TENANT, blocker -> {
            // V011 takes FOR SHARE NOWAIT on the actor account. No fixture writes, no DDL or missing ACLs.
            assertEquals(ACCOUNT, scalar(blocker, UUID.class,
                    "select id from iam.account where tenant_id = ? and id = ? for no key update nowait", TENANT, ACCOUNT));
            assertNull(exercise(tx, f, null, pid(blocker)));
            return null;
        });
    }

    private static Head exercise(TenantTransactions tx, Fixture f, Head oldHead, Integer blocker) throws SQLException {
        return tx.run(TENANT, observer -> {
            var before = snapshot(observer, f);
            assertEquals(List.of(f.approval()), before.history());
            assertEquals(oldHead, before.head());
            assertNull(before.receipt());
            assertNull(before.audit());
            var ports = new Ports(f, observer, before);
            var service = ports.service(tx);
            if (blocker != null) {
                var error = assertThrows(SQLException.class,
                        () -> service.execute(SESSION, f.command(), f.key().key(), f.trace()));
                assertEquals("55P03", error.getSQLState());
                assertTrue(error.getMessage().contains("relation \"account\""), error::getMessage);
                assertNotEquals(blocker, ports.writerPid);
                assertNotEquals(blocker, pid(observer));
                assertEquals(List.of("session", "authority", "reason", "receipt-read", "audit"), ports.calls);
                assertEquals(before, snapshot(observer, f));
                assertNotNull(ports.change);
                System.out.printf("PM08_IT rollback action=%s sqlstate=%s writer=%d observer=%d blocker=%d "
                                + "writer_staged=seq2,grant,epoch outside_before=unchanged outside_after=unchanged%n",
                        f.command().action().code(), error.getSQLState(), ports.writerPid, pid(observer), blocker);
                return null;
            }
            var result = service.execute(SESSION, f.command(), f.key().key(), f.trace());
            assertEquals(List.of("session", "authority", "reason", "receipt-read", "audit", "enqueue-fixture", "receipt-save"), ports.calls);
            assertEquals(ports.change.effect(), result);
            var after = snapshot(observer, f);
            assertEquals(ports.staged, after);
            assertEquals(ports.expectedHead(), after.head());
            System.out.printf("PM08_IT commit action=%s writer=%d observer=%d version=%d state=%s epoch=%d->%d "
                            + "outside_before=unchanged outside_after=seq2,grant,epoch,audit,receipt%n",
                    f.command().action().code(), ports.writerPid, pid(observer), result.version(), result.state(), before.epoch(), after.epoch());
            return after.head();
        });
    }

    private static final class Ports implements HumanSessionSource, EvidenceSource, ReasonSource, Receipts {
        private final Fixture f;
        private final Connection observer;
        private final Snapshot before;
        private final List<String> calls = new ArrayList<>();
        private Boundary boundary;
        private Connection writer;
        private int writerPid;
        private Change change;
        private Snapshot staged;

        Ports(Fixture f, Connection observer, Snapshot before) {
            this.f = f;
            this.observer = observer;
            this.before = before;
        }

        GrantExecution service(TenantTransactions tx) {
            return new GrantExecution(tx, STORE, this, this, this, this, this::audit, this::enqueue);
        }

        @Override public UUID tenantFor(AuthenticatedSession session) { assertEquals(SESSION, session); return TENANT; }

        @Override public Performer current(Connection c, AuthenticatedSession session, Boundary locked) throws SQLException {
            assertEquals(SESSION, session);
            assertEquals(TENANT, locked.tenant());
            assertEquals(before.epoch(), locked.epoch());
            writer = c;
            boundary = locked;
            writerPid = pid(c);
            assertNotEquals(writerPid, pid(observer));
            check(c, "session");
            return ACTOR;
        }

        @Override public Decision read(Connection c, Boundary locked, Performer actor, Proposal proposal,
                                       Action action, Transition approval) throws SQLException {
            check(c, "authority");
            assertNotNull(f.approval());
            assertEquals(f.approval(), approval);
            assertEquals(boundary, locked);
            assertEquals(ACTOR, actor);
            assertEquals(f.proposal(), proposal);
            assertEquals(f.command().action(), action);
            return new Decision(locked, proposal, approval, new Capability(proposal.request(), actor, action, "R04",
                    POLICY, true, true, true, false), action == Action.ACTIVATE ? Beneficiary.CURRENT : Beneficiary.HISTORICAL);
        }

        @Override public boolean canReadEffect(Connection c, Boundary b, Performer p, Proposal q, Effect old) {
            return fail("Not a replay test");
        }

        @Override public ReasonBinding read(Connection c, Performer actor, UUID ref, Instant now) throws SQLException {
            check(c, "reason");
            assertEquals(ACTOR, actor);
            assertEquals(f.command().reasonRef(), ref);
            assertEquals(boundary.now(), now);
            return new ReasonBinding(actor, f.proposal(), f.command(), f.proposal().terms().validFrom(), f.proposal().terms().validTo());
        }

        @Override public Receipt read(Connection c, ReceiptKey key) throws SQLException {
            check(c, "receipt-read");
            assertEquals(f.key(), key);
            return RECEIPTS.read(c, key);
        }

        private int audit(Connection c, Change change, UUID trace) throws SQLException {
            check(c, "audit");
            this.change = change;
            assertEquals(f.trace(), trace);
            assertEquals(ACTOR, change.actor());
            assertEquals(f.proposal(), change.proposal());
            assertEquals(f.approval(), change.approval());
            assertEquals(before.head(), change.before());
            assertEquals(before.epoch(), change.previousEpoch());
            assertEquals(before.epoch() + 1, change.nextEpoch());
            var cmd = f.command();
            var effect = change.effect();
            var q = f.proposal().request();
            var isIssue = cmd.action() == Action.ACTIVATE;
            assertEquals(new Effect(q.grantId(), isIssue ? 0 : 1, isIssue ? State.ACTIVE : State.REVOKED,
                    change.execution().id()), effect);
            assertEquals(new Transition(TENANT, q.id(), q.proposalRef(), q.proposalVersion(), effect.execution(),
                    2, cmd.action(), ACTOR.person(), POLICY, cmd.approval(), boundary.now()), change.execution());
            assertEquals(new Snapshot(List.of(f.approval(), change.execution()), expectedHead(), before.epoch() + 1,
                    !before.fence(), null, null), snapshot(c, f));
            assertEquals(before, snapshot(observer, f));
            return AUDIT.append(c, change, trace);
        }

        private int enqueue(Connection c, Change change) throws SQLException {
            check(c, "enqueue-fixture");
            assertEquals(this.change, change);
            return 1; // No queue or event is written; durable outbox contract is outside this qualification.
        }

        @Override public int save(Connection c, ReceiptKey key, Receipt receipt) throws SQLException {
            check(c, "receipt-save");
            assertEquals(f.key(), key);
            assertEquals(new Receipt(f.command(), change.effect()), receipt);
            int rows = RECEIPTS.save(c, key, receipt);
            assertEquals(1, rows);
            staged = snapshot(c, f);
            assertEquals(new Snapshot(List.of(f.approval(), change.execution()), expectedHead(), before.epoch() + 1,
                    !before.fence(), receipt, change.effect().execution()), staged);
            assertEquals(before, snapshot(observer, f));
            return rows;
        }

        Head expectedHead() {
            var returned = change.effect();
            return new Head(returned.grant(), returned.version(), returned.state(), before.head() == null
                    ? f.command().request() : before.head().issueRequest(), before.head() == null
                    ? returned.execution() : before.head().issueTransition(), f.proposal().terms());
        }

        private void check(Connection c, String name) throws SQLException {
            assertSame(writer, c);
            assertFalse(c.getAutoCommit());
            assertEquals(Connection.TRANSACTION_READ_COMMITTED, c.getTransactionIsolation());
            assertEquals(TENANT, scalar(c, UUID.class, "select iam.current_tenant()"));
            calls.add(name);
        }
    }

    private record Fixture(Proposal proposal, Transition approval, Command command, ReceiptKey key, UUID trace) {}
    private record Snapshot(List<Transition> history, Head head, long epoch, boolean fence, Receipt receipt, UUID audit) {}

    private static Snapshot snapshot(Connection c, Fixture f) throws SQLException {
        var request = f.proposal().request();
        assertEquals(request, STORE.request(c, TENANT, request.id()));
        assertEquals(f.proposal(), STORE.proposal(c, request));
        var history = STORE.history(c, request);
        var head = STORE.grant(c, TENANT, request.grantId());
        long epoch = scalar(c, Long.class, "select authz_epoch from iam.tenant where id = ?", TENANT);
        boolean fence = scalar(c, Boolean.class, "select write_flip from iam.org_write_guard where tenant_id = ?", TENANT);
        var receipt = RECEIPTS.read(c, f.key());
        UUID audit = null;
        try (var q = c.prepareStatement("""
                select id, actor_id, assignment_id, actor_type, action_code, policy_version, outcome, reason_code,
                       stream_key, resource_ref = jsonb_build_object('resourceId', ?::uuid, 'rowVersion', ?::bigint,
                       'companyId', ?::uuid, 'approvalId', ?::uuid) as exact_refs
                  from ops.audit_record where tenant_id = ? and trace_id = ?
                """)) {
            var cmd = f.command();
            q.setObject(1, cmd.grant());
            q.setLong(2, cmd.action() == Action.ACTIVATE ? 0 : 1);
            q.setObject(3, COMPANY);
            q.setObject(4, cmd.approval());
            q.setObject(5, TENANT);
            q.setString(6, f.trace().toString());
            try (var rows = q.executeQuery()) {
                if (rows.next()) {
                    audit = rows.getObject("id", UUID.class);
                    assertEquals(2, history.size());
                    assertEquals(history.getLast().id(), audit);
                    assertEquals(ACCOUNT, rows.getObject("actor_id", UUID.class));
                    assertEquals(APPOINTMENT, rows.getObject("assignment_id", UUID.class));
                    assertEquals("HUMAN", rows.getString("actor_type"));
                    assertEquals(cmd.action().code(), rows.getString("action_code"));
                    assertEquals(POLICY, rows.getLong("policy_version"));
                    assertEquals("ALLOW", rows.getString("outcome"));
                    assertEquals("AUTHORIZED", rows.getString("reason_code"));
                    assertEquals("grant-execution-v1", rows.getString("stream_key"));
                    assertTrue(rows.getBoolean("exact_refs"));
                    assertFalse(rows.next());
                }
            }
        }
        return new Snapshot(history, head, epoch, fence, receipt, audit);
    }

    private static Fixture seed(Connection c, int base, Fixture issue, boolean approved) throws SQLException {
        var now = scalar(c, OffsetDateTime.class, "select clock_timestamp()").toInstant();
        var operation = issue == null ? Operation.ISSUE : Operation.REVOKE;
        var request = new Request(TENANT, id(base), REQUESTER, BENEFICIARY_APPOINTMENT, BENEFICIARY, operation,
                issue == null ? id(base + 1) : issue.command().grant(), issue == null ? null : 0L, id(base + 2), 73, now);
        var terms = issue == null ? new Terms(TENANT, COMPANY, BENEFICIARY_APPOINTMENT, BENEFICIARY, RELEASE,
                "synthetic-pm08", now.minusSeconds(60), now.plusSeconds(3600)) : issue.proposal().terms();
        update(c, """
                insert into iam.grant_review_request (tenant_id, id, requester_person_id, beneficiary_appointment_id, beneficiary_person_id,
                       proposal_type, proposed_grant_id, expected_grant_version, proposal_ref, proposal_version, requested_at)
                values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, TENANT, request.id(), REQUESTER, BENEFICIARY_APPOINTMENT, BENEFICIARY, operation.name(), request.grantId(),
                request.expectedGrantVersion(), request.proposalRef(), request.proposalVersion(), stamp(now));
        update(c, """
                insert into iam.grant_proposal (tenant_id, request_id, proposal_ref, proposal_version, company_id,
                       published_role_release_id, purpose, valid_from, valid_to)
                values (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, TENANT, request.id(), request.proposalRef(), request.proposalVersion(), COMPANY, RELEASE,
                terms.purpose(), stamp(terms.validFrom()), stamp(terms.validTo()));
        var approvalId = id(base + 3);
        Transition approval = null;
        if (approved) {
            var approver = new Performer(TENANT, id(17), APPROVER, id(18));
            var approvalPlan = plan(request, List.of(), approver, new Intent(request.id(), Action.APPROVE, 0, null),
                    new Capability(request, approver, Action.APPROVE, "R11", 5, true, true, true, false), null, approvalId, now);
            new JdbcGrantReviewJournal().appendDecision(c, approvalPlan);
            approval = approvalPlan.entry();
        }
        var command = new Command(request.id(), request.grantId(), issue == null ? Action.ACTIVATE : Action.REVOKE,
                approvalId, request.expectedGrantVersion(), id(base + 4));
        return new Fixture(new Proposal(request, terms), approval, command,
                new ReceiptKey(TENANT, ACCOUNT, APPOINTMENT, "synthetic-pm08-" + base), id(base + 5));
    }

    private static TenantTransactions transactions() throws Exception {
        var dir = Path.of(System.getenv("OA_PM08_EXECUTION_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm08-x-tmp-"));
        int port = Integer.parseInt(Files.readString(dir.resolve("port")).strip());
        assertTrue(port > 1024 && port != 5432 && port <= 65535);
        var pg = new PGSimpleDataSource();
        pg.setServerNames(new String[]{"127.0.0.1"});
        pg.setPortNumbers(new int[]{port});
        pg.setDatabaseName(DB);
        pg.setUser(OWNER);
        pg.setPassword(Files.readString(dir.resolve(OWNER + ".secret")).strip());
        pg.setSslMode("verify-full");
        pg.setSslRootCert(dir.resolve("server.crt").toString());
        pg.setConnectTimeout(4);
        pg.setSocketTimeout(12);
        return new TenantTransactions(pg, c -> assertTrue(scalar(c, Boolean.class, """
                select current_user = session_user and current_user = ? and current_database() = ?
                    and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                    and (select ssl from pg_stat_ssl where pid = pg_backend_pid())
                    and current_setting('server_version_num')::integer = 170012
                    and exists (select from pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                    and not pg_has_role('oa_runtime', current_user, 'MEMBER')
                    and not has_any_column_privilege('oa_runtime', 'iam.versioned_grant', 'SELECT,INSERT,UPDATE')
                    and not has_any_column_privilege('oa_runtime', 'ops.grant_execution_receipt', 'SELECT,INSERT')
                    and not has_function_privilege('oa_runtime', 'ops.append_grant_execution_audit(uuid,uuid,uuid,uuid,bigint,text)', 'EXECUTE')
                """, OWNER, DB)));
    }

    private static int pid(Connection c) throws SQLException { return scalar(c, Integer.class, "select pg_backend_pid()"); }
    private static OffsetDateTime stamp(Instant at) { return at.atOffset(ZoneOffset.UTC); }

    private static void update(Connection c, String sql, Object... values) throws SQLException {
        try (var q = c.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) q.setObject(i + 1, values[i]);
            assertEquals(1, q.executeUpdate());
        }
    }

    private static <T> T scalar(Connection c, Class<T> type, String sql, Object... values) throws SQLException {
        try (var q = c.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) q.setObject(i + 1, values[i]);
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                T value = r.getObject(1, type);
                assertFalse(r.next());
                return value;
            }
        }
    }

    private static UUID id(int last) { return UUID.fromString("3a080000-0000-4000-8000-0000000000%02d".formatted(last)); }
}
