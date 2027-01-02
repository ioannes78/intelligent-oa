package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantReviewDecisionTransaction.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import static internal.intelligentoa.authorization.LockedGrantAuthority.Denials;
import static internal.intelligentoa.authorization.LockedGrantAuthority.Publication;
import static internal.intelligentoa.authorization.LockedGrantAuthority.PublishedAction;
import static internal.intelligentoa.authorization.LockedGrantAuthority.RoleRelease;
import static internal.intelligentoa.authorization.LockedGrantAuthority.Scope;
import static internal.intelligentoa.authorization.LockedGrantAuthority.Version;
import static internal.intelligentoa.authorization.LockedGrantAuthority.Window;
import static internal.intelligentoa.authorization.LockedGrantReviewAuthority.*;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUDIT_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.GrantAppointmentReader.BeneficiaryState;
import internal.intelligentoa.authorization.GrantAppointmentReader.Membership;
import internal.intelligentoa.authorization.GrantExecution.Boundary;
import internal.intelligentoa.authorization.GrantExecution.HumanSessionSource;
import internal.intelligentoa.authorization.GrantExecution.Proposal;
import internal.intelligentoa.authorization.GrantExecution.Terms;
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
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.postgresql.ds.PGSimpleDataSource;

/** Journal-only PostgreSQL qualification. No real reason store, receipt or critical audit adapter. */
@EnabledIfEnvironmentVariable(named = "OA_PM07_NATIVE_DECISION", matches = "disposable-pg17-only")
class Pm07GrantDecisionPostgresIT {
    private static final String DATABASE = "pm07_decision_fixture", OWNER = "pm07_decision_owner";
    private static final UUID TENANT = id(1), COMPANY = id(2), REQUESTER = id(5), BENEFICIARY_APPOINTMENT = id(7),
            REVIEWER_PERSON = id(8), BENEFICIARY_PERSON = id(10), REASON = id(11), TRACE = id(12);
    private static final Performer ACTOR = new Performer(TENANT, id(13), REVIEWER_PERSON, id(14));
    private static final AuthenticatedSession SESSION = new AuthenticatedSession(
            new VerifiedHuman("https://fixture.invalid/pm07", "synthetic-reviewer"), id(15));
    private static final long POLICY_REVISION = 7_000_000_042L, EPOCH = 9;
    private static final Version TARGET = new Version(id(16), 2), REVIEWER = new Version(id(17), 3),
            APPROVE_RELEASE = new Version(id(18), 4), REJECT_RELEASE = new Version(id(19), 5);
    private static final String PURPOSE = "synthetic-pm07";
    private static final JdbcGrantReviewJournal JOURNAL = new JdbcGrantReviewJournal();

    @Test void approvePersistsExactJournalRow() throws Exception { exercise(Action.APPROVE, 20, false); }
    @Test void rejectPersistsExactJournalRow() throws Exception { exercise(Action.REJECT, 30, false); }
    @Test void auditPortFailureRollsBackStagedJournalRow() throws Exception { exercise(Action.REJECT, 40, true); }

    private static void exercise(Action action, int base, boolean failAudit) throws Exception {
        var tx = new TenantTransactions(source(), Pm07GrantDecisionPostgresIT::checkConnection);
        var proposal = tx.run(TENANT, c -> seed(c, base));
        var request = proposal.request();
        var command = new Command(request.id(), action, 0, REASON);
        var commandKey = "synthetic-pm07-" + base;
        var fixture = new Fixture(tx, proposal, command, commandKey, failAudit);
        fixture.before = tx.run(TENANT, c -> {
            assertEquals(List.of(), history(c, request));
            return effects(c);
        });
        var decision = new GrantReviewDecisionTransaction(tx, fixture, fixture::membership, fixture,
                fixture::reason, fixture::receipt, fixture::audit);
        if (failAudit) {
            assertEquals(AUDIT_UNAVAILABLE, assertThrows(Failure.class,
                    () -> decision.decide(SESSION, command, commandKey, TRACE)).code());
        } else {
            var returned = decision.decide(SESSION, command, commandKey, TRACE);
            assertNotNull(fixture.staged);
            assertEquals(fixture.staged.id(), returned);
        }
        assertEquals(2, fixture.sessionReads);
        assertEquals(2, fixture.membershipReads);
        assertEquals(2, fixture.governanceReads);
        assertEquals(2, fixture.reasonReads);
        assertEquals(1, fixture.receiptCalls);
        assertEquals(1, fixture.auditCalls);
        assertNotNull(fixture.staged);
        tx.run(TENANT, observer -> {
            assertNotEquals(fixture.writerPid, pid(observer));
            assertEquals(failAudit ? List.of() : List.of(fixture.staged), history(observer, request));
            assertEquals(failAudit ? 0 : 1, countDecisionId(observer, fixture.staged.id()));
            assertEquals(failAudit ? fixture.before : fixture.before.flip(), effects(observer));
            assertEquals(proposal, new JdbcVersionedGrantStore().proposal(observer, request));
            return null;
        });
        System.out.printf("PM07_IT %s action=%s request=%s decision=%s writer=%s observer_before=%s writer_staged=1 outside_before=0 outside_after=%d fence=%s grant_epoch_unchanged=true%n",
                failAudit ? "rollback" : "commit", action.code(), request.id(), fixture.staged.id(), fixture.writerPid,
                fixture.observerPid, failAudit ? 0 : 1, failAudit ? "restored" : "flipped");
    }

    private static Proposal seed(Connection c, int base) throws SQLException {
        var now = timestamp(c, "select statement_timestamp()");
        var request = new Request(TENANT, id(base), REQUESTER, BENEFICIARY_APPOINTMENT, BENEFICIARY_PERSON,
                Operation.ISSUE, id(base + 1), null, id(base + 2), 7_000_000_017L + base, now);
        var terms = new Terms(TENANT, COMPANY, request.beneficiaryAppointment(), request.beneficiaryPerson(),
                TARGET.id(), PURPOSE, now.minusSeconds(60), now.plusSeconds(3600));
        assertEquals(1, update(c, """
                insert into iam.grant_review_request (tenant_id, id, requester_person_id, beneficiary_appointment_id,
                       beneficiary_person_id, proposal_type, proposed_grant_id, proposal_ref, proposal_version, requested_at)
                values (?, ?, ?, ?, ?, 'ISSUE', ?, ?, ?, ?)
                """, TENANT, request.id(), REQUESTER, BENEFICIARY_APPOINTMENT, BENEFICIARY_PERSON,
                request.grantId(), request.proposalRef(), request.proposalVersion(), stamp(now)));
        assertEquals(1, update(c, """
                insert into iam.grant_proposal (tenant_id, request_id, proposal_ref, proposal_version, company_id,
                       published_role_release_id, purpose, valid_from, valid_to)
                values (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, TENANT, request.id(), request.proposalRef(), request.proposalVersion(), COMPANY, TARGET.id(),
                PURPOSE, stamp(terms.validFrom()), stamp(terms.validTo())));
        return new Proposal(request, terms);
    }

    /** These missing production ports bind one pre-seeded case. No port writes a receipt or an audit row. */
    private static final class Fixture implements HumanSessionSource, Governance {
        final TenantTransactions transactions;
        final Proposal proposal;
        final Command command;
        final String commandKey;
        final boolean failAudit;
        final Window validity;
        State before;
        Transition staged;
        Instant finalCheckedAt;
        int writerPid, observerPid, sessionReads, membershipReads, governanceReads, reasonReads, receiptCalls, auditCalls;

        Fixture(TenantTransactions transactions, Proposal proposal, Command command, String commandKey, boolean failAudit) {
            this.transactions = transactions;
            this.proposal = proposal;
            this.command = command;
            this.commandKey = commandKey;
            this.failAudit = failAudit;
            validity = new Window(proposal.terms().validFrom(), proposal.terms().validTo());
        }
        @Override public UUID tenantFor(AuthenticatedSession session) { assertEquals(SESSION, session); return TENANT; }
        @Override public Performer current(Connection c, AuthenticatedSession session, Boundary boundary) throws SQLException {
            assertEquals(SESSION, session);
            verifyBound(c);
            assertEquals(TENANT, boundary.tenant());
            assertEquals(EPOCH, boundary.epoch());
            if (++sessionReads == 1) writerPid = pid(c);
            else assertEquals(writerPid, pid(c));
            finalCheckedAt = boundary.now();
            return ACTOR;
        }
        Membership membership(Connection c, Boundary boundary, Performer actor, Terms terms) throws SQLException {
            verifyBound(c);
            assertEquals(ACTOR, actor);
            assertEquals(proposal.terms(), terms);
            membershipReads++;
            return new Membership(boundary, actor, COMPANY, terms, BeneficiaryState.CURRENT);
        }
        @Override public Snapshot read(Connection c, Key key) throws SQLException {
            verifyBound(c);
            assertEquals(ACTOR, key.actor());
            assertEquals(proposal, key.proposal());
            assertEquals(command.action(), key.action());
            governanceReads++;
            var release = key.action() == Action.APPROVE ? APPROVE_RELEASE : REJECT_RELEASE;
            return new Snapshot(key, POLICY_REVISION, Denials.COMPLETE_CLEAR,
                    new RoleRelease(TENANT, TARGET, "R04", Publication.CURRENT_PUBLISHED),
                    new RoleRelease(TENANT, REVIEWER, "R11", Publication.CURRENT_PUBLISHED),
                    new PublishedAction(REVIEWER, release, key.action()),
                    new Delegation(key, Scope.COMPANY_S2, new Version(id(60), 6), TARGET, release, id(61), id(62),
                            validity, validity, DelegationState.INDEPENDENT_EFFECTIVE));
        }
        @Override public VisibilityProof visibility(Connection c, HistoryKey key) { return fail("No prior decision expected"); }
        ReasonBinding reason(Connection c, ReasonKey key, Instant now) throws SQLException {
            verifyBound(c);
            assertEquals(new ReasonKey(ACTOR, proposal, command, commandKey), key);
            assertEquals(finalCheckedAt, now);
            reasonReads++;
            return new ReasonBinding(key, validity.from(), validity.to());
        }
        ReceiptInsert receipt(Connection c, Receipt receipt) throws SQLException {
            verifyBound(c);
            assertEquals(new ReasonKey(ACTOR, proposal, command, commandKey), receipt.binding());
            receiptCalls++;
            return new ReceiptInsert(1, receipt); // Test acknowledgement only, no durable receipt.
        }
        int audit(Connection c, AuditEvent event) throws SQLException {
            verifyBound(c);
            assertEquals(writerPid, pid(c));
            auditCalls++;
            var request = proposal.request();
            assertNotNull(event.outcome().id());
            assertNotEquals(new UUID(0, 0), event.outcome().id());
            staged = new Transition(TENANT, request.id(), request.proposalRef(), request.proposalVersion(),
                    event.outcome().id(), 1, command.action(), REVIEWER_PERSON, POLICY_REVISION, null, finalCheckedAt);
            assertEquals(new AuditEvent(ACTOR, staged, TRACE), event);
            assertEquals(List.of(staged), history(c, request));
            assertEquals(1, countDecisionId(c, staged.id()));
            assertEquals(before.flip(), effects(c));
            transactions.run(TENANT, observer -> {
                observerPid = pid(observer);
                assertNotEquals(writerPid, observerPid);
                assertEquals(List.of(), history(observer, request));
                assertEquals(0, countDecisionId(observer, staged.id()));
                assertEquals(before, effects(observer));
                return null;
            });
            return failAudit ? 0 : 1; // Inject failure after the real V008 append, not a production audit error.
        }
    }

    private static List<Transition> history(Connection c, Request expected) throws SQLException {
        var found = JOURNAL.request(c, TENANT, expected.id());
        assertEquals(expected, found);
        return JOURNAL.history(c, found);
    }

    private static int countDecisionId(Connection c, UUID decision) throws SQLException {
        return scalar(c, Integer.class, "select count(*)::int from iam.grant_review_transition where transition_id = ?", decision);
    }

    private record State(boolean fence, long epoch, int rows) {
        State flip() { return new State(!fence, epoch, rows); }
    }

    private static State effects(Connection c) throws SQLException {
        var state = new State(scalar(c, Boolean.class, "select write_flip from iam.org_write_guard where tenant_id = ?", TENANT),
                scalar(c, Long.class, "select authz_epoch from iam.tenant where id = ?", TENANT),
                scalar(c, Integer.class, "select count(*)::int from iam.versioned_grant"));
        assertEquals(EPOCH, state.epoch());
        assertEquals(0, state.rows());
        return state;
    }

    private static void verifyBound(Connection c) throws SQLException {
        assertFalse(c.getAutoCommit());
        assertEquals(Connection.TRANSACTION_READ_COMMITTED, c.getTransactionIsolation());
        assertEquals(TENANT, scalar(c, UUID.class, "select iam.current_tenant()"));
    }

    private static int pid(Connection c) throws SQLException { return scalar(c, Integer.class, "select pg_backend_pid()"); }
    private static Instant timestamp(Connection c, String sql) throws SQLException { return scalar(c, OffsetDateTime.class, sql).toInstant(); }
    private static OffsetDateTime stamp(Instant t) { return t.atOffset(ZoneOffset.UTC); }

    private static int update(Connection c, String sql, Object... values) throws SQLException {
        try (var q = c.prepareStatement(sql)) {
            for (int n = 0; n < values.length; n++) q.setObject(n + 1, values[n]);
            return q.executeUpdate();
        }
    }

    private static <T> T scalar(Connection c, Class<T> type, String sql, Object... values) throws SQLException {
        try (var q = c.prepareStatement(sql)) {
            for (int n = 0; n < values.length; n++) q.setObject(n + 1, values[n]);
            try (var r = q.executeQuery()) {
                assertTrue(r.next());
                var value = r.getObject(1, type);
                assertFalse(r.next());
                return value;
            }
        }
    }

    private static void checkConnection(Connection c) throws SQLException {
        assertTrue(scalar(c, Boolean.class, """
                select current_user = session_user and current_user = 'pm07_decision_owner'
                    and current_database() = 'pm07_decision_fixture'
                    and inet_server_addr() = '127.0.0.1'::inet and inet_client_addr() = '127.0.0.1'::inet
                    and (select ssl from pg_stat_ssl where pid = pg_backend_pid())
                    and current_setting('server_version_num')::integer = 170012
                    and exists (select from pg_roles where rolname = current_user and not rolsuper and not rolbypassrls)
                    and not pg_has_role('oa_runtime', current_user, 'MEMBER')
                    and not has_any_column_privilege('oa_runtime', 'iam.grant_review_request', 'SELECT,INSERT')
                    and not has_any_column_privilege('oa_runtime', 'iam.grant_review_transition', 'SELECT,INSERT')
                    and not has_any_column_privilege('oa_runtime', 'iam.grant_proposal', 'SELECT,INSERT')
                """));
    }

    private static PGSimpleDataSource source() throws Exception {
        var dir = Path.of(System.getenv("OA_PM07_DECISION_PRIVATE")).toRealPath();
        assertEquals(Path.of("/work/oa-stage03a-offline"), dir.getParent());
        assertTrue(dir.getFileName().toString().startsWith("pm07-d-tmp-"));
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

    private static UUID id(int last) { return UUID.fromString("3a070000-0000-4000-8000-0000000000%02d".formatted(last)); }
}
