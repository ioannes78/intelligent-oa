package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantExecution.*;
import static internal.intelligentoa.authorization.GrantReviewWorkflow.*;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

/** Owner-only V008/V009 adapter for offline qualification. Never register against the PM-01 runtime pool. */
final class JdbcVersionedGrantStore implements GrantExecution.Store {
    private final JdbcGrantReviewJournal journal = new JdbcGrantReviewJournal();

    @Override public Boundary lock(Connection c, UUID tenant) throws SQLException {
        journal.lock(c, tenant);
        try (var s = c.prepareStatement("""
                with held as materialized (
                    select id, authz_epoch, state, effective_from, effective_to from iam.tenant
                     where id = ? and id = iam.current_tenant() for no key update nowait
                ), checked as materialized (
                    select held.*, pg_catalog.clock_timestamp() as checked_at from held
                )
                select id, authz_epoch, checked_at from checked
                 where state = 'ACTIVE' and effective_from <= checked_at
                   and (effective_to is null or checked_at < effective_to)
                """)) {
            s.setObject(1, tenant);
            try (var r = s.executeQuery()) {
                if (!r.next() || !tenant.equals(uuid(r, "id"))) throw malformed();
                var result = new Boundary(tenant, instant(r, "checked_at"), counter(r, "authz_epoch"));
                if (r.next()) throw malformed();
                return result;
            }
        }
    }

    @Override public Request request(Connection c, UUID tenant, UUID id) throws SQLException { return journal.request(c, tenant, id); }
    @Override public List<Transition> history(Connection c, Request request) throws SQLException { return journal.history(c, request); }

    @Override public Proposal proposal(Connection c, Request request) throws SQLException {
        transaction(c);
        try (var s = c.prepareStatement("""
                select p.tenant_id, p.request_id, p.proposal_ref, p.proposal_version, p.company_id,
                       q.beneficiary_appointment_id, q.beneficiary_person_id, p.published_role_release_id,
                       p.purpose, p.valid_from, p.valid_to
                from iam.grant_proposal p join iam.grant_review_request q
                  using (tenant_id, proposal_ref, proposal_version)
                where p.tenant_id = iam.current_tenant() and p.tenant_id = ? and p.request_id = ? and q.id = p.request_id
                  and p.proposal_ref = ? and p.proposal_version = ? limit 2
                """)) {
            s.setObject(1, request.tenant());
            s.setObject(2, request.id());
            s.setObject(3, request.proposalRef());
            s.setLong(4, request.proposalVersion());
            try (var r = s.executeQuery()) {
                if (!r.next()) return null;
                var terms = terms(r);
                if (!request.tenant().equals(terms.tenant()) || !request.id().equals(uuid(r, "request_id"))
                        || !request.proposalRef().equals(uuid(r, "proposal_ref")) || request.proposalVersion() != counter(r, "proposal_version")
                        || !request.beneficiaryAppointment().equals(terms.appointment()) || !request.beneficiaryPerson().equals(terms.person())
                        || r.next()) throw malformed();
                return new Proposal(request, terms);
            }
        }
    }

    @Override public Head grant(Connection c, UUID tenant, UUID id) throws SQLException {
        transaction(c);
        try (var s = c.prepareStatement("""
                select g.tenant_id, g.id, g.row_version, g.state, g.issue_request_id, g.issue_transition_id,
                       p.company_id, q.beneficiary_appointment_id, q.beneficiary_person_id, p.published_role_release_id,
                       p.purpose, p.valid_from, p.valid_to
                from iam.versioned_grant g
                left join iam.grant_proposal p on (p.tenant_id, p.request_id) = (g.tenant_id, g.issue_request_id)
                left join iam.grant_review_request q on (q.tenant_id, q.id, q.proposal_ref, q.proposal_version) =
                     (p.tenant_id, p.request_id, p.proposal_ref, p.proposal_version)
                where g.tenant_id = iam.current_tenant() and g.tenant_id = ? and g.id = ? limit 2
                """)) {
            s.setObject(1, tenant);
            s.setObject(2, id);
            try (var r = s.executeQuery()) {
                if (!r.next()) return null;
                var state = switch (r.getString("state")) {
                    case "ACTIVE" -> State.ACTIVE;
                    case "REVOKED" -> State.REVOKED;
                    case null, default -> throw malformed();
                };
                var head = new Head(uuid(r, "id"), counter(r, "row_version"), state,
                        uuid(r, "issue_request_id"), uuid(r, "issue_transition_id"), terms(r));
                if (!tenant.equals(head.terms().tenant()) || !id.equals(head.id()) || r.next()) throw malformed();
                return head;
            }
        }
    }

    @Override public int appendExecution(Connection c, Plan plan) throws SQLException {
        transaction(c);
        if (plan == null || plan.execution() == null || plan.entry().sequence() != 2) throw malformed();
        var t = plan.entry();
        try (var s = c.prepareStatement("""
                insert into iam.grant_review_transition (tenant_id, request_id, transition_seq, transition_id, approval_id,
                       proposal_ref, proposal_version, action_code, actor_person_id, policy_revision, occurred_at)
                select ?, ?, 2, ?, ?, ?, ?, ?, ?, ?, ? where iam.current_tenant() = ?
                """)) {
            s.setObject(1, t.tenant());
            s.setObject(2, t.requestId());
            s.setObject(3, t.id());
            s.setObject(4, t.approvalId());
            s.setObject(5, t.proposalRef());
            s.setLong(6, t.proposalVersion());
            s.setString(7, t.action().code());
            s.setObject(8, t.actorPerson());
            s.setLong(9, t.policyRevision());
            s.setObject(10, t.at().atOffset(ZoneOffset.UTC));
            s.setObject(11, t.tenant());
            return s.executeUpdate();
        }
    }

    @Override public int compareAndSet(Connection c, Change change) throws SQLException {
        transaction(c);
        var q = change.proposal().request();
        if (q.operation() == Operation.ISSUE && change.before() == null) {
            try (var s = c.prepareStatement("""
                    insert into iam.versioned_grant (tenant_id, id, row_version, state, issue_request_id, issue_transition_id)
                    select ?, ?, 0, 'ACTIVE', ?, ? where iam.current_tenant() = ?
                    on conflict (tenant_id, id) do nothing
                    """)) {
                s.setObject(1, q.tenant());
                s.setObject(2, q.grantId());
                s.setObject(3, q.id());
                s.setObject(4, change.execution().id());
                s.setObject(5, q.tenant());
                return s.executeUpdate();
            }
        }
        if (q.operation() != Operation.REVOKE || change.before() == null || q.expectedGrantVersion() == null) throw malformed();
        try (var s = c.prepareStatement("""
                update iam.versioned_grant set row_version = row_version + 1, state = 'REVOKED',
                       revoke_request_id = ?, revoke_transition_id = ?
                 where tenant_id = iam.current_tenant() and tenant_id = ? and id = ? and row_version = ? and state = 'ACTIVE'
                   and issue_request_id = ? and issue_transition_id = ?
                """)) {
            s.setObject(1, q.id());
            s.setObject(2, change.execution().id());
            s.setObject(3, q.tenant());
            s.setObject(4, q.grantId());
            s.setLong(5, q.expectedGrantVersion());
            s.setObject(6, change.before().issueRequest());
            s.setObject(7, change.before().issueTransition());
            return s.executeUpdate();
        }
    }

    @Override public int advanceEpoch(Connection c, Change change) throws SQLException {
        transaction(c);
        try (var s = c.prepareStatement("""
                with tick as materialized (select pg_catalog.clock_timestamp() as checked_at)
                update iam.tenant t set authz_epoch = ? from tick
                 where t.id = iam.current_tenant() and t.id = ? and t.authz_epoch = ? and t.state = 'ACTIVE'
                   and t.effective_from <= tick.checked_at and (t.effective_to is null or tick.checked_at < t.effective_to)
                """)) {
            s.setLong(1, change.nextEpoch());
            s.setObject(2, change.proposal().request().tenant());
            s.setLong(3, change.previousEpoch());
            return s.executeUpdate();
        }
    }

    private static Terms terms(ResultSet r) throws SQLException {
        return new Terms(uuid(r, "tenant_id"), uuid(r, "company_id"), uuid(r, "beneficiary_appointment_id"),
                uuid(r, "beneficiary_person_id"), uuid(r, "published_role_release_id"), r.getString("purpose"),
                instant(r, "valid_from"), instant(r, "valid_to"));
    }
    private static UUID uuid(ResultSet r, String column) throws SQLException {
        var value = r.getObject(column, UUID.class);
        if (value == null) throw malformed();
        return value;
    }
    private static long counter(ResultSet r, String column) throws SQLException {
        var value = r.getLong(column);
        if (r.wasNull() || value < 0) throw malformed();
        return value;
    }
    private static Instant instant(ResultSet r, String column) throws SQLException {
        var value = r.getObject(column, OffsetDateTime.class);
        if (value == null || value.equals(OffsetDateTime.MIN) || value.equals(OffsetDateTime.MAX)) throw malformed();
        return value.toInstant();
    }
    private static void transaction(Connection c) throws SQLException {
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) throw malformed();
    }
    private static SQLException malformed() { return new SQLException("Unconfirmed bound grant fact or transaction"); }
}
