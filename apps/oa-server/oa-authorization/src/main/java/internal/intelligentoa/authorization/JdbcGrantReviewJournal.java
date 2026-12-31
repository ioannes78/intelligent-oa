package internal.intelligentoa.authorization;

import internal.intelligentoa.authorization.GrantReviewWorkflow.*;
import internal.intelligentoa.common.OrganizationPolicyFence;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** V008 journal candidate. Requires the caller's bound tenant transaction; not a runtime grant store. */
final class JdbcGrantReviewJournal {
    private static final String REQUEST = """
            select tenant_id, id, requester_person_id, beneficiary_appointment_id, beneficiary_person_id,
                   proposal_type, proposed_grant_id, expected_grant_version, proposal_ref, proposal_version, requested_at
            from iam.grant_review_request where tenant_id = ? and tenant_id = iam.current_tenant() and id = ? limit 2
            """;
    private static final String HISTORY = """
            select tenant_id, request_id, transition_seq, transition_id, approval_id, proposal_ref, proposal_version,
                   action_code, actor_person_id, policy_revision, occurred_at
            from iam.grant_review_transition where tenant_id = ? and tenant_id = iam.current_tenant() and request_id = ?
            order by transition_seq limit 3
            """;
    private static final String APPEND = """
            insert into iam.grant_review_transition (tenant_id, request_id, transition_seq, transition_id, approval_id,
                   proposal_ref, proposal_version, action_code, actor_person_id, policy_revision, occurred_at)
            select ?, ?, ?, ?, null::uuid, ?, ?, ?, ?, ?, ? where iam.current_tenant() = ?
            """;

    /** Lock before reading any decision evidence and retain through commit. Never acquire it behind a session lock. */
    void lock(Connection c, UUID tenant) throws SQLException {
        OrganizationPolicyFence.write(c, tenant);
    }

    Request request(Connection c, UUID tenant, UUID requestId) throws SQLException {
        transaction(c);
        try (var s = c.prepareStatement(REQUEST)) {
            s.setObject(1, tenant);
            s.setObject(2, requestId);
            try (var r = s.executeQuery()) {
                if (!r.next()) return null;
                bound(r, tenant, requestId, "id");
                var type = switch (r.getString("proposal_type")) {
                    case "ISSUE" -> Operation.ISSUE;
                    case "REVOKE" -> Operation.REVOKE;
                    case null, default -> throw malformed();
                };
                var result = new Request(tenant, requestId, uuid(r, "requester_person_id"), uuid(r, "beneficiary_appointment_id"),
                        uuid(r, "beneficiary_person_id"), type, uuid(r, "proposed_grant_id"),
                        r.getObject("expected_grant_version", Long.class), uuid(r, "proposal_ref"),
                        revision(r, "proposal_version"), instant(r, "requested_at"));
                if ((type == Operation.ISSUE ? result.expectedGrantVersion() != null
                        : result.expectedGrantVersion() == null || result.expectedGrantVersion() < 0) || r.next()) throw malformed();
                return result;
            }
        }
    }

    List<Transition> history(Connection c, Request request) throws SQLException {
        transaction(c);
        var entries = new ArrayList<Transition>(2);
        try (var s = c.prepareStatement(HISTORY)) {
            s.setObject(1, request.tenant());
            s.setObject(2, request.id());
            try (var r = s.executeQuery()) {
                while (r.next()) {
                    int seq = r.getInt("transition_seq");
                    if (r.wasNull() || seq != entries.size() + 1 || seq > 2) throw malformed();
                    bound(r, request.tenant(), request.id(), "request_id");
                    if (!request.proposalRef().equals(uuid(r, "proposal_ref")) || request.proposalVersion() != revision(r, "proposal_version")) {
                        throw malformed();
                    }
                    var action = switch (r.getString("action_code")) {
                        case "grant.approve" -> Action.APPROVE;
                        case "grant.reject" -> Action.REJECT;
                        case "grant.activate" -> Action.ACTIVATE;
                        case "grant.revoke" -> Action.REVOKE;
                        case null, default -> throw malformed();
                    };
                    entries.add(new Transition(request.tenant(), request.id(), request.proposalRef(), request.proposalVersion(),
                            uuid(r, "transition_id"), seq, action, uuid(r, "actor_person_id"), revision(r, "policy_revision"),
                            r.getObject("approval_id", UUID.class), instant(r, "occurred_at")));
                }
            }
        }
        return List.copyOf(entries);
    }

    /** Journal decision writes only. There is deliberately no API for persisting an execution without TX-01. */
    void appendDecision(Connection c, Plan plan) throws SQLException {
        transaction(c);
        if (plan == null || plan.entry() == null || plan.request() == null || plan.execution() != null) throw malformed();
        var t = plan.entry();
        var r = plan.request();
        if (t.sequence() != 1 || t.approvalId() != null || t.id() == null || t.policyRevision() < 0
                || t.actorPerson() == null || t.at() == null || t.at().getNano() % 1_000 != 0
                || (t.action() != Action.APPROVE && t.action() != Action.REJECT)
                || !t.tenant().equals(r.tenant()) || !t.requestId().equals(r.id())
                || !t.proposalRef().equals(r.proposalRef()) || t.proposalVersion() != r.proposalVersion()) throw malformed();
        try (var s = c.prepareStatement(APPEND)) {
            s.setObject(1, t.tenant());
            s.setObject(2, t.requestId());
            s.setInt(3, t.sequence());
            s.setObject(4, t.id());
            s.setObject(5, t.proposalRef());
            s.setLong(6, t.proposalVersion());
            s.setString(7, t.action().code());
            s.setObject(8, t.actorPerson());
            s.setLong(9, t.policyRevision());
            s.setObject(10, t.at().atOffset(ZoneOffset.UTC));
            s.setObject(11, t.tenant());
            if (s.executeUpdate() != 1) throw malformed();
        }
    }

    private static void bound(ResultSet r, UUID tenant, UUID id, String column) throws SQLException {
        if (!tenant.equals(uuid(r, "tenant_id")) || !id.equals(uuid(r, column))) throw malformed();
    }
    private static UUID uuid(ResultSet r, String name) throws SQLException {
        var id = r.getObject(name, UUID.class);
        if (id == null) throw malformed();
        return id;
    }
    private static long revision(ResultSet r, String name) throws SQLException {
        long v = r.getLong(name);
        if (r.wasNull() || v < 0) throw malformed();
        return v;
    }
    private static Instant instant(ResultSet r, String name) throws SQLException {
        var result = r.getObject(name, OffsetDateTime.class);
        if (result == null || result.getNano() % 1_000 != 0 || result.equals(OffsetDateTime.MIN) || result.equals(OffsetDateTime.MAX)) {
            throw malformed();
        }
        return result.toInstant();
    }
    private static void transaction(Connection c) throws SQLException {
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) throw malformed();
    }
    private static SQLException malformed() { return new SQLException("Invalid grant review journal input or result"); }
}
