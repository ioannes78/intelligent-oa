package internal.intelligentoa.authorization;

import internal.intelligentoa.authorization.GrantExecution.Boundary;
import internal.intelligentoa.authorization.GrantExecution.Terms;
import internal.intelligentoa.authorization.GrantReviewWorkflow.Performer;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.UUID;

/** Owner-side same-company S2 membership only; not a session verifier or an authorization source. */
final class GrantAppointmentReader {
    private static final String MEMBERSHIP = """
            select aa.tenant_id, aa.id as actor_appointment_id, aa.person_id as actor_person_id,
                   aa.company_id as actor_company_id, ba.id as beneficiary_appointment_id,
                   ba.person_id as beneficiary_person_id, ba.company_id as beneficiary_company_id,
                   ba.state as appointment_state, ba.valid_from, ba.valid_to,
                   bp.state as person_state, co.state as company_state,
                   d.state as department_state, pos.state as position_state
              from iam.appointment aa
              join iam.appointment ba on (ba.tenant_id, ba.company_id) = (aa.tenant_id, aa.company_id)
              join iam.person bp on (bp.tenant_id, bp.id) = (ba.tenant_id, ba.person_id)
              join iam.company co on (co.tenant_id, co.id) = (ba.tenant_id, ba.company_id)
              join iam.department d on (d.tenant_id, d.company_id, d.id) = (ba.tenant_id, ba.company_id, ba.department_id)
              join iam.position pos on (pos.tenant_id, pos.company_id, pos.id) = (ba.tenant_id, ba.company_id, ba.position_id)
             where aa.tenant_id = ? and aa.tenant_id = iam.current_tenant()
               and aa.id = ? and aa.person_id = ?
               and ba.id = ? and ba.person_id = ? and ba.company_id = ?
             limit 2 for share of bp, pos nowait
            """;

    /** Caller holds the V005 tenant fence and the tenant row, and already checked the actor's selected
     * human session on this connection. The fence stabilizes both appointments, company and department;
     * the query locks beneficiary person and position without waiting on their row locks. Those locks
     * must survive the caller's decision/write. Table-level contention is not covered by NOWAIT.
     * This read does not mutate facts, but PostgreSQL's locking SELECT requires the owner transaction,
     * not the SELECT-only PM-01 pool. Terms are carried through for binding, not verified as authority.
     * Returns null if the supplied scope or exact membership chain is unconfirmed.
     */
    Membership read(Connection c, Boundary locked, Performer actor, Terms terms) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw unconfirmed();
        }
        if (locked == null || !id(locked.tenant()) || !time(locked.now()) || locked.epoch() < 0
                || actor == null || !locked.tenant().equals(actor.tenant()) || !id(actor.account())
                || !id(actor.appointment()) || !id(actor.person())
                || terms == null || !locked.tenant().equals(terms.tenant()) || !id(terms.company())
                || !id(terms.appointment()) || !id(terms.person())) return null;

        try (var q = c.prepareStatement(MEMBERSHIP)) {
            q.setObject(1, locked.tenant());
            q.setObject(2, actor.appointment());
            q.setObject(3, actor.person());
            q.setObject(4, terms.appointment());
            q.setObject(5, terms.person());
            q.setObject(6, terms.company());
            try (var r = q.executeQuery()) {
                if (!r.next()) return null;
                UUID actorCompany = r.getObject("actor_company_id", UUID.class);
                if (!locked.tenant().equals(r.getObject("tenant_id", UUID.class))
                        || !actor.appointment().equals(r.getObject("actor_appointment_id", UUID.class))
                        || !actor.person().equals(r.getObject("actor_person_id", UUID.class))
                        || !terms.company().equals(actorCompany)
                        || !terms.appointment().equals(r.getObject("beneficiary_appointment_id", UUID.class))
                        || !terms.person().equals(r.getObject("beneficiary_person_id", UUID.class))
                        || !terms.company().equals(r.getObject("beneficiary_company_id", UUID.class))) throw unconfirmed();
                var state = beneficiary(r, locked.now());
                if (r.next()) throw unconfirmed();
                return new Membership(locked, actor, actorCompany, terms, state);
            }
        }
    }

    private static BeneficiaryState beneficiary(ResultSet r, Instant now) throws SQLException {
        // V001 only gives person/company/department/position a state, not an effective window.
        boolean appointment = active(r, "appointment_state", "ENDED");
        boolean person = active(r, "person_state", "DISABLED");
        boolean company = active(r, "company_state", "DISABLED");
        boolean department = active(r, "department_state", "DISABLED");
        boolean position = active(r, "position_state", "DISABLED");
        var from = instant(r, "valid_from");
        var to = instant(r, "valid_to");
        if (from == null || (!appointment && to == null) || (to != null && !from.isBefore(to))) throw unconfirmed();
        return appointment && person && company && department && position
                && !now.isBefore(from) && (to == null || now.isBefore(to))
                ? BeneficiaryState.CURRENT : BeneficiaryState.HISTORICAL;
    }

    private static boolean active(ResultSet r, String column, String inactive) throws SQLException {
        var state = r.getString(column);
        if ("ACTIVE".equals(state)) return true;
        if (inactive.equals(state)) return false;
        throw unconfirmed();
    }

    private static Instant instant(ResultSet r, String column) throws SQLException {
        var time = r.getObject(column, OffsetDateTime.class);
        if (time == null) return null;
        if (time.equals(OffsetDateTime.MIN) || time.equals(OffsetDateTime.MAX)) throw unconfirmed();
        return time.toInstant();
    }

    private static boolean id(UUID id) {
        return id != null && (id.getMostSignificantBits() != 0 || id.getLeastSignificantBits() != 0);
    }

    private static boolean time(Instant t) {
        return t != null && !t.equals(Instant.MIN) && !t.equals(Instant.MAX) && t.getNano() % 1_000 == 0;
    }

    private static SQLException unconfirmed() { return new SQLException("Unconfirmed grant appointment membership or transaction"); }

    record Membership(Boundary boundary, Performer actor, UUID actorCompany, Terms terms, BeneficiaryState beneficiary) {}

    /** HISTORICAL means exact retained attribution without current eligibility, including a future start. */
    enum BeneficiaryState { CURRENT, HISTORICAL }
}
