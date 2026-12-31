package internal.intelligentoa.audit;

import static internal.intelligentoa.audit.AuditAccess.Action.READ;
import static internal.intelligentoa.audit.AuditAccess.Outcome.ALLOW;

import internal.intelligentoa.audit.AuditAccess.Key;
import internal.intelligentoa.audit.AuditAccess.ScopedRow;
import internal.intelligentoa.audit.AuditAccess.Target;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Types;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Unwired V012 projection caller, invoked only after AuditAccess authorizes the exact current-company slice. */
final class JdbcAuditGrantRows implements AuditAccess.Rows {
    private static final String PAGE = """
            select a.tenant_id, a.scoped_company, a.id, a.action_code, a.outcome, a.occurred_at
              from ops.read_grant_audit_page(?::uuid, ?::uuid, ?::timestamptz, ?::timestamptz,
                                            ?::timestamptz, ?::uuid, ?::integer) as a
             order by a.occurred_at, a.id
            """;

    @Override public List<ScopedRow> read(Connection c, Target target, Key after, int limit) throws SQLException {
        if (c == null || target == null || target.action() != READ || target.context() == null
                || !AuditAccess.PROJECTION.equals(target.fields()) || !AuditAccess.validCriteria(target.criteria())
                || !AuditAccess.id(target.context().tenant()) || !AuditAccess.id(target.context().company())
                || limit < 2 || limit > 101 || after != null && (after.time() == null || !AuditAccess.id(after.id())
                    || after.time().isBefore(target.criteria().from()) || !after.time().isBefore(target.criteria().to())
                    || after.time().getNano() % 1_000 != 0)) throw invalid();
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) throw invalid();
        var tenant = target.context().tenant();
        var company = target.context().company();
        try (var q = c.prepareStatement(PAGE)) {
            q.setObject(1, tenant);
            q.setObject(2, company);
            q.setObject(3, target.criteria().from().atOffset(ZoneOffset.UTC));
            q.setObject(4, target.criteria().to().atOffset(ZoneOffset.UTC));
            if (after == null) {
                q.setNull(5, Types.TIMESTAMP_WITH_TIMEZONE);
                q.setNull(6, Types.OTHER);
            } else {
                q.setObject(5, after.time().atOffset(ZoneOffset.UTC));
                q.setObject(6, after.id());
            }
            q.setInt(7, limit);
            try (var r = q.executeQuery()) {
                var result = new ArrayList<ScopedRow>(limit);
                var last = after;
                while (r.next()) {
                    if (result.size() == limit || !tenant.equals(r.getObject("tenant_id", UUID.class))
                            || !company.toString().equals(r.getString("scoped_company"))) throw invalid();
                    var id = r.getObject("id", UUID.class);
                    var action = r.getString("action_code");
                    var happened = r.getObject("occurred_at", OffsetDateTime.class);
                    if (!AuditAccess.id(id) || !AuditAccess.validAction(action) || !"ALLOW".equals(r.getString("outcome"))
                            || happened == null) throw invalid();
                    var at = happened.toInstant();
                    var key = new Key(at, id);
                    if (at.isBefore(target.criteria().from()) || !at.isBefore(target.criteria().to())
                            || at.getNano() % 1_000 != 0 || last != null && last.compareTo(key) >= 0) throw invalid();
                    result.add(new ScopedRow(tenant, company, id, action, ALLOW, at));
                    last = key;
                }
                return List.copyOf(result);
            }
        }
    }

    private static SQLException invalid() { return new SQLException("Invalid scoped audit query or result"); }
}
