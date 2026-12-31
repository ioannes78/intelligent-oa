package internal.intelligentoa.organization;

import internal.intelligentoa.organization.OrganizationDirectory.Action;
import internal.intelligentoa.organization.OrganizationDirectory.Key;
import internal.intelligentoa.organization.OrganizationDirectory.Kind;
import internal.intelligentoa.organization.OrganizationDirectory.Row;
import internal.intelligentoa.organization.OrganizationDirectory.Slice;
import java.sql.Array;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Fixed PM-04/05 projections for an authorized current-company slice or a restricted people plan. */
final class JdbcOrganizationDirectory implements OrganizationDirectory.Rows, OrganizationDirectory.RestrictedRows {
    private static final Instant PG_MIN = Instant.parse("-4713-11-24T00:00:00Z");
    private static final Instant PG_END = Instant.parse("+294277-01-01T00:00:00Z");
    private static final String CURRENT_COMPANY = """
            with current_company as (
                select co.tenant_id, co.id, co.name from iam.company co
                where co.tenant_id = ?::uuid and co.tenant_id = iam.current_tenant()
                  and co.id = ?::uuid and co.state = 'ACTIVE'
            )
            """;
    private static final String DEPARTMENTS = """
            select 1::smallint as kind, d.id, d.name
            from current_company co join iam.department d
              on (d.tenant_id, d.company_id) = (co.tenant_id, co.id)
            where d.state = 'ACTIVE'
            """;
    // There is at most one company. Bound the department branch before merging, then bound the page.
    private static final String ORGS_FIRST = CURRENT_COMPANY + """
            select 0::smallint as kind, co.id, co.name from current_company co
            union all (
            """ + DEPARTMENTS + """
                order by d.id limit ?
            )
            order by kind, id limit ?
            """;
    // After the unique company key, only kind=DEPARTMENT can satisfy the keyset.
    private static final String ORGS_AFTER_COMPANY = CURRENT_COMPANY + DEPARTMENTS + "order by d.id limit ?";
    private static final String ORGS_AFTER_DEPARTMENT = CURRENT_COMPANY + DEPARTMENTS
            + "and d.id > ?::uuid order by d.id limit ?";
    private static final String PEOPLE_SCOPE = """
            from iam.company co join iam.person p on p.tenant_id = co.tenant_id
            cross join (values (?::timestamptz)) as checked_at(at_time)
            where co.tenant_id = ?::uuid and co.tenant_id = iam.current_tenant()
              and co.id = ?::uuid and co.state = 'ACTIVE' and p.state = 'ACTIVE'
              and exists (
                  select 1 from iam.appointment ap
                  join iam.department d on (d.tenant_id, d.company_id, d.id) =
                                            (ap.tenant_id, ap.company_id, ap.department_id)
                  join iam.position pos on (pos.tenant_id, pos.company_id, pos.id) =
                                            (ap.tenant_id, ap.company_id, ap.position_id)
                  where (ap.tenant_id, ap.company_id, ap.person_id) = (co.tenant_id, co.id, p.id)
                    and ap.state = 'ACTIVE' and d.state = 'ACTIVE' and pos.state = 'ACTIVE'
                    and ap.valid_from <= checked_at.at_time
                    and (ap.valid_to is null or checked_at.at_time < ap.valid_to)
              )
            """;
    private static final String PEOPLE_ORDER = "order by p.id limit ?";
    private static final String PEOPLE_KEYSET = "and p.id > ?::uuid " + PEOPLE_ORDER;
    private static final String RESTRICTED_PEOPLE = """
            select 2::smallint as kind, p.id, CASE WHEN p.id = ANY (?::uuid[]) THEN p.name ELSE NULL END AS name
            """ + PEOPLE_SCOPE + "and p.id = ANY (?::uuid[]) ";
    private static final String RESTRICTED_PEOPLE_FIRST = RESTRICTED_PEOPLE + PEOPLE_ORDER;
    private static final String RESTRICTED_PEOPLE_AFTER = RESTRICTED_PEOPLE + PEOPLE_KEYSET;

    @Override public List<Row> read(Connection c, Slice scope, Key after, int limit) throws SQLException {
        requireQuery(c, scope, after, limit);
        if (scope.action() != Action.ORGS) throw new SQLException("Personnel projection requires current row and field evidence");
        String sql = after == null ? ORGS_FIRST : after.kind() == Kind.COMPANY ? ORGS_AFTER_COMPANY : ORGS_AFTER_DEPARTMENT;
        try (var query = c.prepareStatement(sql)) {
            int parameter = 1;
            query.setObject(parameter++, scope.tenant());
            query.setObject(parameter++, scope.company());
            if (after == null) query.setInt(parameter++, limit);
            if (after != null && after.kind() != Kind.COMPANY) query.setObject(parameter++, after.id());
            query.setInt(parameter, limit);
            try (var rows = query.executeQuery()) {
                return readRows(rows, scope, null, after, limit);
            }
        }
    }

    @Override public List<Row> readRestrictedPeople(Connection c, Slice scope, PeopleVisibility.Plan visibility,
                                                    Key after, int limit) throws SQLException {
        requireQuery(c, scope, after, limit);
        if (scope.action() != Action.PEOPLE || visibility == null || c.isClosed()) {
            throw new SQLException("Invalid organization directory query");
        }
        if (visibility.visibleIds().isEmpty()) return List.of();

        String sql = after == null ? RESTRICTED_PEOPLE_FIRST : RESTRICTED_PEOPLE_AFTER;
        // Wrap the arrays for finally cleanup even when acquiring the second array or statement fails.
        try (var named = new UuidArray(c.createArrayOf("uuid", visibility.namedIds().toArray(UUID[]::new)));
             var visible = new UuidArray(c.createArrayOf("uuid", visibility.visibleIds().toArray(UUID[]::new)));
             var query = c.prepareStatement(sql)) {
            int parameter = 1;
            query.setArray(parameter++, named.value());
            query.setObject(parameter++, scope.at().atOffset(ZoneOffset.UTC));
            query.setObject(parameter++, scope.tenant());
            query.setObject(parameter++, scope.company());
            query.setArray(parameter++, visible.value());
            if (after != null) query.setObject(parameter++, after.id());
            query.setInt(parameter, limit);
            try (var rows = query.executeQuery()) {
                return readRows(rows, scope, visibility, after, limit);
            }
        }
    }

    private static void requireQuery(Connection c, Slice scope, Key after, int limit) throws SQLException {
        if (c == null || scope == null || !OrganizationDirectory.id(scope.tenant())
                || !OrganizationDirectory.id(scope.company()) || scope.action() == null || scope.at() == null
                || scope.at().isBefore(PG_MIN) || !scope.at().isBefore(PG_END) || scope.at().getNano() % 1_000 != 0
                || (after != null && !validKey(scope, after)) || limit < 2 || limit > 101) {
            throw new SQLException("Invalid organization directory query");
        }
        if (c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Organization directory requires a READ COMMITTED transaction");
        }
    }

    private static List<Row> readRows(ResultSet rows, Slice scope, PeopleVisibility.Plan visibility,
                                      Key after, int limit) throws SQLException {
        var result = new ArrayList<Row>(limit);
        Key previous = after;
        while (rows.next()) {
            if (result.size() == limit) throw malformed();
            short rank = rows.getShort("kind");
            if (rows.wasNull()) throw malformed();
            Kind kind = switch (rank) {
                case 0 -> Kind.COMPANY;
                case 1 -> Kind.DEPARTMENT;
                case 2 -> Kind.PERSON;
                default -> throw malformed();
            };
            if (!(rows.getObject("id") instanceof UUID id)) throw malformed();
            var key = new Key(kind, id);
            if (!validKey(scope, key) || (previous != null && previous.compareTo(key) >= 0)
                    || (visibility != null && !visibility.visibleIds().contains(id))) throw malformed();
            String name = rows.getString("name");
            boolean named = visibility == null || visibility.namedIds().contains(id);
            if (named ? !OrganizationDirectory.validName(name, kind) : name != null) throw malformed();
            result.add(new Row(key, name));
            previous = key;
        }
        return List.copyOf(result);
    }

    private record UuidArray(Array value) implements AutoCloseable {
        @Override public void close() throws SQLException { value.free(); }
    }

    private static boolean validKey(Slice scope, Key key) {
        return scope.action().accepts(key) && (key.kind() != Kind.COMPANY || scope.company().equals(key.id()));
    }

    private static SQLException malformed() { return new SQLException("Invalid organization directory result"); }
}
