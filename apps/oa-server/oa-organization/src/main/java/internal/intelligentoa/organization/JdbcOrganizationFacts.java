package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.POLICY_CONFLICT;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Read-only V001 facts. The caller must already hold the shared write fence and keep it through
 * the mutation. Verifying the transaction's bound tenant is not authorization or lock acquisition. */
public final class JdbcOrganizationFacts implements OrganizationMutationPlans.Facts {
    static final int TREE_CAP = 4_096;
    static final int APPOINTMENT_CAP = 4_096;
    private static final long MAX_VERSION = 9_007_199_254_740_991L;
    private static final String APPOINTMENT_COLUMNS = """
            select tenant_id, id, person_id, company_id, department_id, position_id,
                   primary_flag, valid_from, valid_to, state, row_version from iam.appointment
            """;
    private final ExternalEvidence external;

    public JdbcOrganizationFacts() { this(new ExternalEvidence() {}); }
    public JdbcOrganizationFacts(ExternalEvidence external) { this.external = Objects.requireNonNull(external); }

    /** Only non-V001 evidence. Implementations must use the passed connection and lock protocol,
     * verify the exact row/revision and trusted scope, and return false/null when unverified.
     * No request-supplied flags or inferred business approval. */
    public interface ExternalEvidence {
        default boolean noOutstandingOrganizationWork(Connection c, Actor actor, OrganizationTree.Node current)
                throws SQLException { return false; }
        default boolean hasAccountHandoverTracking(Connection c, Actor actor, AccountLifecycle.Account current)
                throws SQLException { return false; }
        default boolean hasApprovedReactivation(Connection c, Actor actor, AccountLifecycle.Account current)
                throws SQLException { return false; }
        default AppointmentLifecycle.VerifiedHandoff verifiedAppointmentHandoff(Connection c, Actor actor,
                AppointmentLifecycle.Appointment current, Instant endAt) throws SQLException { return null; }
    }

    @Override public OrganizationTree tree(Connection c, Actor actor) throws SQLException {
        var tenant = bound(c, actor);
        var nodes = snapshot(c, TREE_CAP, """
                select tenant_id, id, null::uuid as company_id, parent_id, code, name, state, row_version, 'COMPANY' as kind
                from iam.company where tenant_id = ? and tenant_id = iam.current_tenant()
                union all
                select tenant_id, id, company_id, parent_id, code, name, state, row_version, 'DEPARTMENT' as kind
                from iam.department where tenant_id = ? and tenant_id = iam.current_tenant()
                limit ?
                """, r -> new OrganizationTree.Node(owned(r, tenant), choice(r, "kind", OrganizationTree.Kind.class),
                uuid(r, "id"), r.getObject("company_id", UUID.class), r.getObject("parent_id", UUID.class),
                r.getString("code"), r.getString("name"), choice(r, "state", OrganizationTree.State.class),
                version(r)), tenant, tenant, TREE_CAP + 1);
        verifyTreeLinks(nodes);
        try {
            return new OrganizationTree(tenant, nodes);
        } catch (Failure invalid) {
            throw malformed();
        }
    }

    @Override public OrganizationTree.DeactivationGuard deactivation(Connection c, Actor actor) {
        return current -> deferred(() -> {
            var tenant = bound(c, actor);
            requireMatch(tenant, current.tenant());
            boolean company = current.kind() == OrganizationTree.Kind.COMPANY;
            boolean appointment = exists(c, company ? """
                    select exists (select id from iam.appointment where tenant_id = ? and tenant_id = iam.current_tenant()
                                   and company_id = ? and state = 'ACTIVE') as present
                    """ : """
                    select exists (select id from iam.appointment where tenant_id = ? and tenant_id = iam.current_tenant()
                                   and company_id = ? and department_id = ? and state = 'ACTIVE') as present
                    """, company ? new Object[]{tenant, current.id()} : new Object[]{tenant, current.company(), current.id()});
            // V001 positions belong to companies, not departments. Pending work/handover is external.
            if (appointment || (company && exists(c, """
                    select exists (select id from iam.position where tenant_id = ? and tenant_id = iam.current_tenant()
                                   and company_id = ? and state = 'ACTIVE') as present
                    """, tenant, current.id())) || !external.noOutstandingOrganizationWork(c, actor, current)) {
                throw new Failure(POLICY_CONFLICT);
            }
            return null;
        });
    }

    @Override public PersonRegistration.Directory directory(Connection c, Actor actor) {
        return (requestedTenant, id, number) -> deferred(() -> {
            var tenant = bound(c, actor);
            requireMatch(tenant, requestedTenant);
            var row = tenantRow(c, tenant);
            if (row == null) return null;
            var now = databaseTime(c, tenant);
            boolean active = row.state() == AppointmentLifecycle.TenantState.ACTIVE && !now.isBefore(row.effectiveFrom())
                    && (row.effectiveTo() == null || now.isBefore(row.effectiveTo()));
            return single(c, false, """
                    select exists (select id from iam.person where tenant_id = ? and tenant_id = iam.current_tenant()
                                   and id = ?) as key_exists,
                           exists (select id from iam.person where tenant_id = ? and tenant_id = iam.current_tenant()
                                   and person_no = ?) as number_exists
                    """, r -> new PersonRegistration.Availability(row.id(), active, bool(r, "key_exists"),
                    bool(r, "number_exists")), tenant, id, tenant, number);
        });
    }

    @Override public AccountLifecycle.Account account(Connection c, Actor actor, UUID id) throws SQLException {
        var tenant = bound(c, actor);
        return single(c, true, """
                select tenant_id, id, person_id, issuer, subject, state, row_version, authz_epoch from iam.account
                where tenant_id = ? and tenant_id = iam.current_tenant() and id = ? limit 2
                """, r -> new AccountLifecycle.Account(owned(r, tenant), matchedId(r, id), uuid(r, "person_id"),
                r.getString("issuer"), r.getString("subject"), choice(r, "state", AccountLifecycle.State.class),
                version(r), nonnegative(r, "authz_epoch")), tenant, id);
    }

    @Override public AccountLifecycle.Preconditions accountPreconditions(Connection c, Actor actor) {
        return new AccountLifecycle.Preconditions() {
            @Override public void requireHandoverTracking(AccountLifecycle.Account account) {
                deferred(() -> {
                    requireMatch(bound(c, actor), account.tenant());
                    if (!external.hasAccountHandoverTracking(c, actor, account)) throw new Failure(POLICY_CONFLICT);
                    return null;
                });
            }

            @Override public void requireEligibleReactivation(AccountLifecycle.Account account) {
                deferred(() -> {
                    var tenant = bound(c, actor);
                    requireMatch(tenant, account.tenant());
                    var person = person(c, tenant, account.person());
                    if (person == null || person.state() != AppointmentLifecycle.DirectoryState.ACTIVE || exists(c, """
                            select exists (select id from iam.account where tenant_id = ? and tenant_id = iam.current_tenant()
                                           and person_id = ? and id <> ? and state = 'ACTIVE') as present
                            """, tenant, person.id(), account.id()) || !external.hasApprovedReactivation(c, actor, account)) {
                        throw new Failure(POLICY_CONFLICT);
                    }
                    return null;
                });
            }
        };
    }

    @Override public Instant asOf(Connection c) throws SQLException { return databaseTime(c, null); }

    @Override public AppointmentLifecycle.Tenant tenant(Connection c, Actor actor) throws SQLException {
        return tenantRow(c, bound(c, actor));
    }

    @Override public AppointmentLifecycle.Ownership ownership(Connection c, Actor actor, AppointmentLifecycle.CreateRequest refs)
            throws SQLException {
        var tenant = bound(c, actor);
        return new AppointmentLifecycle.Ownership(tenantRow(c, tenant), person(c, tenant, refs.personId()),
                single(c, true, """
                        select tenant_id, id, state from iam.company
                        where tenant_id = ? and tenant_id = iam.current_tenant() and id = ? limit 2
                        """, r -> new AppointmentLifecycle.Company(owned(r, tenant), matchedId(r, refs.companyId()),
                        choice(r, "state", AppointmentLifecycle.DirectoryState.class)), tenant, refs.companyId()),
                single(c, true, """
                        select tenant_id, id, company_id, state from iam.department
                        where tenant_id = ? and tenant_id = iam.current_tenant() and id = ? limit 2
                        """, r -> new AppointmentLifecycle.Department(owned(r, tenant), matchedId(r, refs.departmentId()),
                        uuid(r, "company_id"), choice(r, "state", AppointmentLifecycle.DirectoryState.class)), tenant, refs.departmentId()),
                single(c, true, """
                        select tenant_id, id, company_id, state from iam.position
                        where tenant_id = ? and tenant_id = iam.current_tenant() and id = ? limit 2
                        """, r -> new AppointmentLifecycle.Position(owned(r, tenant), matchedId(r, refs.positionId()),
                        uuid(r, "company_id"), choice(r, "state", AppointmentLifecycle.DirectoryState.class)), tenant, refs.positionId()));
    }

    @Override public AppointmentLifecycle.PersonAppointments appointments(Connection c, Actor actor, UUID person) throws SQLException {
        var tenant = bound(c, actor);
        var ids = new HashSet<UUID>();
        var appointments = snapshot(c, APPOINTMENT_CAP, APPOINTMENT_COLUMNS + """
                where tenant_id = ? and tenant_id = iam.current_tenant() and person_id = ? limit ?
                """, r -> {
            var row = appointmentRow(r, tenant);
            requireMatch(person, row.personId());
            if (!ids.add(row.id())) throw malformed();
            return row;
        }, tenant, person, APPOINTMENT_CAP + 1);
        return new AppointmentLifecycle.PersonAppointments(tenant, person, appointments);
    }

    @Override public AppointmentLifecycle.Appointment appointment(Connection c, Actor actor, UUID id) throws SQLException {
        var tenant = bound(c, actor);
        return single(c, true, APPOINTMENT_COLUMNS + """
                where tenant_id = ? and tenant_id = iam.current_tenant() and id = ? limit 2
                """, r -> {
            var row = appointmentRow(r, tenant);
            requireMatch(id, row.id());
            return row;
        }, tenant, id);
    }

    @Override public AppointmentLifecycle.HandoffVerifier handoff(Connection c, Actor actor) {
        return (current, endAt) -> deferred(() -> {
            requireMatch(bound(c, actor), current.tenantId());
            return external.verifiedAppointmentHandoff(c, actor, current, endAt);
        });
    }

    private static AppointmentLifecycle.Appointment appointmentRow(ResultSet r, UUID tenant) throws SQLException {
        var from = timestamp(r, "valid_from", false);
        var to = timestamp(r, "valid_to", true);
        var state = choice(r, "state", AppointmentLifecycle.AppointmentState.class);
        if ((to != null && !from.isBefore(to)) || (state == AppointmentLifecycle.AppointmentState.ENDED && to == null)) {
            throw malformed();
        }
        return new AppointmentLifecycle.Appointment(owned(r, tenant), uuid(r, "id"), uuid(r, "person_id"),
                uuid(r, "company_id"), uuid(r, "department_id"), uuid(r, "position_id"), bool(r, "primary_flag"),
                from, to, state, version(r));
    }

    private static AppointmentLifecycle.Person person(Connection c, UUID tenant, UUID id) throws SQLException {
        return single(c, true, """
                select tenant_id, id, state from iam.person
                where tenant_id = ? and tenant_id = iam.current_tenant() and id = ? limit 2
                """, r -> new AppointmentLifecycle.Person(owned(r, tenant), matchedId(r, id),
                choice(r, "state", AppointmentLifecycle.DirectoryState.class)), tenant, id);
    }

    private static AppointmentLifecycle.Tenant tenantRow(Connection c, UUID tenant) throws SQLException {
        return single(c, true, """
                select id, state, effective_from, effective_to from iam.tenant
                where id = ? and id = iam.current_tenant() limit 2
                """, r -> {
            var from = timestamp(r, "effective_from", false);
            var to = timestamp(r, "effective_to", true);
            if (to != null && !from.isBefore(to)) throw malformed();
            return new AppointmentLifecycle.Tenant(matchedId(r, tenant),
                    choice(r, "state", AppointmentLifecycle.TenantState.class), from, to);
        }, tenant);
    }

    private static UUID bound(Connection c, Actor actor) throws SQLException {
        transaction(c);
        return single(c, false, """
                select iam.current_tenant() as tenant_id where iam.current_tenant() = ?
                """, r -> owned(r, actor.tenant()), actor.tenant());
    }

    private static Instant databaseTime(Connection c, UUID expectedTenant) throws SQLException {
        transaction(c);
        return single(c, false, """
                select iam.current_tenant() as tenant_id, pg_catalog.clock_timestamp() as as_of
                """, r -> {
            var actual = uuid(r, "tenant_id");
            if (expectedTenant != null) requireMatch(expectedTenant, actual);
            return timestamp(r, "as_of", false);
        });
    }

    private static void transaction(Connection c) throws SQLException {
        if (c == null || c.getAutoCommit()) throw new SQLException("Organization facts require a transaction");
    }

    private static void verifyTreeLinks(List<OrganizationTree.Node> nodes) throws SQLException {
        var companies = new HashMap<UUID, OrganizationTree.Node>();
        var departments = new HashMap<UUID, OrganizationTree.Node>();
        for (var node : nodes) {
            var index = node.kind() == OrganizationTree.Kind.COMPANY ? companies : departments;
            if (index.putIfAbsent(node.id(), node) != null) throw malformed();
        }
        for (var department : departments.values()) {
            if (!companies.containsKey(department.company())) throw malformed();
        }
        for (var index : List.of(companies, departments)) {
            var verified = new HashSet<UUID>();
            for (var start : index.values()) {
                var path = new HashSet<UUID>();
                var current = start;
                while (!verified.contains(current.id())) {
                    if (!path.add(current.id())) throw malformed();
                    if (current.parent() == null) break;
                    var parent = index.get(current.parent());
                    if (parent == null || !Objects.equals(current.company(), parent.company())) throw malformed();
                    current = parent;
                }
                verified.addAll(path);
            }
        }
    }

    private static boolean exists(Connection c, String sql, Object... args) throws SQLException {
        return single(c, false, sql, r -> bool(r, "present"), args);
    }

    private static <T> T single(Connection c, boolean optional, String sql, Row<T> mapper, Object... args)
            throws SQLException {
        var rows = snapshot(c, 1, sql, mapper, args);
        if (rows.isEmpty() && !optional) throw malformed();
        return rows.isEmpty() ? null : rows.getFirst();
    }

    private static <T> List<T> snapshot(Connection c, int cap, String sql, Row<T> mapper, Object... args)
            throws SQLException {
        var found = new ArrayList<T>();
        try (var statement = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) statement.setObject(i + 1, args[i]);
            try (var rows = statement.executeQuery()) {
                while (rows.next()) {
                    if (found.size() == cap) throw new SQLException("Organization fact result exceeded its bound");
                    found.add(mapper.read(rows));
                }
            }
        } catch (Failure | ClassCastException invalid) {
            throw malformed();
        }
        return found;
    }

    private static UUID owned(ResultSet r, UUID tenant) throws SQLException {
        var actual = uuid(r, "tenant_id");
        requireMatch(tenant, actual);
        return actual;
    }

    private static UUID matchedId(ResultSet r, UUID id) throws SQLException {
        var actual = uuid(r, "id");
        requireMatch(id, actual);
        return actual;
    }

    private static void requireMatch(UUID expected, UUID actual) throws SQLException {
        if (expected == null || !expected.equals(actual)) throw malformed();
    }

    private static UUID uuid(ResultSet r, String column) throws SQLException {
        var value = r.getObject(column, UUID.class);
        if (value == null) throw malformed();
        return value;
    }

    private static boolean bool(ResultSet r, String column) throws SQLException {
        boolean value = r.getBoolean(column);
        if (r.wasNull()) throw malformed();
        return value;
    }

    private static long nonnegative(ResultSet r, String column) throws SQLException {
        long value = r.getLong(column);
        if (r.wasNull() || value < 0) throw malformed();
        return value;
    }

    private static long version(ResultSet r) throws SQLException {
        long value = nonnegative(r, "row_version");
        if (value > MAX_VERSION) throw malformed();
        return value;
    }

    private static <E extends Enum<E>> E choice(ResultSet r, String column, Class<E> type) throws SQLException {
        String value = r.getString(column);
        if (value != null) {
            try { return Enum.valueOf(type, value); }
            catch (IllegalArgumentException invalid) { throw malformed(); }
        }
        throw malformed();
    }

    private static Instant timestamp(ResultSet r, String column, boolean optional) throws SQLException {
        var value = r.getObject(column, OffsetDateTime.class);
        if (value == null && optional) return null;
        // PostgreSQL JDBC decodes +/-infinity as OffsetDateTime.MAX/MIN, not SQL NULL.
        if (value == null || value.equals(OffsetDateTime.MIN) || value.equals(OffsetDateTime.MAX)
                || value.getNano() % 1_000 != 0) throw malformed();
        return value.toInstant();
    }

    private static SQLException malformed() { return new SQLException("Malformed or unavailable organization facts"); }

    @FunctionalInterface private interface Row<T> { T read(ResultSet r) throws SQLException; }
    @FunctionalInterface private interface Read<T> { T run() throws SQLException; }

    private static <T> T deferred(Read<T> read) {
        try { return read.run(); }
        catch (SQLException unavailable) { throw new ReadFailure(unavailable); }
    }

    /** Pure domain callbacks cannot declare checked exceptions. The planning boundary unwraps this. */
    static final class ReadFailure extends RuntimeException {
        private static final long serialVersionUID = 1L;
        ReadFailure(SQLException cause) { super(cause); }
        SQLException sqlException() { return (SQLException) getCause(); }
    }
}
