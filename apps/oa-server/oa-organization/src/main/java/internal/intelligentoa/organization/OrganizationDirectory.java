package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.JdbcCurrentHumanSession.Context;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Unregistered read-only candidates for PM-04/05; not a general personnel directory or export. */
final class OrganizationDirectory implements DirectoryReadPort {
    private static final Pattern CURSOR = Pattern.compile("[0-9a-f]{32}");
    private final TenantTransactions transactions;
    private final Sessions sessions;
    private final Authority authority;
    private final Rows rows;
    private final DirectoryCursors cursors;
    private final PeopleVisibility.Authority peopleAuthority;
    private final RestrictedRows restrictedRows;

    OrganizationDirectory(TenantTransactions transactions, Sessions sessions, Authority authority, Rows rows,
                          DirectoryCursors cursors) {
        this(transactions, sessions, authority, rows, cursors, null, null);
    }

    OrganizationDirectory(TenantTransactions transactions, Sessions sessions, Authority authority, Rows rows,
                          DirectoryCursors cursors, PeopleVisibility.Authority peopleAuthority, RestrictedRows restrictedRows) {
        this.transactions = Objects.requireNonNull(transactions);
        this.sessions = Objects.requireNonNull(sessions);
        this.authority = Objects.requireNonNull(authority);
        this.rows = Objects.requireNonNull(rows);
        this.cursors = Objects.requireNonNull(cursors);
        if ((peopleAuthority == null) != (restrictedRows == null)) throw new IllegalArgumentException("Incomplete restricted directory configuration");
        this.peopleAuthority = peopleAuthority;
        this.restrictedRows = restrictedRows;
    }

    @Override public Page readOrganizations(AuthenticatedSession session, int pageSize, String cursor) throws SQLException {
        return orgs(session, pageSize, cursor);
    }

    @Override public Page readPeople(AuthenticatedSession session, int pageSize, String cursor) throws SQLException {
        return people(session, pageSize, cursor);
    }

    Page orgs(AuthenticatedSession session, Integer pageSize, String cursor) throws SQLException {
        return query(session, Action.ORGS, pageSize, cursor);
    }

    Page people(AuthenticatedSession session, Integer pageSize, String cursor) throws SQLException {
        return query(session, Action.PEOPLE, pageSize, cursor);
    }

    private Page query(AuthenticatedSession session, Action action, Integer size, String cursor) throws SQLException {
        if (session == null || session.human() == null || !id(session.key())) throw new Failure(CONTEXT_INVALID);
        int n = ApiProtocol.pageSize(size);
        if (cursor != null && !CURSOR.matcher(cursor).matches()) throw new Failure(INVALID_REQUEST);
        // Personnel data never falls back to a whole-company projection when the field source is absent.
        if (action == Action.PEOPLE && peopleAuthority == null) throw new Failure(ACCESS_DENIED);
        UUID tenant = sessions.tenantFor(session);
        if (!id(tenant)) throw new Failure(CONTEXT_INVALID);

        var result = transactions.run(tenant, c -> {
            var frame = sessions.read(c, session, tenant);
            if (!valid(frame, tenant, session.key())) throw new Failure(CONTEXT_INVALID);
            var current = frame.context();
            var slice = new Slice(tenant, current.company(), action, frame.at());
            var target = new Target(current, slice, action.kinds, Set.of("kind", "id", "name"));
            var evidence = authority.read(c, target);
            if (!allowed(target, evidence)) throw new Failure(ACCESS_DENIED);

            var decision = action == Action.PEOPLE ? PeopleVisibility.compile(target, evidence, peopleAuthority.read(c, target, evidence)) : null;
            var binding = new DirectoryCursors.Binding(current, action, evidence.role(), evidence.rule(), evidence.revision(),
                    evidence.validFrom(), evidence.validTo(), n, decision == null ? null : decision.marker());
            Key after = cursor == null ? null : cursors.resolve(cursor, binding);
            var page = decision == null ? rows.read(c, slice, after, n + 1)
                    : decision.plan().visibleIds().isEmpty() ? List.<Row>of()
                    : restrictedRows.readRestrictedPeople(c, slice, decision.plan(), after, n + 1);
            if (page == null || page.size() > n + 1) throw malformed();
            Key previous = after;
            for (Row row : page) {
                if (row == null || !action.accepts(row.key()) || !projected(row, decision)
                        || row.key().kind() == Kind.COMPANY && !current.company().equals(row.key().id())
                        || previous != null && previous.compareTo(row.key()) >= 0) throw malformed();
                previous = row.key();
            }
            boolean more = page.size() > n;
            return new Pending(List.copyOf(more ? page.subList(0, n) : page), more ? page.get(n - 1).key() : null, binding);
        });
        var entries = result.items().stream().map(row -> new Entry(DirectoryReadPort.Kind.valueOf(row.key().kind().name()),
                row.key().id(), row.name())).toList();
        return new Page(entries, result.next() == null ? null : cursors.issue(result.binding(), result.next()));
    }

    private static boolean allowed(Target target, Evidence e) {
        return e != null && target.equals(e.target()) && e.revision() >= 0 && version(e.role()) && version(e.rule())
                && e.coverage() == (target.slice().action() == Action.PEOPLE
                        ? Coverage.VERIFIED_RESTRICTED_SLICE : Coverage.VERIFIED_WHOLE_SLICE)
                && e.scope() == Scope.SAME_COMPANY_S2
                && ("R02".equals(e.roleTemplate()) || "R03".equals(e.roleTemplate()) || "R04".equals(e.roleTemplate()))
                && e.validFrom() != null && e.validTo() != null && e.validFrom().isBefore(e.validTo())
                && !target.slice().at().isBefore(e.validFrom()) && target.slice().at().isBefore(e.validTo());
    }

    private static boolean valid(Frame f, UUID tenant, UUID session) {
        if (f == null || f.at() == null || Instant.MIN.equals(f.at()) || Instant.MAX.equals(f.at())
                || f.at().getNano() % 1_000 != 0 || f.context() == null) return false;
        var c = f.context();
        return tenant.equals(c.tenant()) && session.equals(c.session()) && id(c.account()) && id(c.person())
                && id(c.appointment()) && id(c.company()) && id(c.department()) && id(c.position())
                && c.accountEpoch() >= 0 && c.tenantEpoch() >= 0 && c.rowVersion() >= 1 && c.rowVersion() <= 9_007_199_254_740_991L;
    }

    static boolean id(UUID value) { return value != null && (value.getMostSignificantBits() != 0 || value.getLeastSignificantBits() != 0); }
    static boolean version(Version value) { return value != null && id(value.id()) && value.number() >= 0; }
    static boolean validName(String value, Kind kind) {
        return value != null && !value.isBlank() && value.codePointCount(0, value.length()) <= (kind == Kind.PERSON ? 100 : 200)
                && value.codePoints().noneMatch(cp -> Character.isISOControl(cp)
                       || cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE);
    }
    private static boolean projected(Row row, PeopleVisibility.Compiled visibility) {
        if (visibility == null) return validName(row.name(), row.key().kind());
        var id = row.key().id();
        var plan = visibility.plan();
        return plan.visibleIds().contains(id) && (plan.namedIds().contains(id)
                ? validName(row.name(), row.key().kind()) : row.name() == null);
    }
    private static SQLException malformed() { return new SQLException("Invalid directory page projection"); }

    enum Kind { COMPANY, DEPARTMENT, PERSON }
    enum Action {
        ORGS("org.read", Set.of(Kind.COMPANY, Kind.DEPARTMENT)), PEOPLE("person.read", Set.of(Kind.PERSON));
        final String code;
        final Set<Kind> kinds;
        Action(String code, Set<Kind> kinds) { this.code = code; this.kinds = kinds; }
        boolean accepts(Key key) { return key != null && key.kind() != null && kinds.contains(key.kind()) && id(key.id()); }
    }
    enum Scope { SAME_COMPANY_S2, OTHER }
    enum Coverage { VERIFIED_WHOLE_SLICE, VERIFIED_RESTRICTED_SLICE, EXPLICIT_DENY, INCOMPLETE }
    record Version(UUID id, long number) {}
    record Slice(UUID tenant, UUID company, Action action, Instant at) {}
    record Frame(Context context, Instant at) {}
    record Target(Context actor, Slice slice, Set<Kind> kinds, Set<String> fields) {}
    record Evidence(Target target, Scope scope, Coverage coverage, String roleTemplate, Version role,
                    Version rule, long revision, Instant validFrom, Instant validTo) {}
    record Key(Kind kind, UUID id) implements Comparable<Key> {
        @Override public int compareTo(Key other) {
            int n = kind.compareTo(other.kind);
            if (n != 0) return n;
            n = Long.compareUnsigned(id.getMostSignificantBits(), other.id.getMostSignificantBits());
            return n != 0 ? n : Long.compareUnsigned(id.getLeastSignificantBits(), other.id.getLeastSignificantBits());
        }
    }
    record Row(Key key, String name) {}

    private record Pending(List<Row> items, Key next, DirectoryCursors.Binding binding) {}

    interface Sessions {
        UUID tenantFor(AuthenticatedSession session);
        Frame read(Connection c, AuthenticatedSession session, UUID tenant) throws SQLException;
    }
    @FunctionalInterface interface Authority {
        /** A verified whole slice must come from a single published positive chain for this exact action and
         * appointment. It must cover every returned kind/row and all projected fields at their authoritative
         * classification, with complete current denials. For person.read only, a released chain can expressly
         * require a restricted projection; this must be paired with the separate exact snapshot, never fallback.
         * Read from governed tenant-bound facts on the borrowed transaction under the same fence. */
        Evidence read(Connection c, Target target) throws SQLException;
    }
    @FunctionalInterface interface Rows {
        /** Apply slice membership, safe projection and keyset before LIMIT. No counts or post-filtered pages. */
        List<Row> read(Connection c, Slice scope, Key after, int limit) throws SQLException;
    }
    @FunctionalInterface interface RestrictedRows {
        /** Apply row and field allowlists in the database before selecting the limited page, including lookahead. */
        List<Row> readRestrictedPeople(Connection c, Slice scope, PeopleVisibility.Plan visibility, Key after, int limit)
                throws SQLException;
    }
}
