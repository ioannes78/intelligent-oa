package internal.intelligentoa.organization;

import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.sql.SQLException;
import java.util.List;
import java.util.UUID;

/** Transport-facing read port. The caller supplies only a server-verified human, never scope or permissions. */
public interface DirectoryReadPort {
    Page readOrganizations(AuthenticatedSession human, int pageSize, String cursor) throws SQLException;
    Page readPeople(AuthenticatedSession human, int pageSize, String cursor) throws SQLException;

    enum Kind { COMPANY, DEPARTMENT, PERSON }
    record Entry(Kind kind, UUID id, String name) {}
    record Page(List<Entry> items, String nextCursor) {
        public Page { items = List.copyOf(items); }
    }
}
