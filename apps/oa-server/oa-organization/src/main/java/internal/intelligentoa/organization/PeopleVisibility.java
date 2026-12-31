package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;

import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.OrganizationDirectory.Action;
import internal.intelligentoa.organization.OrganizationDirectory.Evidence;
import internal.intelligentoa.organization.OrganizationDirectory.Target;
import internal.intelligentoa.organization.OrganizationDirectory.Version;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/** Compiles a bounded, governed PM-05 decision snapshot without reading person names or business rows. */
final class PeopleVisibility {
    static final int MAX_PEOPLE = 256;

    private PeopleVisibility() {}

    static Compiled compile(Target target, Evidence evidence, Snapshot snapshot) {
        if (target.slice().action() != Action.PEOPLE || snapshot == null || !target.equals(snapshot.target())
                || !evidence.role().equals(snapshot.role()) || !evidence.rule().equals(snapshot.rule())
                || evidence.revision() != snapshot.revision() || !OrganizationDirectory.version(snapshot.fieldPolicy())
                || !snapshot.completeApplicableDenials() || snapshot.people() == null || snapshot.people().size() > MAX_PEOPLE) {
            throw new Failure(ACCESS_DENIED);
        }
        var seen = new HashSet<UUID>();
        var visible = new HashSet<UUID>();
        var named = new HashSet<UUID>();
        for (var rule : snapshot.people()) {
            if (rule == null || !OrganizationDirectory.id(rule.personId()) || !seen.add(rule.personId())) {
                throw new Failure(ACCESS_DENIED);
            }
            // Never combine a row decision from another chain with a field allowance. Missing or explicitly denied
            // ID hides the entire row (including kind); missing or denied name omits only that value.
            if (!rule.approvedRowRead() || rule.explicitRowDeny() || !readable(rule.id())) continue;
            visible.add(rule.personId());
            if (readable(rule.name())) named.add(rule.personId());
        }
        var plan = new Plan(visible, named);
        return new Compiled(plan, new Marker(snapshot.fieldPolicy(), fingerprint(plan)));
    }

    private static boolean readable(FieldRead read) {
        return read != null && read.classification() != null && read.approvedForClassification() && !read.explicitDeny();
    }

    // Store only a compact binding in the cursor registry, not the per-person decision sets. This is not the authority.
    private static String fingerprint(Plan plan) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            var item = ByteBuffer.allocate(17);
            plan.visibleIds().stream().sorted().forEach(id -> {
                item.clear();
                item.putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits());
                item.put(plan.namedIds().contains(id) ? (byte) 1 : (byte) 0);
                digest.update(item.array());
            });
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("Required digest unavailable", ex);
        }
    }

    enum Classification { L1, L2, L3, L4 }
    record FieldRead(Classification classification, boolean approvedForClassification, boolean explicitDeny) {}
    record Rule(UUID personId, boolean approvedRowRead, boolean explicitRowDeny, FieldRead id, FieldRead name) {}
    record Snapshot(Target target, Version role, Version rule, long revision, Version fieldPolicy,
                    boolean completeApplicableDenials, List<Rule> people) {}
    record Plan(Set<UUID> visibleIds, Set<UUID> namedIds) {
        Plan {
            if (visibleIds == null || namedIds == null || visibleIds.size() > MAX_PEOPLE || namedIds.size() > MAX_PEOPLE
                    || !visibleIds.stream().allMatch(OrganizationDirectory::id)
                    || !namedIds.stream().allMatch(OrganizationDirectory::id) || !visibleIds.containsAll(namedIds)) {
                throw new IllegalArgumentException("Invalid restricted personnel plan");
            }
            visibleIds = Set.copyOf(visibleIds);
            namedIds = Set.copyOf(namedIds);
        }
    }
    record Marker(Version fieldPolicy, String fingerprint) {}
    record Compiled(Plan plan, Marker marker) {}

    @FunctionalInterface interface Authority {
        /**
         * Read an immutable decision snapshot from governed facts on this connection under the same fence.
         * Return only the bounded set (no truncation) with complete current applicable denials, approved subject and
         * S2 coverage, actual classification, and each positive row/field fact from this exact released action chain.
         * This app boundary does not invent classifications or infer publication from version numbers.
         */
        Snapshot read(Connection c, Target target, Evidence evidence) throws SQLException;
    }
}
