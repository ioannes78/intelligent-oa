package internal.intelligentoa.organization;

import internal.intelligentoa.authorization.AuthorizationPolicy.Operation;
import internal.intelligentoa.authorization.AuthorizationPolicy.Rule;
import internal.intelligentoa.authorization.AuthorizationPolicy.Scope;
import internal.intelligentoa.authorization.AuthorizationPolicy.SubjectKind;
import internal.intelligentoa.authorization.AuthorizationPolicy.Window;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Action;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Assignment;
import internal.intelligentoa.organization.OrganizationCommandAuthority.VerifiedActor;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.UUID;

/** Normalizes trusted, per-action PM-04/05 evidence. Not a source of identity, policy, or approval facts. */
public final class OrganizationRuleSnapshot {
    private OrganizationRuleSnapshot() {}

    public static final int MAX_RULES = 4_096;

    public enum Coverage { COMPLETE, INCOMPLETE }
    public enum ActorState { CURRENT, INACTIVE, UNVERIFIED }
    public enum Publication { ACTIVE_IMMUTABLE_PUBLISHED, INACTIVE, DRAFT, MUTABLE, UNVERIFIED }
    public enum ApprovalState { APPROVED, NOT_APPROVED, UNVERIFIED }
    public enum GrantState { ACTIVE, REVOKED, EXPIRED, UNVERIFIED }

    /**
     * COMPLETE means exhaustive allows and explicit denials for the selected appointment and exact action,
     * all independently resolved with current actor and target facts inside one locked read. A truncated,
     * partial or failed read is not COMPLETE. The source must bound its read; this helper also limits the
     * combined entry count. Revision is the observed decision revision, not a session/actor epoch.
     */
    public record Snapshot(Long revision, VerifiedActor actor, Action action, Coverage coverage, ActorState actorState,
                           List<GrantEvidence> grants, List<DenyEvidence> denials) {
        public Snapshot {
            if (grants == null || denials == null || grants.size() > MAX_RULES
                    || denials.size() > MAX_RULES - grants.size()) {
                grants = null;
                denials = null;
            } else {
                grants = frozen(grants, MAX_RULES);
                denials = grants == null ? null : frozen(denials, MAX_RULES - grants.size());
            }
        }
    }

    /** The actual revision and subject/action binding observed for each entry or joined fact. */
    public record SnapshotKey(Long revision, UUID tenantId, UUID appointmentId, Action action) {}
    public record Versioned(UUID id, Long version) {}

    /** Tenant-local OA person ID from a verified human identity; never an account, role or IdP label. */
    public record NaturalPerson(UUID tenantId, UUID personId) {}

    /** Explicit policy restrictions are independent of role membership, publication and grant approvals. */
    public record DenyEvidence(SnapshotKey key, Rule rule) {}

    public record PublishedRole(SnapshotKey key, Versioned role, String templateCode, Publication state) {}
    public record PublishedAction(SnapshotKey key, Versioned role, Versioned actionVersion, Action action,
                                  Operation operation, Publication state) {}

    /** Exact rule projected by the source from this immutable configuration and the resolved grant chain.
     * Intersect action, scope, fields, purpose and validity with all applicable role, action, configuration,
     * grant and approval constraints. Never combine unrelated chains or infer these constraints from the actor.
     */
    public record PublishedConfiguration(SnapshotKey key, Versioned configuration, Versioned role,
                                         Versioned actionVersion, Rule rule, Publication state) {}

    /** These receipts represent independently authorized and verified approvals, not inferred role capabilities. */
    public record GrantApproval(SnapshotKey key, UUID approvalId, Versioned grant, Versioned configuration,
                                NaturalPerson requester, NaturalPerson approver, ApprovalState state) {}
    public record ConfigurationApproval(SnapshotKey key, UUID approvalId, Versioned configuration,
                                        NaturalPerson requester, NaturalPerson approver, ApprovalState state) {}

    /** The grant's own persisted validity window and lifecycle state, independent of the projected rule. */
    public record GrantEvidence(SnapshotKey key, Versioned grant, PublishedRole role, PublishedAction action,
                                PublishedConfiguration configuration, GrantApproval grantApproval,
                                ConfigurationApproval configurationApproval, Window grantWindow, GrantState state) {}

    /**
     * The expected actor and action come from the independently verified context and server operation.
     * Any malformed entry or incomplete snapshot yields a non-current, incomplete assignment with no rules.
     * Well-formed negative evidence cannot contribute a grant; explicit denials are retained unchanged.
     * Target, scope, field, purpose and time matching remain the command authority's responsibility.
     */
    public static Assignment normalize(VerifiedActor expectedActor, Action expectedAction, Snapshot snapshot) {
        if (expectedActor == null || expectedAction == null || snapshot == null || !validRevision(snapshot.revision())
                || snapshot.coverage() != Coverage.COMPLETE || snapshot.actorState() == null
                || !expectedActor.equals(snapshot.actor()) || expectedAction != snapshot.action()
                || snapshot.grants() == null || snapshot.denials() == null) {
            return rejected(expectedActor);
        }
        var key = new SnapshotKey(snapshot.revision(), expectedActor.tenantId(), expectedActor.appointmentId(), expectedAction);
        var rules = new ArrayList<Rule>();
        for (DenyEvidence deny : snapshot.denials()) {
            if (deny == null || !key.equals(deny.key()) || !validRule(deny.rule(), key, true)) {
                return rejected(expectedActor);
            }
            rules.add(deny.rule());
        }
        boolean current = snapshot.actorState() == ActorState.CURRENT;
        var grantIds = new HashSet<UUID>();
        var roles = new HashMap<Versioned, PublishedRole>();
        var actions = new HashMap<Versioned, PublishedAction>();
        for (GrantEvidence grant : snapshot.grants()) {
            if (!wellFormed(grant, key, expectedActor) || !grantIds.add(grant.grant().id())) {
                return rejected(expectedActor);
            }
            var role = roles.putIfAbsent(grant.role().role(), grant.role());
            var action = actions.putIfAbsent(grant.action().actionVersion(), grant.action());
            if ((role != null && !role.equals(grant.role())) || (action != null && !action.equals(grant.action()))) {
                return rejected(expectedActor);
            }
            if (current && eligible(grant, expectedActor, expectedAction)) rules.add(grant.configuration().rule());
        }
        return new Assignment(expectedActor, current, true, rules);
    }

    private static boolean wellFormed(GrantEvidence entry, SnapshotKey key, VerifiedActor actor) {
        if (entry == null || !key.equals(entry.key()) || !validVersion(entry.grant())
                || entry.grantWindow() == null || entry.state() == null) return false;
        var role = entry.role();
        var action = entry.action();
        var config = entry.configuration();
        if (role == null || !key.equals(role.key()) || !validVersion(role.role()) || role.state() == null
                || role.templateCode() == null || role.templateCode().isBlank()
                || action == null || !key.equals(action.key()) || !role.role().equals(action.role())
                || !validVersion(action.actionVersion()) || action.action() != key.action()
                || action.operation() != Operation.WRITE || action.state() == null
                || config == null || !key.equals(config.key()) || !validVersion(config.configuration())
                || !role.role().equals(config.role()) || !action.actionVersion().equals(config.actionVersion())
                || config.state() == null || !validRule(config.rule(), key, false)
                || !within(config.rule().window(), entry.grantWindow())) {
            return false;
        }
        var grant = entry.grantApproval();
        var publication = entry.configurationApproval();
        return grant != null && key.equals(grant.key()) && entry.grant().equals(grant.grant())
                && config.configuration().equals(grant.configuration()) && grant.state() != null
                && validApproval(grant.approvalId(), grant.requester(), grant.approver(), key)
                && !actor.personId().equals(grant.approver().personId())
                && publication != null && key.equals(publication.key()) && publication.state() != null
                && config.configuration().equals(publication.configuration())
                && validApproval(publication.approvalId(), publication.requester(), publication.approver(), key)
                && !grant.approvalId().equals(publication.approvalId());
    }

    private static boolean eligible(GrantEvidence evidence, VerifiedActor actor, Action action) {
        var rule = evidence.configuration().rule();
        // DEL-13 labels are a candidate ceiling only. PM-05 has no role-only path (including R04).
        boolean candidate = switch (evidence.role().templateCode()) {
            case "R02", "R03", "R04" -> true;
            default -> false;
        };
        boolean writeScope = rule.scope() == Scope.COMPANY || (rule.scope() == Scope.DEPARTMENT && switch (action) {
            case PERSON_CREATE, ACCOUNT_UPDATE, APPOINTMENT_CREATE, APPOINTMENT_END -> true;
            case ORG_CREATE, ORG_UPDATE, ORG_DEACTIVATE -> false;
        });
        return candidate && writeScope && actor.companyId().equals(rule.companyId()) && rule.active()
                && evidence.state() == GrantState.ACTIVE
                && evidence.role().state() == Publication.ACTIVE_IMMUTABLE_PUBLISHED
                && evidence.action().state() == Publication.ACTIVE_IMMUTABLE_PUBLISHED
                && evidence.configuration().state() == Publication.ACTIVE_IMMUTABLE_PUBLISHED
                && evidence.grantApproval().state() == ApprovalState.APPROVED
                && evidence.configurationApproval().state() == ApprovalState.APPROVED;
    }

    private static boolean validRule(Rule rule, SnapshotKey key, boolean deny) {
        return rule != null && rule.deny() == deny && key.tenantId().equals(rule.tenantId())
                && rule.kind() == SubjectKind.HUMAN && key.appointmentId().equals(rule.principalId())
                && key.action().code().equals(rule.action()) && rule.operation() == Operation.WRITE
                && !rule.resourceKind().isBlank() && (!rule.purpose().isBlank() || (deny && rule.purpose().isEmpty()))
                && rule.fields().stream().noneMatch(String::isBlank);
    }

    private static boolean within(Window projected, Window grant) {
        return !projected.from().isBefore(grant.from())
                && (grant.to() == null || (projected.to() != null && !projected.to().isAfter(grant.to())));
    }

    private static boolean validApproval(UUID id, NaturalPerson requester, NaturalPerson approver, SnapshotKey key) {
        return id != null && requester != null && approver != null && key.tenantId().equals(requester.tenantId())
                && key.tenantId().equals(approver.tenantId()) && requester.personId() != null
                && approver.personId() != null && !requester.personId().equals(approver.personId());
    }

    private static boolean validVersion(Versioned version) {
        return version != null && version.id() != null && validRevision(version.version());
    }

    private static boolean validRevision(Long revision) { return revision != null && revision >= 0; }

    private static Assignment rejected(VerifiedActor actor) { return new Assignment(actor, false, false, List.of()); }

    private static <T> List<T> frozen(List<T> input, int limit) {
        var copy = new ArrayList<T>();
        for (T item : input) {
            if (copy.size() == limit) return null;
            copy.add(item); // Retain nulls so normalization rejects the entire batch, never a single row.
        }
        return Collections.unmodifiableList(copy);
    }
}
