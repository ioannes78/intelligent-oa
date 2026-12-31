package internal.intelligentoa.authorization;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Pure evaluation of trusted, current persistence facts. Not an authentication or HTTP adapter. */
public final class AuthorizationPolicy {
    private AuthorizationPolicy() {}

    public static Decision evaluate(Context context, Request request, List<Rule> currentRules, List<Rule> executionRules,
                                    List<Share> currentShares, Instant now) {
        Objects.requireNonNull(now);
        Resource resource = request.resource();
        if (!context.current() || !resource.current()) return Decision.STALE;
        if (!context.tenantId().equals(resource.tenantId())) return Decision.TENANT_MISMATCH;
        if (request.egress()) return Decision.EGRESS_DENIED; // no approved egress adapter in 03-A
        if (context.kind() == SubjectKind.SERVICE
                && (!SERVICE_ACTIONS.contains(request.action()) || request.operation() != Operation.READ
                    || request.purpose().isBlank())) return Decision.SERVICE_RESTRICTED;
        if (request.operation() == Operation.FORMAL) return Decision.FORMAL_NOT_IMPLEMENTED;
        if (currentRules.stream().anyMatch(rule -> rule.deny() && rule.matchesBase(context, request, now)
                && (rule.fields().isEmpty() || rule.fields().stream().anyMatch(request.fields()::contains)))) {
            return Decision.EXPLICIT_DENY;
        }
        boolean needsShare = resource.companyId() != null && !resource.companyId().equals(context.companyId());
        if (needsShare && currentShares.stream().noneMatch(share -> share.matches(context, request, now))) {
            return Decision.SHARE_REQUIRED;
        }
        if (currentRules.stream().noneMatch(rule -> !rule.deny() && rule.allows(context, request, now))) {
            return Decision.NO_COMPLETE_GRANT;
        }
        if (context.kind() == SubjectKind.SERVICE) {
            if (executionRules.stream().anyMatch(rule -> rule.deny() && rule.matchesBase(context, request, now)
                    && (rule.fields().isEmpty() || rule.fields().stream().anyMatch(request.fields()::contains)))) {
                return Decision.EXPLICIT_DENY;
            }
            if (executionRules.stream().noneMatch(rule -> !rule.deny() && rule.scope() == Scope.EXACT_RESOURCE
                    && !rule.purpose().isBlank() && rule.window().to() != null && rule.allows(context, request, now))) {
                return Decision.SERVICE_RESTRICTED;
            }
        }
        return Decision.ALLOW;
    }

    // Positive allowlist of non-formal capabilities. Adding an action requires deliberate review.
    private static final Set<String> SERVICE_ACTIONS = Set.of("candidate.read", "evidence.read");

    public enum Decision { ALLOW, STALE, TENANT_MISMATCH, EGRESS_DENIED, SERVICE_RESTRICTED, EXPLICIT_DENY,
                           SHARE_REQUIRED, NO_COMPLETE_GRANT, FORMAL_NOT_IMPLEMENTED }
    public enum SubjectKind { HUMAN, SERVICE }
    public enum Operation { READ, MASKED_READ, SEARCH, WRITE, EXPORT, ATTACHMENT_READ, ATTACHMENT_DOWNLOAD, FORMAL }
    public enum Level { L1, L2, L3, L4 }
    public enum Scope { SELF, DEPARTMENT, COMPANY, EXACT_RESOURCE, PLATFORM_METADATA }

    public record Context(UUID tenantId, UUID principalId, SubjectKind kind, UUID personId, UUID companyId,
                          UUID departmentId, boolean current) {
        public Context {
            Objects.requireNonNull(tenantId);
            Objects.requireNonNull(principalId); // current appointment ID for human; distinct service ID otherwise
            Objects.requireNonNull(kind);
            if (kind == SubjectKind.HUMAN) {
                Objects.requireNonNull(personId);
                Objects.requireNonNull(companyId);
                Objects.requireNonNull(departmentId);
            } else if (personId != null || departmentId != null) {
                throw new IllegalArgumentException("Service cannot act as a person or appointment");
            }
        }
    }

    public record Resource(UUID tenantId, UUID id, String kind, UUID companyId, UUID departmentId, UUID ownerPersonId,
                           Level level, boolean current, boolean platformMetadata, boolean attachment, boolean selfEligible) {
        public Resource {
            Objects.requireNonNull(tenantId);
            Objects.requireNonNull(id);
            Objects.requireNonNull(kind);
            Objects.requireNonNull(level);
            if (platformMetadata == (companyId != null)) {
                throw new IllegalArgumentException("Only platform metadata may lack a company");
            }
        }
    }

    /** action, operation, and purpose come from the registered server operation, not browser-selected permissions. */
    public record Request(Resource resource, String action, Operation operation, String purpose, Set<String> fields,
                          boolean egress) {
        public Request {
            Objects.requireNonNull(resource);
            Objects.requireNonNull(action);
            Objects.requireNonNull(operation);
            Objects.requireNonNull(purpose);
            fields = Set.copyOf(fields);
            if (resource.attachment() != (operation == Operation.ATTACHMENT_READ || operation == Operation.ATTACHMENT_DOWNLOAD)) {
                throw new IllegalArgumentException("Attachment actions are independent of object actions");
            }
        }
    }

    public record Window(Instant from, Instant to) {
        public Window {
            Objects.requireNonNull(from);
            if (to != null && !from.isBefore(to)) throw new IllegalArgumentException("Empty validity interval");
        }

        boolean includes(Instant now) { return !now.isBefore(from) && (to == null || now.isBefore(to)); }
    }

    /** One complete rule after principal, role version, and policy validity are resolved in the OA repository. */
    public record Rule(UUID tenantId, SubjectKind kind, UUID principalId, boolean deny, String action,
                       Operation operation, String resourceKind, Scope scope, UUID scopeId, UUID companyId,
                       Level maxLevel, String purpose, Set<String> fields, Window window, boolean active) {
        public Rule {
            Objects.requireNonNull(tenantId);
            Objects.requireNonNull(kind);
            Objects.requireNonNull(principalId);
            Objects.requireNonNull(action);
            Objects.requireNonNull(operation);
            Objects.requireNonNull(resourceKind);
            Objects.requireNonNull(scope);
            Objects.requireNonNull(maxLevel);
            Objects.requireNonNull(purpose);
            Objects.requireNonNull(window);
            fields = Set.copyOf(fields);
            if (scope != Scope.PLATFORM_METADATA) Objects.requireNonNull(companyId);
            if (scope == Scope.DEPARTMENT || scope == Scope.EXACT_RESOURCE) Objects.requireNonNull(scopeId);
        }

        boolean allows(Context context, Request request, Instant now) {
            return matchesBase(context, request, now) && request.resource().level().compareTo(maxLevel) <= 0
                    && fields.containsAll(request.fields());
        }

        boolean matchesBase(Context c, Request r, Instant now) {
            Resource resource = r.resource();
            if (!active || !tenantId.equals(c.tenantId()) || kind != c.kind() || !principalId.equals(c.principalId())
                    || !action.equals(r.action()) || operation != r.operation() || !resourceKind.equals(resource.kind())
                    || !window.includes(now) || (!purpose.isEmpty() && !purpose.equals(r.purpose()))) return false;
            // Exclude missing owner/department; never treat null == null as matching a person or scope.
            if (scope == Scope.PLATFORM_METADATA) return resource.platformMetadata();
            if (!companyId.equals(resource.companyId())) return false;
            return switch (scope) {
                case SELF -> resource.selfEligible() && c.personId() != null && c.personId().equals(resource.ownerPersonId());
                case DEPARTMENT -> scopeId.equals(resource.departmentId());
                case COMPANY -> true;
                case EXACT_RESOURCE -> scopeId.equals(resource.id());
                case PLATFORM_METADATA -> false;
            };
        }
    }

    /** No broad cross-company grant; binds the exact object, recipient, action, operation, purpose and fields. */
    public record Share(UUID tenantId, UUID sourceCompany, UUID targetCompany, UUID recipientAppointment,
                        UUID resourceId, String resourceKind, String action, Operation operation, String purpose,
                        Set<String> fields, Window window, boolean active) {
        public Share {
            Objects.requireNonNull(tenantId);
            Objects.requireNonNull(sourceCompany);
            Objects.requireNonNull(targetCompany);
            Objects.requireNonNull(recipientAppointment);
            Objects.requireNonNull(resourceId);
            Objects.requireNonNull(resourceKind);
            Objects.requireNonNull(action);
            Objects.requireNonNull(operation);
            Objects.requireNonNull(purpose);
            Objects.requireNonNull(window);
            fields = Set.copyOf(fields);
            if (purpose.isBlank() || window.to() == null || sourceCompany.equals(targetCompany)) {
                throw new IllegalArgumentException("Share must have a purpose, expiry and distinct companies");
            }
        }

        boolean matches(Context c, Request r, Instant now) {
            return active && c.kind() == SubjectKind.HUMAN && tenantId.equals(c.tenantId())
                    && targetCompany.equals(c.companyId()) && recipientAppointment.equals(c.principalId())
                    && sourceCompany.equals(r.resource().companyId()) && resourceId.equals(r.resource().id())
                    && resourceKind.equals(r.resource().kind()) && action.equals(r.action()) && operation == r.operation()
                    && purpose.equals(r.purpose()) && fields.containsAll(r.fields()) && window.includes(now);
        }
    }
}
