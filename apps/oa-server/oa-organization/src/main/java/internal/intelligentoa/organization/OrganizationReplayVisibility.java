package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationDirectory.id;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.organization.OrganizationAuthorityAdapter.Evaluation;
import internal.intelligentoa.organization.OrganizationCommandAuthority.VerifiedActor;
import internal.intelligentoa.organization.OrganizationCommands.*;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Unwired read gate for the minimal PM-04/05 receipt result. Write decision is not read authority. */
public final class OrganizationReplayVisibility implements LockedOrganizationAuthoritySource.EffectVisibility {
    private final EvidenceSource evidence;

    public OrganizationReplayVisibility(EvidenceSource evidence) { this.evidence = Objects.requireNonNull(evidence); }

    @Override public boolean allowed(Connection c, Actor actor, Command write, UUID resource, Evaluation evaluation) throws SQLException {
        if (actor == null || !id(actor.sessionId()) || write == null || !id(resource) || evaluation == null
                || evaluation.actor() == null || evaluation.command() == null || evaluation.command().primary() == null
                || evaluation.command().action() == null || !write.action().code().equals(evaluation.command().action().code())
                || evaluation.policyVersion() < 0 || !time(evaluation.now())) return false;
        var subject = evaluation.actor();
        if (!subject.tenantId().equals(actor.tenant()) || !subject.accountId().equals(actor.account())
                || !subject.personId().equals(actor.person()) || !subject.appointmentId().equals(actor.appointment())
                || subject.epochs().account() != actor.accountEpoch() || subject.epochs().tenant() != actor.tenantEpoch()) return false;
        var kind = switch (write) {
            case CreateOrg create -> kind(create.kind());
            case UpdateOrg update -> kind(update.kind());
            case DeactivateOrg deactivate -> kind(deactivate.kind());
            case CreatePerson ignored -> Kind.PERSON;
            // These exact-object read capabilities are not established by GET /people.
            case CreateAppointment ignored -> null;
            case EndAppointment ignored -> null;
            case UpdateAccount ignored -> null;
        };
        var primary = evaluation.command().primary();
        Long before = write.version();
        if (kind == null || !subject.tenantId().equals(primary.tenantId()) || !subject.companyId().equals(primary.companyId())
                || (write.target() != null && (!resource.equals(write.target()) || !resource.equals(primary.id())
                    || before == null || before < 0 || before == Long.MAX_VALUE))
                || (write.target() == null && (before != null || resource.equals(primary.id())))) return false;
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Organization replay visibility requires a transaction");
        }
        var target = new Target(subject, actor.sessionId(), write.action().code(), kind, resource,
                write.version() == null ? 0 : write.version() + 1, evaluation.policyVersion());
        var grant = evidence.findLocked(c, target, evaluation.now());
        if (grant == null || !target.equals(grant.target()) || !kind.readAction.equals(grant.readAction()) || grant.revision() < 0
                || !id(grant.release()) || !id(grant.scope()) || !id(grant.approval()) || !id(grant.fieldRelease())
                || !grant.completeDenials() || grant.row() != Decision.ALLOW || !active(grant.from(), grant.until(), evaluation.now())
                || grant.fields() == null || grant.fields().size() != Field.values().length) return false;
        boolean identifier = false;
        boolean version = false;
        for (var field : grant.fields()) {
            if (field == null || field.classification() == null || field.decision() != Decision.ALLOW) return false;
            if (field.field() == Field.RESOURCE_ID && !identifier) identifier = true;
            else if (field.field() == Field.ROW_VERSION && !version) version = true;
            else return false;
        }
        return identifier && version;
    }

    private static Kind kind(OrganizationTree.Kind kind) { return kind == OrganizationTree.Kind.COMPANY ? Kind.COMPANY : Kind.DEPARTMENT; }
    private static boolean time(Instant at) { return at != null && at.getNano() % 1_000 == 0; }
    private static boolean active(Instant from, Instant until, Instant at) {
        return time(from) && time(until) && !at.isBefore(from) && at.isBefore(until);
    }

    public enum Kind {
        COMPANY("org.read"), DEPARTMENT("org.read"), PERSON("person.read");
        private final String readAction;
        Kind(String readAction) { this.readAction = readAction; }
    }
    public enum Field { RESOURCE_ID, ROW_VERSION }
    public enum Decision { ALLOW, DENY, INCOMPLETE }
    /** Exact effect ID and returned revision; writePolicyRevision correlates the transaction, not the read authority. */
    public record Target(VerifiedActor actor, UUID session, String writeAction, Kind kind, UUID resource,
                         long rowVersion, long writePolicyRevision) {}
    public record FieldRead(Field field, Level classification, Decision decision) {}
    public record ReadEvidence(Target target, String readAction, long revision, UUID release, UUID scope, UUID approval,
                               UUID fieldRelease, boolean completeDenials, Decision row, List<FieldRead> fields,
                               Instant from, Instant until) {
        public ReadEvidence {
            fields = fields == null || fields.size() != Field.values().length ? List.of()
                    : java.util.Collections.unmodifiableList(new java.util.ArrayList<>(fields));
        }
    }

    @FunctionalInterface public interface EvidenceSource {
        /** Read real released scope, approval and field facts under the same transaction locks, including all applicable denials.
         * Assess the exact stored object and projected historic result revision; do not infer membership from the intake/actor
         * company, derive read authority from a write rule, or combine field grants from distinct release chains. */
        ReadEvidence findLocked(Connection c, Target target, Instant at) throws SQLException;
    }
}
