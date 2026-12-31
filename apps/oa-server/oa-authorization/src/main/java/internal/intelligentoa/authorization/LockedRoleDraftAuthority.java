package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.GrantPolicyDraft.DraftAction.ROLE_DRAFT;
import static internal.intelligentoa.authorization.GrantPolicyDraft.Result.VALID_DRAFT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VALIDATION_FAILED;

import internal.intelligentoa.authorization.AuthorizationPolicy.SubjectKind;
import internal.intelligentoa.authorization.AuthorizationPolicy.Window;
import internal.intelligentoa.authorization.GrantPolicyDraft.Conditions;
import internal.intelligentoa.authorization.GrantPolicyDraft.Draft;
import internal.intelligentoa.authorization.GrantPolicyDraft.VerifiedCapability;
import internal.intelligentoa.authorization.GrantPolicyDraft.VerifiedDelegation;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import internal.intelligentoa.identity.JdbcCurrentHumanSession.Context;
import internal.intelligentoa.identity.JdbcFencedHumanSession;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Unregistered PM-06 role.draft gate for a same-company in-memory plan. Never writes or grants authority. */
final class LockedRoleDraftAuthority {
    private final JdbcFencedHumanSession sessions;
    private final Source source;

    LockedRoleDraftAuthority(JdbcFencedHumanSession sessions, Source source) {
        this.sessions = Objects.requireNonNull(sessions);
        this.source = Objects.requireNonNull(source);
    }

    /** Caller owns the READ COMMITTED transaction bound to the trusted issuer's tenant; the existing reader takes
     * the shared fence, tenant row and selected-session locks and obtains a database decision clock. This plan is
     * not a draft reservation or write permit. A future writer must define its own write fence and revalidate. */
    Plan prepare(Connection c, AuthenticatedSession session, Input input) throws SQLException {
        if (c == null || c.getAutoCommit() || c.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Role draft requires the bound transaction");
        }
        if (session == null || !id(session.key())) throw denied();
        var conditions = conditions(input);
        var frame = sessions.read(c, session, sessions.tenantFor(session));
        if (frame == null) throw denied();
        if (!frame.at().isBefore(input.validTo())) throw new Failure(VALIDATION_FAILED);
        var current = frame.context();
        var key = new Key(current, frame.at(), input);
        var snapshot = source.read(c, key);
        if (snapshot == null || !key.equals(snapshot.key()) || snapshot.policyRevision() < 0) throw denied();

        var draft = snapshot.draft();
        if (draft == null || !input.code().equals(draft.code()) || !input.actions().equals(draft.actions())
                || !conditions.equals(draft.conditions())) throw denied();
        var actor = new AuthorizationPolicy.Context(current.tenant(), current.appointment(), SubjectKind.HUMAN,
                current.person(), current.company(), current.department(), true);
        if (GrantPolicyDraft.validate(ROLE_DRAFT, actor, draft, snapshot.capability(), snapshot.delegation(), frame.at())
                != VALID_DRAFT) throw denied();
        return new Plan(key, draft, snapshot.policyRevision());
    }

    private static Conditions conditions(Input input) {
        if (input == null || !GrantPolicyDraft.portableTime(input.validFrom())
                || !GrantPolicyDraft.portableTime(input.validTo()) || !input.validFrom().isBefore(input.validTo())) {
            throw new Failure(VALIDATION_FAILED);
        }
        var conditions = new Conditions(input.purpose(), new Window(input.validFrom(), input.validTo()));
        if (!GrantPolicyDraft.validRoleProposalShape(input.code(), input.actions(), conditions)) {
            throw new Failure(VALIDATION_FAILED);
        }
        return conditions;
    }

    private static boolean id(UUID v) { return v != null && (v.getMostSignificantBits() != 0 || v.getLeastSignificantBits() != 0); }
    private static Failure denied() { return new Failure(ACCESS_DENIED); }

    /** The intake can select no tenant, appointment, draft identity, scope ID, or policy subtype. */
    record Input(String code, List<String> actions, String purpose, Instant validFrom, Instant validTo) {
        Input { actions = GrantPolicyDraft.copyProposedActions(actions); }
        @Override public String toString() { return "Role draft input (redacted)"; }
    }
    record Key(Context actor, Instant checkedAt, Input input) {
        @Override public String toString() { return "Role draft key (redacted)"; }
    }
    record Snapshot(Key key, long policyRevision, Draft draft, VerifiedCapability capability, VerifiedDelegation delegation) {
        @Override public String toString() { return "Role draft snapshot (redacted)"; }
    }
    record Plan(Key key, Draft draft, long policyRevision) {
        @Override public String toString() { return "Role draft plan (redacted)"; }
    }

    @FunctionalInterface
    interface Source {
        /** Resolve the server-owned draft identity/version and same-company projection. Return independently verified
         * capability/approval, complete applicable denials, and exact proposal delegation at the same locked
         * revision for the full key. A request/IdP label, mere key echo, or partial lookup is not evidence. No writes. */
        Snapshot read(Connection transaction, Key key) throws SQLException;
    }
}
