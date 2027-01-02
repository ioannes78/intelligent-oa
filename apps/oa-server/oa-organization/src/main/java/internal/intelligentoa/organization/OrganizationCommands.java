package internal.intelligentoa.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.ACCESS_DENIED;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.AUDIT_UNAVAILABLE;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.CONTEXT_INVALID;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.DEPENDENCY_UNAVAILABLE;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.IDEMPOTENCY_CONFLICT;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.INVALID_REQUEST;
import static internal.intelligentoa.common.ApiProtocol.ErrorCode.VERSION_CONFLICT;

import internal.intelligentoa.common.ApiProtocol;
import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.common.ApiProtocol.RequestIds;
import internal.intelligentoa.common.TenantTransactions;
import internal.intelligentoa.identity.IdentityContextService.AuthenticatedSession;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** The PM-04/05 write boundary. No production adapter or HTTP endpoint is registered here. */
public final class OrganizationCommands {
    private static final long MAX_VERSION = 9_007_199_254_740_991L;
    private final TenantTransactions transactions;
    private final Store store;
    private final SessionCheck selectedSession;
    private final Authority authority;
    private final Audit audit;

    public OrganizationCommands(TenantTransactions transactions, Store store, SessionCheck selectedSession,
                                Authority authority, Audit audit) {
        this.transactions = Objects.requireNonNull(transactions);
        this.store = Objects.requireNonNull(store);
        this.selectedSession = Objects.requireNonNull(selectedSession);
        this.authority = Objects.requireNonNull(authority);
        this.audit = Objects.requireNonNull(audit);
    }

    public Effect execute(Actor actor, Command command, String key, RequestIds ids) {
        Objects.requireNonNull(actor); // Existing owner-side candidate, not a transport callback.
        return execute(actor.tenant(), c -> selectedSession.current(c, actor) ? actor : null, command, key, ids);
    }

    /** Resolve the verified human and perform the command under one fence and one tenant transaction. */
    public Effect executeAuthenticated(AuthenticatedSession session, AuthenticatedActors sessions, Command command, String key,
                                       RequestIds ids) {
        Objects.requireNonNull(sessions);
        if (session == null) throw new Failure(CONTEXT_INVALID);
        UUID tenant = sessions.tenantFor(session);
        if (tenant == null || new UUID(0, 0).equals(tenant)) throw new Failure(CONTEXT_INVALID);
        return execute(tenant, c -> {
            Actor actor = sessions.current(c, tenant, session);
            return actor != null && session.key().equals(actor.sessionId()) ? actor : null;
        }, command, key, ids);
    }

    private Effect execute(UUID tenant, ActorResolver resolver, Command command, String key, RequestIds ids) {
        Objects.requireNonNull(ids);
        if (command == null) throw new Failure(INVALID_REQUEST);
        ApiProtocol.idempotencyKey(key);
        byte[] fingerprint = fingerprint(command);
        try {
            return transactions.run(tenant, c -> {
                // Stabilize authority before resolving the selected actor and the receipt namespace.
                store.lock(c, tenant);
                Actor actor = resolver.current(c);
                if (actor == null || !tenant.equals(actor.tenant())) throw new Failure(CONTEXT_INVALID);
                // Missing/stale selected context is a pre-policy failure: it never reaches policy/receipts.
                AuthorityDecision initial = decision(c, actor, command, null);
                long policyVersion = initial.policyVersion();
                boolean receiptOnly = initial.receiptOnly() && command instanceof DeactivateOrg;
                if (!initial.allowed() && !receiptOnly) throw new Rejected(actor, ACCESS_DENIED, policyVersion);
                var scope = new ReceiptKey(actor.tenant(), actor.account(), actor.appointment(), key);
                final Receipt old;
                try {
                    old = store.readReceipt(c, scope);
                } catch (InvalidReceipt corrupt) {
                    if (receiptOnly) throw new Rejected(actor, ACCESS_DENIED, policyVersion);
                    throw corrupt;
                }
                if (old != null) {
                    if (old.action() != command.action() || !MessageDigest.isEqual(old.digest(), fingerprint)
                            || (command.target() != null && !command.target().equals(old.effect().resource()))) {
                        throw new Rejected(actor, receiptOnly ? ACCESS_DENIED : IDEMPOTENCY_CONFLICT, policyVersion);
                    }
                    if (old.effect().version() != (command.version() == null ? 0 : command.version() + 1)) {
                        if (receiptOnly) throw new Rejected(actor, ACCESS_DENIED, policyVersion);
                        throw new SQLException("Invalid organization receipt result");
                    }
                    // Recheck the persisted effect and its independent read authorization; never reapply it.
                    var replay = decision(c, actor, command, old.effect().resource());
                    if (!replay.allowed()) throw new Rejected(actor, ACCESS_DENIED, replay.policyVersion());
                    return old.effect();
                }
                // Eligibility to verify a prior deactivation is never eligibility to prepare a new write.
                if (receiptOnly) throw new Rejected(actor, ACCESS_DENIED, policyVersion);
                final Effect effect;
                try {
                    // Prepare must be read-only; only this phase can reject a state/validation precondition.
                    Mutation plan = store.prepare(c, actor, command);
                    if (plan == null) throw new SQLException("Missing organization mutation plan");
                    effect = apply(c, command, plan);
                } catch (Precondition rejected) {
                    throw new Rejected(actor, rejected.code, policyVersion);
                }
                store.saveReceipt(c, scope, new Receipt(command.action(), fingerprint, effect));
                try {
                    audit.success(c, actor, command.action(), effect, policyVersion, ids);
                } catch (SQLException | RuntimeException unavailable) {
                    throw new Failure(AUDIT_UNAVAILABLE);
                }
                return effect;
            });
        } catch (Rejected denied) {
            // TenantTransactions has rolled back the attempted command. Denied audit carries no target or payload.
            try {
                transactions.run(tenant, c -> {
                    audit.denial(c, denied.actor, command.action(), denied.code, denied.policyVersion, ids);
                    return null;
                });
            } catch (SQLException | RuntimeException unavailable) {
                throw new Failure(AUDIT_UNAVAILABLE);
            }
            throw new Failure(denied.code);
        } catch (SQLException unavailable) {
            throw new Failure(DEPENDENCY_UNAVAILABLE);
        }
    }

    private AuthorityDecision decision(Connection c, Actor actor, Command command, UUID replayResource) throws SQLException {
        AuthorityDecision decision = authority.decide(c, actor, command, replayResource);
        if (decision == null) throw new SQLException("Missing verified organization policy decision");
        return decision;
    }

    private static Effect apply(Connection c, Command command, Mutation plan) throws SQLException {
        Effect effect = plan.apply(c);
        if (effect == null || (command.target() != null && !command.target().equals(effect.resource()))
                || effect.version() != (command.version() == null ? 0 : command.version() + 1)) {
            throw new SQLException("Unexpected mutation result");
        }
        return effect;
    }

    /** Canonical typed encoding of all accepted fields, scoped to this API version and action. */
    private static byte[] fingerprint(Command command) {
        try (var bytes = new ByteArrayOutputStream(); var out = new DataOutputStream(bytes)) {
            field(out, "oa.org.write.v1"); field(out, command.action().code());
            field(out, command.target()); field(out, command.version());
            switch (command) {
                case CreateOrg m -> { field(out, m.kind()); field(out, m.company()); field(out, m.parent()); field(out, m.code()); field(out, m.name()); }
                case UpdateOrg m -> { field(out, m.kind()); field(out, m.parent()); field(out, m.code()); field(out, m.name()); }
                case DeactivateOrg m -> field(out, m.kind());
                case CreatePerson m -> { field(out, m.number()); field(out, m.name()); }
                case UpdateAccount m -> field(out, m.state());
                case CreateAppointment m -> {
                    var r = m.request(); field(out, r.personId()); field(out, r.companyId()); field(out, r.departmentId());
                    field(out, r.positionId()); field(out, r.primary()); field(out, r.validFrom()); field(out, r.validTo());
                }
                case EndAppointment m -> field(out, m.endAt());
            }
            return MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray());
        } catch (IOException | NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("Cannot encode organization command", impossible);
        }
    }

    private static void field(DataOutputStream out, Object value) throws IOException {
        if (value == null) { out.writeInt(-1); return; }
        // Reject unpaired surrogates before UTF-8 encoding so different inputs never alias.
        String text = value.toString();
        if (text.length() > 512 || text.codePoints().anyMatch(cp -> cp >= 0xd800 && cp <= 0xdfff)) {
            throw new Failure(INVALID_REQUEST);
        }
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        out.writeInt(utf8.length); out.write(utf8);
    }

    private static void identify(UUID id, Long version) {
        if (id == null || version == null || version < 0 || version > MAX_VERSION) throw new Failure(INVALID_REQUEST);
        if (version == MAX_VERSION) throw new Failure(VERSION_CONFLICT);
    }

    public enum Action {
        ORG_CREATE("org.create"), ORG_UPDATE("org.update"), ORG_DEACTIVATE("org.deactivate"),
        PERSON_CREATE("person.create"), ACCOUNT_UPDATE("account.update"),
        APPOINTMENT_CREATE("appointment.create"), APPOINTMENT_END("appointment.end");
        private final String code;
        Action(String code) { this.code = code; }
        public String code() { return code; }
    }

    public sealed interface Command permits CreateOrg, UpdateOrg, DeactivateOrg, CreatePerson, UpdateAccount,
            CreateAppointment, EndAppointment {
        Action action();
        default UUID target() { return null; }
        default Long version() { return null; }
    }
    public record CreateOrg(OrganizationTree.Kind kind, UUID company, UUID parent, String code, String name) implements Command {
        public CreateOrg { if (kind == null || (kind == OrganizationTree.Kind.COMPANY) != (company == null)) throw new Failure(INVALID_REQUEST); }
        public Action action() { return Action.ORG_CREATE; }
    }
    public record UpdateOrg(UUID target, Long version, OrganizationTree.Kind kind, UUID parent, String code, String name) implements Command {
        public UpdateOrg { identify(target, version); if (kind == null) throw new Failure(INVALID_REQUEST); }
        public Action action() { return Action.ORG_UPDATE; }
    }
    public record DeactivateOrg(UUID target, Long version, OrganizationTree.Kind kind) implements Command {
        public DeactivateOrg { identify(target, version); if (kind == null) throw new Failure(INVALID_REQUEST); }
        public Action action() { return Action.ORG_DEACTIVATE; }
    }
    public record CreatePerson(String number, String name) implements Command {
        public Action action() { return Action.PERSON_CREATE; }
    }
    public record UpdateAccount(UUID target, Long version, AccountLifecycle.State state) implements Command {
        public UpdateAccount { identify(target, version); if (state == null) throw new Failure(INVALID_REQUEST); }
        public Action action() { return Action.ACCOUNT_UPDATE; }
    }
    public record CreateAppointment(AppointmentLifecycle.CreateRequest request) implements Command {
        public CreateAppointment { if (request == null) throw new Failure(INVALID_REQUEST); }
        public Action action() { return Action.APPOINTMENT_CREATE; }
    }
    public record EndAppointment(UUID target, Long version, Instant endAt) implements Command {
        public EndAppointment { identify(target, version); if (endAt == null) throw new Failure(INVALID_REQUEST); }
        public Action action() { return Action.APPOINTMENT_END; }
    }

    /** Server-derived IDs only. sessionId is the internal PM-01 session key, never a request field. */
    public record Actor(UUID tenant, UUID account, UUID person, UUID appointment, long accountEpoch, long tenantEpoch, UUID sessionId) {
        public Actor {
            Objects.requireNonNull(tenant); Objects.requireNonNull(account); Objects.requireNonNull(person);
            Objects.requireNonNull(appointment); Objects.requireNonNull(sessionId);
            if (accountEpoch < 0 || tenantEpoch < 0) throw new IllegalArgumentException("Invalid verified context");
        }
    }
    public record Effect(UUID resource, long version) {
        public Effect { Objects.requireNonNull(resource); if (version < 0 || version > MAX_VERSION) throw new IllegalArgumentException(); }
    }
    public record ReceiptKey(UUID tenant, UUID account, UUID appointment, String key) {}
    public record Receipt(Action action, byte[] digest, Effect effect) {
        public Receipt {
            Objects.requireNonNull(action); Objects.requireNonNull(effect);
            if (digest == null || digest.length != 32) throw new IllegalArgumentException("Invalid receipt digest");
            digest = digest.clone();
        }
        @Override public byte[] digest() { return digest.clone(); }
    }

    /** Metadata for the exact locked decision. Receipt-only permits checking a previous deactivation,
     * not writing or returning an effect. A separate effect decision must allow that response. */
    public record AuthorityDecision(boolean allowed, long policyVersion, boolean receiptOnly) {
        public AuthorityDecision(boolean allowed, long policyVersion) { this(allowed, policyVersion, false); }
        public AuthorityDecision {
            if (policyVersion < 0 || (receiptOnly && allowed)) throw new IllegalArgumentException("Invalid authority decision");
        }
    }
    @FunctionalInterface public interface SessionCheck {
        /** Hold the shared PM-01 session lock to transaction end. Receipt/policy checks follow this gate. */
        boolean current(Connection c, Actor actor) throws SQLException;
    }
    @FunctionalInterface public interface Authority {
        /** Recheck current human identity/epochs and each exact action over trusted targets (including destination).
         * For replay also verify current permission to see the effect. If decision evidence is incomplete,
         * fail closed with SQLException rather than substituting an epoch or inventing a version.
         */
        AuthorityDecision decide(Connection c, Actor actor, Command command, UUID replayResource) throws SQLException;
    }
    public interface AuthenticatedActors {
        /** Only the configured verifier/issuer mapping may supply the tenant; no database connection is borrowed here. */
        UUID tenantFor(AuthenticatedSession session);
        /** Resolve exact issuer, subject, session, selected appointment and both epochs after the tenant fence. */
        Actor current(Connection c, UUID tenant, AuthenticatedSession session) throws SQLException;
    }
    @FunctionalInterface private interface ActorResolver { Actor current(Connection c) throws SQLException; }
    public interface Store {
        /** Serialize with authorization changes and organization writes; no commits, external calls or context switches. */
        void lock(Connection c, UUID tenant) throws SQLException;
        Receipt readReceipt(Connection c, ReceiptKey key) throws SQLException;
        /** Load complete authoritative facts, invoke domain validation, and plan one compare-and-set write. No writes here. */
        Mutation prepare(Connection c, Actor actor, Command command) throws SQLException, Precondition;
        void saveReceipt(Connection c, ReceiptKey key, Receipt receipt) throws SQLException;
    }
    @FunctionalInterface public interface Mutation {
        /** Exactly one planned business effect, including required epoch updates; zero or mismatched rows must fail. */
        Effect apply(Connection c) throws SQLException;
    }
    public interface Audit {
        void success(Connection c, Actor actor, Action action, Effect effect, long policyVersion, RequestIds ids) throws SQLException;
        void denial(Connection c, Actor actor, Action action, ErrorCode code, long policyVersion, RequestIds ids) throws SQLException;
    }
    static final class InvalidReceipt extends SQLException {
        InvalidReceipt() { super("Invalid organization receipt"); }
    }
    public static final class Precondition extends Exception {
        private final ErrorCode code;
        public Precondition(ErrorCode code) { this.code = Objects.requireNonNull(code); }
    }
    private static final class Rejected extends RuntimeException {
        private final Actor actor;
        private final ErrorCode code;
        private final long policyVersion;
        private Rejected(Actor actor, ErrorCode code, long policyVersion) {
            this.actor = actor; this.code = code; this.policyVersion = policyVersion;
        }
    }
}
