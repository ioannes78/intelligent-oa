package internal.intelligentoa.organization;

import static internal.intelligentoa.organization.OrganizationReplayVisibility.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.Level;
import internal.intelligentoa.organization.OrganizationAuthorityAdapter.Evaluation;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Action;
import internal.intelligentoa.organization.OrganizationCommandAuthority.Epochs;
import internal.intelligentoa.organization.OrganizationCommandAuthority.NoDestination;
import internal.intelligentoa.organization.OrganizationCommandAuthority.VerifiedActor;
import internal.intelligentoa.organization.OrganizationCommands.Actor;
import internal.intelligentoa.organization.OrganizationCommands.CreatePerson;
import internal.intelligentoa.organization.OrganizationCommands.UpdateAccount;
import internal.intelligentoa.organization.OrganizationCommands.UpdateOrg;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class OrganizationReplayVisibilityTest {
    private static final UUID TENANT = id(1), ACCOUNT = id(2), PERSON = id(3), APPT = id(4), SESSION = id(5),
            COMPANY = id(6), DEPT = id(7), EFFECT = id(8), SCOPE = id(9);
    private static final Actor ACTOR = new Actor(TENANT, ACCOUNT, PERSON, APPT, 8, 9, SESSION);
    private static final VerifiedActor VERIFIED = new VerifiedActor(TENANT, ACCOUNT, PERSON, APPT, COMPANY, DEPT, new Epochs(9, 8, 7, 6, 5));
    private static final Instant AT = Instant.parse("2026-12-01T10:00:00Z"), UNTIL = AT.plusSeconds(30);
    private static final UpdateOrg UPDATE = new UpdateOrg(EFFECT, 6L, OrganizationTree.Kind.DEPARTMENT, null, "SYN", "Synthetic");
    private static final Evaluation EVAL = evaluation(Action.ORG_UPDATE, EFFECT);
    private static final Target EXPECTED = new Target(VERIFIED, SESSION, "org.update", Kind.DEPARTMENT, EFFECT, 7, 82);
    private static final List<FieldRead> FIELDS = List.of(field(Field.RESOURCE_ID, Level.L1, Decision.ALLOW),
            field(Field.ROW_VERSION, Level.L2, Decision.ALLOW));
    private static final Connection DB = db(false);

    @Test void readProofUsesExactSessionEffectKindAndHistoricReceiptRevision() throws SQLException {
        var gate = new OrganizationReplayVisibility((c,t,at) -> {
            assertSame(DB, c); assertEquals(AT, at); assertEquals(EXPECTED, t);
            return proof(t, "org.read", true, Decision.ALLOW, FIELDS, UNTIL);
        });
        assertTrue(gate.allowed(DB, ACTOR, UPDATE, EFFECT, EVAL));
    }

    @Test void receiptCannotStandInForIndependentReadOrCrossObjectFacts() throws SQLException {
        for (var grant : new ReadEvidence[]{null,
                proof(new Target(VERIFIED, SESSION, "org.update", Kind.COMPANY, EFFECT, 7, 82), "org.read", true, Decision.ALLOW, FIELDS, UNTIL),
                proof(new Target(VERIFIED, SESSION, "org.update", Kind.DEPARTMENT, EFFECT, 8, 82), "org.read", true, Decision.ALLOW, FIELDS, UNTIL),
                proof(new Target(VERIFIED, id(90), "org.update", Kind.DEPARTMENT, EFFECT, 7, 82), "org.read", true, Decision.ALLOW, FIELDS, UNTIL),
                proof(new Target(VERIFIED, SESSION, "org.update", Kind.DEPARTMENT, id(90), 7, 82), "org.read", true, Decision.ALLOW, FIELDS, UNTIL),
                proof(EXPECTED, "org.update", true, Decision.ALLOW, FIELDS, UNTIL),
                proof(EXPECTED, "org.read", false, Decision.ALLOW, FIELDS, UNTIL),
                proof(EXPECTED, "org.read", true, Decision.DENY, FIELDS, UNTIL),
                proof(EXPECTED, "org.read", true, Decision.ALLOW, FIELDS, AT),
                new ReadEvidence(EXPECTED, "org.read", 13, id(11), id(12), null, id(14), true, Decision.ALLOW, FIELDS, AT, UNTIL)}) {
            assertFalse(new OrganizationReplayVisibility((c,t,at) -> grant).allowed(DB, ACTOR, UPDATE, EFFECT, EVAL));
        }
    }

    @Test void bothUnmaskedFieldsNeedIndependentAllowAndClassification() throws SQLException {
        for (var fields : List.of(List.of(FIELDS.getFirst()), List.of(FIELDS.getFirst(), FIELDS.getFirst()),
                List.of(FIELDS.getFirst(), field(Field.ROW_VERSION, Level.L2, Decision.DENY)),
                List.of(FIELDS.getFirst(), field(Field.ROW_VERSION, null, Decision.ALLOW)),
                List.of(FIELDS.getFirst(), field(Field.ROW_VERSION, Level.L2, Decision.INCOMPLETE)))) {
            var gate = new OrganizationReplayVisibility((c,t,at) -> proof(t, "org.read", true, Decision.ALLOW, fields, UNTIL));
            assertFalse(gate.allowed(DB, ACTOR, UPDATE, EFFECT, EVAL));
        }
        var mutable = new ArrayList<>(FIELDS);
        var grant = proof(EXPECTED, "org.read", true, Decision.ALLOW, mutable, UNTIL);
        mutable.clear(); assertEquals(FIELDS, grant.fields());
    }

    @Test void unverifiedActorWrongResultOrUnsupportedReadDoNotEnterSource() throws SQLException {
        var gate = new OrganizationReplayVisibility((c,t,at) -> fail("must not request read evidence"));
        assertFalse(gate.allowed(DB, ACTOR, UPDATE, id(99), EVAL));
        var stale = new Actor(TENANT, ACCOUNT, PERSON, APPT, 8, 10, SESSION);
        assertFalse(gate.allowed(DB, stale, UPDATE, EFFECT, EVAL));
        assertFalse(gate.allowed(DB, ACTOR, new UpdateAccount(EFFECT, 0L, AccountLifecycle.State.DISABLED), EFFECT,
                evaluation(Action.ACCOUNT_UPDATE, EFFECT)));
        assertThrows(SQLException.class, () -> gate.allowed(db(true), ACTOR, UPDATE, EFFECT, EVAL));
    }

    @Test void personIntakeRequiresActualSeparateReadScopeEvenForGeneratedId() throws SQLException {
        var create = new CreatePerson("SYN", "Synthetic Person");
        var eval = evaluation(Action.PERSON_CREATE, SCOPE);
        var gate = new OrganizationReplayVisibility((c,t,at) -> {
            assertEquals(new Target(VERIFIED, SESSION, "person.create", Kind.PERSON, EFFECT, 0, 82), t);
            return proof(t, "person.read", true, Decision.ALLOW, FIELDS, UNTIL);
        });
        assertFalse(gate.allowed(DB, ACTOR, create, SCOPE, eval));
        assertTrue(gate.allowed(DB, ACTOR, create, EFFECT, eval));
    }

    private static ReadEvidence proof(Target t, String action, boolean complete, Decision row, List<FieldRead> fields, Instant until) {
        return new ReadEvidence(t, action, 13, id(11), id(12), id(13), id(14), complete, row, fields, AT, until);
    }
    private static FieldRead field(Field f, Level level, Decision decision) { return new FieldRead(f, level, decision); }
    private static Evaluation evaluation(Action action, UUID primary) {
        var target = new OrganizationCommandAuthority.Target(TENANT, primary, "synthetic", COMPANY, DEPT, null,
                Level.L2, true, false, Set.of());
        return new Evaluation(VERIFIED, new OrganizationCommandAuthority.Command(action, "synthetic", target,
                NoDestination.INSTANCE), null, AT, 82);
    }
    private static UUID id(long n) { return new UUID(0, n); }
    private static Connection db(boolean auto) {
        return Connection.class.cast(Proxy.newProxyInstance(Connection.class.getClassLoader(), new Class<?>[]{Connection.class},
                (p,m,a) -> switch (m.getName()) {
                    case "getAutoCommit" -> auto;
                    case "getTransactionIsolation" -> Connection.TRANSACTION_READ_COMMITTED;
                    default -> fail(m.getName());
                }));
    }
}
