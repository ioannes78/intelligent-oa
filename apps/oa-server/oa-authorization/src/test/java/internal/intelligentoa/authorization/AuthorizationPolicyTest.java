package internal.intelligentoa.authorization;

import static internal.intelligentoa.authorization.AuthorizationPolicy.Decision.*;
import static internal.intelligentoa.authorization.AuthorizationPolicy.Operation.*;
import static internal.intelligentoa.authorization.AuthorizationPolicy.Scope.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.authorization.AuthorizationPolicy.*;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AuthorizationPolicyTest {
    private static final UUID TENANT = id(1), OTHER = id(2), COMPANY_A = id(3), COMPANY_B = id(4),
            DEPT = id(5), PERSON = id(6), APPOINTMENT = id(7), OBJECT = id(8), SERVICE = id(9);
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");
    private static final Window VALID = new Window(NOW.minusSeconds(10), NOW.plusSeconds(10));
    private static final Context HUMAN = new Context(TENANT, APPOINTMENT, SubjectKind.HUMAN, PERSON, COMPANY_A, DEPT, true);
    private static final Set<String> NAME = Set.of("name");
    private static final String PURPOSE = "SYN_TEST";

    @Test
    void tenantAndFreshnessChecksPrecedeAllGrants() {
        Rule allowed = rule(HUMAN, false, "object.read", READ, COMPANY_A, NAME, COMPANY, null);
        assertEquals(TENANT_MISMATCH, decide(HUMAN, request(OTHER, COMPANY_A, "object.read", READ, NAME), List.of(allowed)));
        Context stale = new Context(TENANT, APPOINTMENT, SubjectKind.HUMAN, PERSON, COMPANY_A, DEPT, false);
        assertEquals(STALE, decide(stale, request(TENANT, COMPANY_A, "object.read", READ, NAME), List.of(allowed)));
    }

    @Test
    void matchingGrantDoesNotOverrideExplicitDenyOrAllowRangeStitching() {
        Request read = request(TENANT, COMPANY_A, "object.read", READ, NAME);
        Rule allow = rule(HUMAN, false, "object.read", READ, COMPANY_A, NAME, COMPANY, null);
        Rule deny = rule(HUMAN, true, "object.read", READ, COMPANY_A, NAME, EXACT_RESOURCE, OBJECT);
        assertEquals(NO_COMPLETE_GRANT, decide(HUMAN, read, List.of()));
        assertEquals(ALLOW, decide(HUMAN, read, List.of(allow)));
        assertEquals(EXPLICIT_DENY, decide(HUMAN, read, List.of(allow, deny)));
        assertEquals(NO_COMPLETE_GRANT, decide(HUMAN, read, List.of(
                rule(HUMAN, false, "object.read", READ, COMPANY_B, NAME, COMPANY, null),
                rule(HUMAN, false, "object.write", WRITE, COMPANY_A, NAME, COMPANY, null))));
        assertEquals(NO_COMPLETE_GRANT, decide(HUMAN,
                request(TENANT, COMPANY_A, "object.read", READ, Set.of("name", "amount")), List.of(allow)));
        assertEquals(NO_COMPLETE_GRANT, decide(HUMAN,
                request(TENANT, COMPANY_A, "object.export", EXPORT, NAME), List.of(allow)));
    }

    @Test
    void crossCompanyShareRequiresCompleteRecipientAndExpiresExclusively() {
        Request read = request(TENANT, COMPANY_B, "object.read", READ, NAME);
        Rule grant = rule(HUMAN, false, "object.read", READ, COMPANY_B, NAME, EXACT_RESOURCE, OBJECT);
        Share share = new Share(TENANT, COMPANY_B, COMPANY_A, APPOINTMENT, OBJECT, "SYN_OBJECT", "object.read",
                READ, PURPOSE, NAME, new Window(NOW, NOW.plusSeconds(1)), true);
        assertEquals(SHARE_REQUIRED, decide(HUMAN, read, List.of(grant)));
        assertEquals(ALLOW, AuthorizationPolicy.evaluate(HUMAN, read, List.of(grant), List.of(), List.of(share), NOW));
        assertEquals(SHARE_REQUIRED, AuthorizationPolicy.evaluate(HUMAN, read, List.of(grant), List.of(), List.of(share), NOW.plusSeconds(1)));
        assertEquals(NO_COMPLETE_GRANT, AuthorizationPolicy.evaluate(HUMAN, read, List.of(), List.of(), List.of(share), NOW));
        Share revoked = new Share(TENANT, COMPANY_B, COMPANY_A, APPOINTMENT, OBJECT, "SYN_OBJECT", "object.read",
                READ, PURPOSE, NAME, VALID, false);
        assertEquals(SHARE_REQUIRED, AuthorizationPolicy.evaluate(HUMAN, read, List.of(grant), List.of(), List.of(revoked), NOW));
    }

    @Test
    void enforcesAttachmentClassificationEgressAndServiceLimits() {
        Context service = new Context(TENANT, SERVICE, SubjectKind.SERVICE, null, COMPANY_A, null, true);
        Rule permission = rule(service, false, "evidence.read", READ, COMPANY_A, NAME, COMPANY, null);
        Rule execution = rule(service, false, "evidence.read", READ, COMPANY_A, NAME, EXACT_RESOURCE, OBJECT);
        Request evidence = request(TENANT, COMPANY_A, "evidence.read", READ, NAME);
        assertEquals(SERVICE_RESTRICTED, decide(service, evidence, List.of(permission)));
        assertEquals(ALLOW, AuthorizationPolicy.evaluate(service, evidence, List.of(permission), List.of(execution), List.of(), NOW));
        assertEquals(SERVICE_RESTRICTED, decide(service, request(TENANT, COMPANY_A, "payment.execute", FORMAL, NAME), List.of()));
        assertEquals(FORMAL_NOT_IMPLEMENTED, decide(HUMAN, request(TENANT, COMPANY_A, "payment.execute", FORMAL, NAME), List.of()));
        Resource restricted = new Resource(TENANT, OBJECT, "SYN_OBJECT", COMPANY_A, DEPT, PERSON, Level.L4, true, false, false, false);
        assertEquals(NO_COMPLETE_GRANT, decide(service, new Request(restricted, "evidence.read", READ, PURPOSE, NAME, false), List.of(permission)));
        assertEquals(EGRESS_DENIED, decide(service, new Request(restricted, "evidence.read", READ, PURPOSE, NAME, true), List.of(permission)));
        Resource attachment = new Resource(TENANT, OBJECT, "SYN_OBJECT", COMPANY_A, DEPT, PERSON, Level.L2, true, false, true, false);
        assertThrows(IllegalArgumentException.class, () -> new Request(attachment, "object.read", READ, PURPOSE, NAME, false));
    }

    private static Decision decide(Context context, Request request, List<Rule> rules) {
        return AuthorizationPolicy.evaluate(context, request, rules, List.of(), List.of(), NOW);
    }

    private static Request request(UUID tenant, UUID company, String action, Operation operation, Set<String> fields) {
        Resource resource = new Resource(tenant, OBJECT, "SYN_OBJECT", company, DEPT, PERSON, Level.L2, true, false, false, false);
        return new Request(resource, action, operation, PURPOSE, fields, false);
    }

    private static Rule rule(Context context, boolean deny, String action, Operation operation, UUID company,
                             Set<String> fields, Scope scope, UUID scopeId) {
        return new Rule(TENANT, context.kind(), context.principalId(), deny, action, operation, "SYN_OBJECT", scope,
                scopeId, company, Level.L2, PURPOSE, fields, VALID, true);
    }

    private static UUID id(long value) { return new UUID(0L, value); }
}
