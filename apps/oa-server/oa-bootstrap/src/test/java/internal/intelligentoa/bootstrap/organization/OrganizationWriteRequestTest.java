package internal.intelligentoa.bootstrap.organization;

import static internal.intelligentoa.common.ApiProtocol.ErrorCode.*;
import static internal.intelligentoa.organization.OrganizationCommands.Action.*;
import static org.junit.jupiter.api.Assertions.*;

import internal.intelligentoa.common.ApiProtocol.ErrorCode;
import internal.intelligentoa.common.ApiProtocol.Failure;
import internal.intelligentoa.organization.AccountLifecycle;
import internal.intelligentoa.organization.OrganizationCommands.*;
import internal.intelligentoa.organization.OrganizationTree;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

final class OrganizationWriteRequestTest {
    private static final String ID = "11111111-2222-4333-8444-555555555555";
    private static final String PARENT = "11111111-2222-4333-8444-555555555556";
    private static final String ZERO = "00000000-0000-0000-0000-000000000000";
    private static final String PERSON = "{\"personNo\":\"SYN-001\",\"name\":\"合成人员\"}";
    private static final String DISABLE = "{\"accountState\":\"DISABLED\"}";
    private static final String START = "2026-01-04T09:01:02.123456+08:00";
    private static final String END = "2026-01-04T01:02:00Z";

    @Test void mapsAllSevenActionsToTypedCommandsAndSafeEnvelopeInputs() {
        var org = (CreateOrg) parse(ORG_CREATE, null, "{\"kind\":\"DEPARTMENT\",\"companyId\":\""+ID+
                "\",\"parentId\":\""+PARENT+"\",\"code\":\"SYN\",\"name\":\"合成部门\"}").command();
        assertEquals(UUID.fromString(ID), org.company());
        assertEquals(UUID.fromString(PARENT), org.parent());
        var update = (UpdateOrg) parse(ORG_UPDATE, ID, "{\"kind\":\"COMPANY\",\"parentId\":null,\"code\":\"SYN\",\"name\":\"合成公司\",\"expectedRowVersion\":2}").command();
        assertEquals(UUID.fromString(ID), update.target());
        assertEquals(2L, update.version());
        assertNull(update.parent());
        var stop = (DeactivateOrg) parse(ORG_DEACTIVATE, ID, "{\"kind\":\"COMPANY\",\"expectedRowVersion\":0}").command();
        assertEquals(OrganizationTree.Kind.COMPANY, stop.kind());
        var person = parse(PERSON_CREATE, null, PERSON);
        assertEquals(new CreatePerson("SYN-001", "合成人员"), person.command());
        assertEquals("command-01", person.key());
        assertEquals("test-request", person.ids().requestId());
        assertNotEquals("untrusted-trace", person.ids().traceId());
        assertFalse(person.toString().contains("SYN-001"));
        var account = (UpdateAccount) parse(ACCOUNT_UPDATE, ID, "{\"accountState\":\"DISABLED\",\"expectedRowVersion\":3}").command();
        assertEquals(AccountLifecycle.State.DISABLED, account.state());
        var create = (CreateAppointment) parse(APPOINTMENT_CREATE, null, appointment(START, "\""+END+"\"", "true")).command();
        assertEquals(Instant.parse("2026-01-04T01:01:02.123456Z"), create.request().validFrom());
        var end = (EndAppointment) parse(APPOINTMENT_END, ID, "{\"endAt\":\""+END+"\",\"expectedRowVersion\":5}").command();
        assertEquals(Instant.parse(END), end.endAt());
    }

    @Test void versionIsStrictAndMayUseAnExactStrongHeaderWithoutBodyVersion() {
        var good = request(DISABLE); good.addHeader("If-Match", "\"7\"");
        assertEquals(7L, OrganizationWriteRequest.parse(ACCOUNT_UPDATE, ID, good).command().version());
        var both = request("{\"accountState\":\"DISABLED\",\"expectedRowVersion\":7}"); both.addHeader("If-Match", "\"7\"");
        assertEquals(7L, OrganizationWriteRequest.parse(ACCOUNT_UPDATE, ID, both).command().version());
        var mismatch = request("{\"accountState\":\"DISABLED\",\"expectedRowVersion\":6}"); mismatch.addHeader("If-Match", "\"7\"");
        denied(INVALID_REQUEST, ACCOUNT_UPDATE, ID, mismatch);
        denied(INVALID_REQUEST, ACCOUNT_UPDATE, ID, request(DISABLE));
        for (String bad : List.of("-1", "2.1", "\"2\"", "null", "9007199254740992", "9223372036854775808")) {
            denied(INVALID_REQUEST, ACCOUNT_UPDATE, ID, request("{\"accountState\":\"ACTIVE\",\"expectedRowVersion\":"+bad+"}"));
        }
        denied(VERSION_CONFLICT, ACCOUNT_UPDATE, ID, request("{\"accountState\":\"ACTIVE\",\"expectedRowVersion\":9007199254740991}"));
        for (var tag : List.of("*", "W/\"7\"", "\"7\", \"8\"", "\"07\"")) {
            var r = request(DISABLE); r.addHeader("If-Match", tag);
            denied(INVALID_REQUEST, ACCOUNT_UPDATE, ID, r);
        }
        var create = request(PERSON); create.addHeader("If-Match", "\"0\"");
        denied(INVALID_REQUEST, PERSON_CREATE, null, create);
    }

    @Test void refusesExtraAuthorityFieldsAndClientClaimsOfHandoff() {
        for (var field : List.of("tenantId", "actorId", "sessionId", "id", "roles", "approvalRef", "completedHandoff", "appointmentId", "expectedRowVersion")) {
            denied(INVALID_REQUEST, PERSON_CREATE, null, request(PERSON.substring(0, PERSON.length()-1)+",\""+field+"\":true}"));
        }
        denied(INVALID_REQUEST, APPOINTMENT_END, ID, request("{\"endAt\":\""+END+"\",\"expectedRowVersion\":5,\"handoffRef\":\""+ID+"\"}"));
        denied(INVALID_REQUEST, ACCOUNT_UPDATE, ID, request("{\"accountState\":\"ACTIVE\",\"expectedRowVersion\":1,\"issuer\":\"synthetic\"}"));
        denied(INVALID_REQUEST, ORG_UPDATE, ID, request("{\"kind\":\"COMPANY\",\"code\":\"SYN\",\"name\":\"Synthetic\",\"expectedRowVersion\":1}"));
    }

    @Test void lookupIdsAndPerKindShapesDoNotProvideAuthority() {
        for (var id : List.of(ZERO, "1-2-3-4-5", " "+ID, "/"+ID)) {
            denied(INVALID_REQUEST, ACCOUNT_UPDATE, id, request("{\"accountState\":\"ACTIVE\",\"expectedRowVersion\":1}"));
        }
        for (var company : List.of("", ",\"companyId\":null", ",\"companyId\":\""+ZERO+"\"")) {
            denied(INVALID_REQUEST, ORG_CREATE, null, request("{\"kind\":\"DEPARTMENT\",\"code\":\"SYN\",\"name\":\"Synthetic\""+company+"}"));
        }
        denied(INVALID_REQUEST, ORG_CREATE, null, request("{\"kind\":\"COMPANY\",\"code\":\"SYN\",\"name\":\"Synthetic\",\"companyId\":null}"));
        denied(INVALID_REQUEST, PERSON_CREATE, ID, request(PERSON));
        denied(INVALID_REQUEST, ACCOUNT_UPDATE, null, request(DISABLE));
    }

    @Test void timestampsHaveExplicitOffsetsMicrosecondPrecisionAndHalfOpenIntervals() {
        for (var start : List.of("2026-01-04T09:01:02", "2026-02-30T10:11:12Z", "2026-01-04T09:01:02.1234567Z",
                "2026-01-04T09:01:02-00:00", "2026-01-04T09:01:02+18:01", "2026-01-04t09:01:02z",
                "2026-01-04T09:01:60Z", "0000-01-01T09:01:02Z")) {
            denied(INVALID_REQUEST, APPOINTMENT_CREATE, null, request(appointment(start, "null", "true")));
        }
        denied(INVALID_REQUEST, APPOINTMENT_CREATE, null, request(appointment(START, "null", "\"true\"")));
        denied(VALIDATION_FAILED, APPOINTMENT_CREATE, null, request(appointment(START, "\""+START+"\"", "true")));
        denied(VALIDATION_FAILED, APPOINTMENT_CREATE, null, request(appointment(START, "\"2026-01-04T01:01:00Z\"", "false")));
        var open = (CreateAppointment) parse(APPOINTMENT_CREATE, null, appointment(START, "null", "false")).command();
        assertFalse(open.request().primary()); assertNull(open.request().validTo());
    }

    @Test void invalidBodyShapesDoNotCoerceOrEchoPayloads() {
        for (var json : List.of("[]", "null", "{}", "", PERSON+" {}", "{\"personNo\":\"SYN\",\"name\":\"A\",\"name\":\"B\"}",
                "{\"personNo\":2,\"name\":\"A\"}", "{\"personNo\":\"SYN\",\"name\":\"  \"}",
                "{\"personNo\":\"SYN\",\"name\":\"a\\u0000b\"}", "{\"personNo\":\"SYN\",\"name\":\"\\uD800\"}",
                "{\"personNo\":\"SYN\",\"name\":\""+"界".repeat(101)+"\"}")) {
            denied(INVALID_REQUEST, PERSON_CREATE, null, request(json));
        }
        var r = request(PERSON); r.setContent(new byte[]{(byte) 0xc0, (byte) 0x80});
        denied(INVALID_REQUEST, PERSON_CREATE, null, r);
        var utf16 = request(PERSON); utf16.setContent(PERSON.getBytes(StandardCharsets.UTF_16));
        denied(INVALID_REQUEST, PERSON_CREATE, null, utf16);
    }

    @Test void strictTransportLimitsRejectDuplicatesUnsupportedMediaAndAmbiguousLength() {
        for (String header : List.of("Authorization", "X-Request-Id", "Idempotency-Key", "If-Match", "Content-Length", "Transfer-Encoding")) {
            var r = request(PERSON); r.addHeader(header, "value"); r.addHeader(header, "other");
            denied(INVALID_REQUEST, PERSON_CREATE, null, r);
        }
        // MockHttpServletRequest.addHeader replaces Content-Type rather than modeling multiple values.
        var duplicateType = setup(new MockHttpServletRequest() {
            @Override public Enumeration<String> getHeaders(String name) {
                return "Content-Type".equalsIgnoreCase(name) ? Collections.enumeration(List.of("application/json", "text/plain"))
                        : super.getHeaders(name);
            }
        }, PERSON);
        denied(INVALID_REQUEST, PERSON_CREATE, null, duplicateType);
        var missing = request(PERSON); missing.removeHeader("Idempotency-Key");
        denied(INVALID_REQUEST, PERSON_CREATE, null, missing);
        var query = request(PERSON); query.setQueryString("");
        denied(INVALID_REQUEST, PERSON_CREATE, null, query);
        var encoded = request(PERSON); encoded.addHeader("Content-Encoding", "gzip");
        denied(INVALID_REQUEST, PERSON_CREATE, null, encoded);
        var media = request(PERSON); media.setContentType("application/json; charset=ISO-8859-1");
        denied(INVALID_REQUEST, PERSON_CREATE, null, media);
        var framing = request(PERSON); framing.addHeader("Content-Length", "1"); framing.addHeader("Transfer-Encoding", "chunked");
        denied(INVALID_REQUEST, PERSON_CREATE, null, framing);
        var bytes = PERSON.getBytes(StandardCharsets.UTF_8).length;
        parse(PERSON_CREATE, null, PERSON+" ".repeat(4096-bytes));
        denied(INVALID_REQUEST, PERSON_CREATE, null, request(PERSON+" ".repeat(4097-bytes)));
    }

    private static OrganizationWriteRequest.Parsed parse(Action action, String id, String json) {
        return OrganizationWriteRequest.parse(action, id, request(json));
    }
    private static String appointment(String from, String to, String primary) {
        return "{\"personId\":\""+ID+"\",\"companyId\":\""+ID+"\",\"departmentId\":\""+ID+"\",\"positionId\":\""+ID+
                "\",\"validFrom\":\""+from+"\",\"validTo\":"+to+",\"primary\":"+primary+"}";
    }
    private static MockHttpServletRequest request(String json) {
        return setup(new MockHttpServletRequest(), json);
    }
    private static MockHttpServletRequest setup(MockHttpServletRequest request, String json) {
        request.setContentType("application/json; charset=UTF-8");
        request.setContent(json.getBytes(StandardCharsets.UTF_8));
        request.addHeader("Idempotency-Key", "command-01");
        request.addHeader("X-Request-Id", "test-request");
        request.addHeader("X-Trace-Id", "untrusted-trace");
        return request;
    }
    private static void denied(ErrorCode code, Action action, String id, MockHttpServletRequest req) {
        var failure = assertThrows(Failure.class, () -> OrganizationWriteRequest.parse(action, id, req));
        assertEquals(code, failure.code());
        assertEquals(code.name(), failure.getMessage());
        assertNull(failure.getCause());
    }
}
