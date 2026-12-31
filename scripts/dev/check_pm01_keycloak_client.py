"""Validate the disabled PM-01 Keycloak 26.8.4 client candidate; no network or writes."""
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 16 * 1024
OAUTH_CLIENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# Review fixtures must never name a routable or deployment host.
SYNTHETIC_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.example\.invalid")
REALM = re.compile(r"/realms/[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
CALLBACK = "/oidc/pm01/callback"
LOGOUT_RETURN = "/oidc/pm01/signed-out"
DEFAULT_PLAN = Path(__file__).resolve().parents[2] / "infra/config/pm01-keycloak-candidate.json"


class InvalidCandidate(ValueError):
    """Only fixed, safe messages; never include input values."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidCandidate("Duplicate JSON member")
        result[key] = value
    return result


def reject_constant(_):
    raise InvalidCandidate("Non-JSON numeric constant")


def read_plan(path):
    try:
        with path.open("rb") as file:
            raw = file.read(MAX_BYTES + 1)
        if not raw or len(raw) > MAX_BYTES:
            raise InvalidCandidate("Missing or oversized candidate")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)
    except InvalidCandidate:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError):
        raise InvalidCandidate("Candidate cannot be read as strict UTF-8 JSON") from None


def validated_url(value, *, realm=False):
    if type(value) is not str or len(value) > 255 or not value.isascii():
        raise InvalidCandidate("Invalid synthetic HTTPS endpoint")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise InvalidCandidate("Invalid synthetic HTTPS endpoint") from None
    host = parts.hostname or ""
    if (parts.scheme != "https" or not SYNTHETIC_HOST.fullmatch(host) or parts.netloc != host
            or value != "https://" + host + parts.path
            or (not REALM.fullmatch(parts.path) if realm else parts.path != "")):
        raise InvalidCandidate("Invalid synthetic HTTPS endpoint")
    return parts


def mapping(policy):
    expected_keys = {"issuer", "webOrigin", "humanClientId", "introspectionClientId", "audience"}
    if type(policy) is not dict or policy.keys() != expected_keys:
        raise InvalidCandidate("Invalid PM-01 candidate binding fields")
    issuer = validated_url(policy["issuer"], realm=True)
    web = validated_url(policy["webOrigin"])
    if web.netloc == issuer.netloc:
        raise InvalidCandidate("Application and identity origins must be distinct in this candidate")
    client_ids = [policy[key] for key in ("humanClientId", "introspectionClientId", "audience")]
    if any(type(value) is not str or not OAUTH_CLIENT_ID.fullmatch(value) for value in client_ids):
        raise InvalidCandidate("Invalid client or audience identifier")
    if len(set(client_ids)) != len(client_ids):
        raise InvalidCandidate("Human client, introspection client and resource audience must differ")
    return policy["webOrigin"], *client_ids


def expected_clients(policy):
    origin, human_id, introspection_id, audience = mapping(policy)
    common = {
        "enabled": False,
        "protocol": "openid-connect",
        "directAccessGrantsEnabled": False,
        "implicitFlowEnabled": False,
        "serviceAccountsEnabled": False,
        "fullScopeAllowed": False,
        "authorizationServicesEnabled": False,
        "consentRequired": False,
        "frontchannelLogout": False,
        "defaultClientScopes": [],
        "optionalClientScopes": [],
    }
    grant_attrs = {
        "oauth2.device.authorization.grant.enabled": "false",
        "oidc.ciba.grant.enabled": "false",
        "standard.token.exchange.enabled": "false",
        "use.refresh.tokens": "false",
    }

    def audience_mapper(name, target):
        return {
            "name": name, "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
            "config": {"included.custom.audience": target, "access.token.claim": "true",
                       "id.token.claim": "false", "introspection.token.claim": "true"},
        }

    human = {
        **common, "clientId": human_id, "publicClient": True, "standardFlowEnabled": True,
        "redirectUris": [origin + CALLBACK], "webOrigins": [origin],
        "attributes": {
            **grant_attrs,
            "pkce.code.challenge.method": "S256",
            "client.use.lightweight.access.token.enabled": "false",
            "post.logout.redirect.uris": origin + LOGOUT_RETURN,
        },
        "protocolMappers": [audience_mapper("pm01-resource-audience", audience),
                            audience_mapper("pm01-introspection-recipient", introspection_id),
                            {"name": "pm01-stable-subject", "protocol": "openid-connect",
                             "protocolMapper": "oidc-sub-mapper",
                             "config": {"access.token.claim": "true", "introspection.token.claim": "true"}}],
    }
    introspection = {
        **common, "clientId": introspection_id, "publicClient": False, "standardFlowEnabled": False,
        "clientAuthenticatorType": "client-secret", "redirectUris": [], "webOrigins": [],
        "attributes": grant_attrs, "protocolMappers": [],
    }
    return human, introspection


def exact_shape(actual, expected):
    # bool is a subclass of int in Python; enforce exact JSON types recursively.
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(exact_shape(actual[k], v) for k, v in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(exact_shape(a, e) for a, e in zip(actual, expected))
    return actual == expected


def validate(plan):
    if type(plan) is not dict or plan.keys() != {"keycloakVersion", "oaPm01", "humanClient", "introspectionClient"}:
        raise InvalidCandidate("Unexpected PM-01 candidate schema")
    if plan["keycloakVersion"] != "26.8.4":
        raise InvalidCandidate("Unexpected Keycloak candidate version")
    human, introspection = expected_clients(plan["oaPm01"])
    if not exact_shape(plan["humanClient"], human):
        raise InvalidCandidate("Invalid disabled human client policy")
    if not exact_shape(plan["introspectionClient"], introspection):
        raise InvalidCandidate("Invalid disabled introspection client policy")


def main():
    if len(sys.argv) != 1:
        print("No arguments accepted; checks only the repository candidate.", file=sys.stderr)
        return 2
    try:
        validate(read_plan(DEFAULT_PLAN))
    except InvalidCandidate as error:
        print(str(error), file=sys.stderr)
        return 2
    print("PASS-STATIC-ONLY: disabled PM-01 Keycloak client pair; no import, login or logout performed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
