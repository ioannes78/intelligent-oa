import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/dev/check_pm01_keycloak_client.py"
SPEC = importlib.util.spec_from_file_location("check_pm01_keycloak_client", SCRIPT)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class KeycloakClientPolicyTest(unittest.TestCase):
    def setUp(self):
        self.candidate = CHECK.read_plan(CHECK.DEFAULT_PLAN)

    def reject(self, location, value):
        candidate = copy.deepcopy(self.candidate)
        node = candidate
        for name in location[:-1]:
            node = node[name]
        node[location[-1]] = value
        with self.assertRaises(CHECK.InvalidCandidate):
            CHECK.validate(candidate)

    def test_disabled_candidate_and_cli(self):
        CHECK.validate(self.candidate)
        run = subprocess.run([sys.executable, "-B", str(SCRIPT)], capture_output=True, text=True, check=True)
        self.assertIn("PASS-STATIC-ONLY", run.stdout)
        self.assertEqual("", run.stderr)

    def test_reject_enabled_or_wrong_typed_flags(self):
        for client in ("humanClient", "introspectionClient"):
            for flag in (True, 0, "false", None):
                with self.subTest(client=client, flag=flag):
                    self.reject((client, "enabled"), flag)

    def test_no_legacy_browser_grants_or_service_account(self):
        for flag in ("directAccessGrantsEnabled", "implicitFlowEnabled", "serviceAccountsEnabled",
                     "fullScopeAllowed", "authorizationServicesEnabled", "frontchannelLogout"):
            self.reject(("humanClient", flag), True)
        for flag in ("oauth2.device.authorization.grant.enabled", "oidc.ciba.grant.enabled",
                     "standard.token.exchange.enabled", "use.refresh.tokens"):
            self.reject(("humanClient", "attributes", flag), "true")
            self.reject(("introspectionClient", "attributes", flag), "true")
        self.reject(("humanClient", "publicClient"), False)
        self.reject(("humanClient", "attributes", "pkce.code.challenge.method"), "plain")
        self.reject(("humanClient", "attributes", "client.use.lightweight.access.token.enabled"), "true")

    def test_exact_same_application_origin_callback_and_logout(self):
        for uri in ("*", "https://oa.example.invalid/*", "https://other.example.invalid/oidc/pm01/callback",
                    "https://oa.example.invalid/oidc/pm01/callback?next=anything",
                    "https://oa.example.invalid/oidc/pm01/callback#fragment",
                    "https://oa.example.invalid/oidc/pm01/../pm01/callback"):
            self.reject(("humanClient", "redirectUris"), [uri])
        for value in ("+", "*", "https://oa.example.invalid/*", self.candidate["humanClient"]["redirectUris"][0]):
            self.reject(("humanClient", "attributes", "post.logout.redirect.uris"), value)
        self.reject(("humanClient", "webOrigins"), ["+"])
        self.reject(("humanClient", "webOrigins"), ["https://oa.example.invalid", "https://other.example.invalid"])

    def test_binding_accepts_only_exact_synthetic_https_origins(self):
        for bad in ("http://oa.example.invalid", "https://user@oa.example.invalid", "https://oa.example.invalid:",
                    "https://oa.example.invalid#", "https://oa.example.invalid?", "https://oa.example.invalid/",
                    " \thttps://oa.example.invalid", "https://OA.example.invalid", "https://oa.example.invalid.",
                    "https://oa.example.invalid%2f", "https://127.0.0.1", "https://unapproved.example.org",
                    "https://identity.example.invalid"):
            self.reject(("oaPm01", "webOrigin"), bad)
        for bad in ("https://identity.example.invalid/realms", "https://identity.example.invalid/realms/../synthetic",
                    "https://identity.example.invalid/realms/x/", "https://identity.example.invalid/realms/%78",
                    "https://identity.example.invalid:443/realms/x", "https://other.example.org/realms/x"):
            self.reject(("oaPm01", "issuer"), bad)

    def test_separate_resource_audience_and_client_ids(self):
        binding = self.candidate["oaPm01"]
        self.reject(("oaPm01", "humanClientId"), binding["introspectionClientId"])
        self.reject(("oaPm01", "audience"), binding["humanClientId"])
        self.reject(("oaPm01", "audience"), "x" * 129)
        self.reject(("humanClient", "protocolMappers", 0, "config", "included.custom.audience"), "elsewhere")
        self.reject(("humanClient", "protocolMappers", 0, "config", "id.token.claim"), "true")
        self.reject(("humanClient", "protocolMappers", 0, "config", "introspection.token.claim"), "false")
        self.reject(("humanClient", "protocolMappers"), [])
        self.reject(("humanClient", "defaultClientScopes"), ["roles"])
        self.reject(("humanClient", "optionalClientScopes"), ["offline_access"])

    def test_introspection_recipient_is_an_access_token_audience_without_an_audience_bypass(self):
        for index, bind in ((0, "audience"), (1, "introspectionClientId")):
            config = self.candidate["humanClient"]["protocolMappers"][index]["config"]
            self.assertEqual(config["included.custom.audience"], self.candidate["oaPm01"][bind])
            self.reject(("humanClient", "protocolMappers", index, "config", "access.token.claim"), "false")
        self.reject(("humanClient", "protocolMappers"), self.candidate["humanClient"]["protocolMappers"][:1])
        self.reject(("introspectionClient", "attributes", "allow.token.introspection.without.audience.check"), "true")

    def test_stable_subject_is_required_in_access_token_and_introspection(self):
        mappers = self.candidate["humanClient"]["protocolMappers"]
        self.assertEqual(mappers[2]["protocolMapper"], "oidc-sub-mapper")
        self.reject(("humanClient", "protocolMappers"), mappers[:2])
        for flag in ("access.token.claim", "introspection.token.claim"):
            self.reject(("humanClient", "protocolMappers", 2, "config", flag), "false")
        self.reject(("humanClient", "protocolMappers", 2, "protocolMapper"), "oidc-usermodel-attribute-mapper")

    def test_introspection_client_disallows_login_flows_and_an_embedded_secret(self):
        for key in ("publicClient", "standardFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled"):
            self.reject(("introspectionClient", key), True)
        self.reject(("introspectionClient", "redirectUris"), self.candidate["humanClient"]["redirectUris"])
        self.reject(("introspectionClient", "defaultClientScopes"), ["roles"])
        self.reject(("introspectionClient", "clientAuthenticatorType"), "unknown")
        self.reject(("introspectionClient", "secret"), "synthetic-example-do-not-log")

    def test_reject_extra_keys_and_version_drift(self):
        for key in ("realm", "users", "roles", "credentials", "deployment"):
            self.reject((key,), [])
        self.reject(("keycloakVersion",), "26.8.5")
        self.reject(("oaPm01", "password"), "synthetic-example-do-not-log")

    def test_reject_duplicate_utf8_oversized_and_non_json_inputs_without_echo(self):
        with tempfile.TemporaryDirectory(prefix="oa-pm01-client-tests-") as tmp:
            file = Path(tmp) / "synthetic.json"
            for raw in (b'{"a":"sensitive-marker","a":false}', b'{"a":1,"\\u0061":2}', b'{"a":NaN}',
                        b'{"a":\xff}', b'', b'{}{}', b' ' * (CHECK.MAX_BYTES + 1)):
                file.write_bytes(raw)
                with self.assertRaises(CHECK.InvalidCandidate) as error:
                    CHECK.read_plan(file)
                self.assertNotIn("sensitive-marker", str(error.exception))
            # Some Python versions decode deeply nested arrays before schema validation.
            file.write_bytes(b'[' * 1500 + b']' * 1500)
            with self.assertRaises(CHECK.InvalidCandidate):
                CHECK.validate(CHECK.read_plan(file))
            file.write_bytes(json.dumps(self.candidate).encode())
            CHECK.validate(CHECK.read_plan(file))


if __name__ == "__main__":
    unittest.main()
