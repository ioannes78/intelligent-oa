"""Offline PM-01 intake check for two pre-existing synthetic OA fixture slots.

Normal use (from the repository root):
  python3 -B qa/fixtures/stage03a_identity_handoff.py --approved-reference APPROVED.json < CANDIDATE.json

Both documents use the example schema. The reference must be a local copy of
an independently reviewed handoff from the authorized identity/OA custodians,
selected and verified out of band by the operator. The candidate is a separate
non-secret transcription of the facts proposed for the batch. Do not supply a
realm export, claims dump, credentials, keys or tokens; do not store real
handoff files in this repo. An equality check cannot prove approval, realm
ownership, account existence, stability, or readiness to provision/run.

The example uses deliberately invalid domains and only supports --check-example.
Use exact PM-01 HTTPS realm issuers and local Keycloak UUID subjects; separate
A/B instances will be required. SYN-T1/SYN-001 is pinned from stage03a_identity.sql;
SYN-T2/SYN-002 is pinned from stage03a_pm01_authority.sql, not the primary identity
fixture. These are fixture slots, not evidence of provisioning in a batch database.
This check only reads bounded input and prints status; it does not produce runtime
settings, SQL, mappings or authority.
"""

import json
import os
import re
import stat
import sys

MAX_BYTES = 8192
SLOTS = {
    "11111111-0000-4000-8000-000000000001": (
        "11111111-0000-4000-8000-000000000040", "11111111-0000-4000-8000-000000000050"),
    "22222222-0000-4000-8000-000000000002": (
        "22222222-0000-4000-8000-000000000040", "22222222-0000-4000-8000-000000000050"),
}
ROW_KEYS = {"tenant_id", "person_id", "account_id", "issuer", "sub"}
UUID_SUB = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
ISSUER = re.compile(rf"https://(?P<host>{_LABEL}(?:\.{_LABEL})*)(?::(?P<port>[0-9]{{1,5}}))?"
                    r"/realms/(?P<realm>[A-Za-z0-9][A-Za-z0-9._-]{0,127})")
USAGE = "Use --approved-reference APPROVED.json or --check-example; supply only the facts document on stdin."


class Rejected(ValueError):
    """Fixed reason text only; never include submitted data."""


def _object(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise Rejected("duplicate JSON key")
        fields[key] = value
    return fields


def _read_facts(stream, *, example=False):
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise Rejected("document exceeds 8 KiB")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise Rejected("invalid UTF-8 JSON") from exc
    except ValueError as exc:
        if isinstance(exc, Rejected):
            raise
        raise Rejected("invalid JSON value") from exc

    if (not isinstance(data, dict) or set(data) != {"schema", "subjects"}
            or type(data["schema"]) is not int or data["schema"] != 1):
        raise Rejected("expected the version 1 facts schema")
    rows = data["subjects"]
    if not isinstance(rows, list) or len(rows) != len(SLOTS):
        raise Rejected("exactly two synthetic subject rows are required")

    facts = {}
    issuers = set()
    subjects = set()
    for row in rows:
        if (not isinstance(row, dict) or set(row) != ROW_KEYS
                or not all(isinstance(value, str) for value in row.values())):
            raise Rejected("unexpected subject fields or types")
        tenant = row["tenant_id"]
        if tenant in facts or SLOTS.get(tenant) != (row["person_id"], row["account_id"]):
            raise Rejected("unexpected or repeated synthetic OA fixture slot")
        issuer, sub = row["issuer"], row["sub"]
        match = ISSUER.fullmatch(issuer) if len(issuer) <= 255 else None
        if match is None or not 1 <= int(match["port"] or "443") <= 65535:
            raise Rejected("expected an exact HTTPS Keycloak realm issuer")
        host = match["host"].lower()
        if example and not host.endswith(".invalid"):
            raise Rejected("example mode requires .invalid issuers")
        if not example and (host == "invalid" or host.endswith(".invalid")):
            raise Rejected("reserved example issuers are valid only in example mode")
        if not UUID_SUB.fullmatch(sub):
            raise Rejected("expected a canonical local Keycloak UUIDv4 subject")
        # Do not mistake host case or explicit default port for a different realm.
        realm_address = (host, int(match["port"] or "443"), match["realm"])
        if realm_address in issuers or sub in subjects:
            raise Rejected("the two fixture slots need distinct issuers and subjects")
        facts[tenant] = (issuer, sub)
        issuers.add(realm_address)
        subjects.add(sub)
    return facts


def validate(reference, candidate):
    """Compare separately supplied fact streams without authenticating their source."""
    if _read_facts(reference) != _read_facts(candidate):
        raise Rejected("candidate differs from the approved reference")


def main(args=None):
    args = sys.argv[1:] if args is None else args
    if args == ["--help"]:
        print(__doc__)
        return 0
    if args != ["--check-example"] and (len(args) != 2 or args[0] != "--approved-reference"):
        print(USAGE, file=sys.stderr)
        return 2
    try:
        candidate = sys.stdin.buffer
        if args == ["--check-example"]:
            _read_facts(candidate, example=True)
            print("DRY-RUN: example shape verified; not an approved handoff.")
        else:
            # Require an independently selected regular reference file, not stdin or a pipe.
            with open(args[1], "rb", opener=lambda path, flags: os.open(path, flags | os.O_NONBLOCK)) as reference:
                metadata = os.fstat(reference.fileno())
                if not stat.S_ISREG(metadata.st_mode) or os.path.samestat(metadata, os.fstat(candidate.fileno())):
                    raise Rejected("reference must be a separate regular file")
                validate(reference, candidate)
            print("DRY-RUN: two synthetic slots match the supplied reference; no authority or runtime verified.")
    except Rejected as exc:
        print(f"DRY-RUN REJECTED: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("DRY-RUN REJECTED: unable to read inputs", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
