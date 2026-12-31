#!/usr/bin/env python3
"""Review sanitized 03-A Chrome host-sandbox observations offline.

This is not a probe or an authorization gate. It never launches anything,
inspects host configuration, verifies private records, or establishes Chrome
readiness or product acceptance. The recorded intake baseline is historical.
"""

import argparse
import json
import re
import sys


MAX_BYTES = 4096
RECORD_REF = re.compile(r"CFT-PRIVATE-RECORD-[0-9a-f]{32}")
NOT_RUN = "NOT-RUN"
BLOCKED = "BLOCKED"
INCOMPLETE = "INCOMPLETE"
REVIEW = "READY-FOR-HUMAN-REVIEW"
EXIT = {REVIEW: 0, NOT_RUN: 3, BLOCKED: 4, INCOMPLETE: 5}
CHOICES = {
    "user_namespace_limit": (None, "ZERO", "POSITIVE"),
    "unprivileged_user_namespace_probe": (NOT_RUN, "ALLOWED", "DENIED"),
    "no_new_privs": (None, "SET", "NOT-SET"),
    "normal_chrome_sandbox": (NOT_RUN, "VERIFIED", BLOCKED),
}


class InvalidInput(ValueError):
    """Only fixed, non-input diagnostics may be shown to the caller."""


def template():
    return {
        "schema_version": 1,
        "private_record_ref": None,
        "same_target_context": None,
        "host_security_policy_unchanged": None,
        "user_namespace_limit": None,
        "unprivileged_user_namespace_probe": NOT_RUN,
        "no_new_privs": None,
        "normal_chrome_sandbox": NOT_RUN,
    }


def baseline():
    # docs/stage03/03a-identity-artifact-intake.md, private loading result.
    # The recorded loader check did not run Chrome or verify its sandbox.
    return {
        **template(),
        "user_namespace_limit": "ZERO",
        "unprivileged_user_namespace_probe": "DENIED",
        "no_new_privs": "SET",
    }


def _unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise InvalidInput("duplicate JSON key")
    return obj


def _invalid_constant(_):
    raise InvalidInput("nonstandard JSON constant")


def parse_observations(raw):
    if len(raw) > MAX_BYTES:
        raise InvalidInput("input exceeds 4 KiB")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys,
                         parse_constant=_invalid_constant)
    except InvalidInput:
        raise
    except (ValueError, RecursionError):
        raise InvalidInput("expected UTF-8 JSON") from None
    if not isinstance(obj, dict) or obj.keys() != template().keys():
        raise InvalidInput("expected exact observation fields; use --template")
    if type(obj["schema_version"]) is not int or obj["schema_version"] != 1:
        raise InvalidInput("expected observation schema version 1")
    ref = obj["private_record_ref"]
    if ref is not None and not (isinstance(ref, str) and RECORD_REF.fullmatch(ref)):
        raise InvalidInput("expected a random opaque private record reference or null")
    for key in ("same_target_context", "host_security_policy_unchanged"):
        if obj[key] is not None and type(obj[key]) is not bool:
            raise InvalidInput(f"expected boolean or null for {key}")
    for key, choices in CHOICES.items():
        if obj[key] not in choices:
            raise InvalidInput(f"unexpected category for {key}")
    return obj


def assess(observations, source):
    blockers = []
    for key, negative, reason in (
        ("user_namespace_limit", "ZERO", "user-namespace-limit-zero"),
        ("unprivileged_user_namespace_probe", "DENIED", "unprivileged-user-namespace-denied"),
        ("normal_chrome_sandbox", BLOCKED, "normal-chrome-sandbox-blocked"),
        ("same_target_context", False, "observations-not-from-same-target-context"),
        ("host_security_policy_unchanged", False, "host-security-policy-not-preserved"),
    ):
        if observations[key] == negative:
            blockers.append(reason)

    # NoNewPrivs is an observation, not a stand-alone diagnosis: SET does not
    # rule out the normal user-namespace sandbox, and NOT-SET does not prove it.
    missing = [key for key, empty_value in template().items()
               if key != "schema_version" and observations[key] == empty_value]
    if blockers:
        status = BLOCKED  # Never let missing or positive claims erase a denial.
    elif observations == template():
        status = NOT_RUN
    elif missing:
        status = INCOMPLETE
    else:
        status = REVIEW
    return {
        "status": status,
        "source": source,
        "blockers": blockers,
        "missing": missing,
        "no_new_privs": observations["no_new_privs"],
        "normal_chrome_sandbox": observations["normal_chrome_sandbox"],
        "browser_run_by_helper": False,
        "authorizes_execution": False,
        "establishes_browser_readiness": False,
    }


class _Parser(argparse.ArgumentParser):
    def error(self, _):
        # The default argparse error may echo private input supplied by mistake.
        self.exit(2, "Invalid arguments; see --help.\n")


def main():
    cli = _Parser(description=__doc__, allow_abbrev=False,
                  formatter_class=argparse.RawDescriptionHelpFormatter, epilog="""\
Only submit categories and a freshly minted random opaque record reference
(CFT-PRIVATE-RECORD- followed by 32 lowercase hex digits). No hostnames, user
IDs, configuration, paths, credentials, logs, or command lines. Unknown
observations stay null or NOT-RUN, as in the template.

The same_target_context assertion covers all observations for the same target
runtime user, security context, and the Linux x64 Chrome for Testing artifact
recorded in 03-A intake. VERIFIED refers to separately observed operation of
the normal Chrome user-namespace sandbox with host protections unchanged;
namespace availability or loader checks alone do not count. Keep the actual
record private. The helper neither resolves nor vouches for the record; the
reviewer must verify authenticity, recency, and applicability, and check
execution authorization separately.

Exit: 0 = template emitted or ready for human review only; 1 = invalid input;
2 = usage error; 3 = NOT-RUN; 4 = BLOCKED; 5 = INCOMPLETE.""")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--template", action="store_true", help="emit the blank observation schema")
    mode.add_argument("--baseline", action="store_true", help="report the historical 03-A intake block")
    mode.add_argument("--observations", action="store_true", help="review sanitized UTF-8 JSON from stdin (at most 4 KiB)")
    args = cli.parse_args()

    if args.template:
        print(json.dumps(template(), indent=2))
        return 0
    try:
        if args.observations:
            observations = parse_observations(sys.stdin.buffer.read(MAX_BYTES + 1))
            source = "submitted-observations"
        elif args.baseline:
            observations = baseline()
            source = "recorded-intake-baseline"
        else:
            observations = template()
            source = "none"
    except InvalidInput as exc:
        print(f"Invalid observation input: {exc}.", file=sys.stderr)
        return 1
    except OSError:
        print("Invalid observation input: unable to read stdin.", file=sys.stderr)
        return 1

    report = assess(observations, source)
    print(json.dumps(report, indent=2))
    return EXIT[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
