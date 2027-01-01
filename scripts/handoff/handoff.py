"""Local-only handover utility. Stdout only; no network, installs, or service execution."""
import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENGINEERING_RULES = "docs/project/AI-ENGINEERING.md"
REQUIRED = (
    "AGENTS.md", "CLAUDE.md", "GEMINI.md", "docs/project/HANDOVER.md",
    "docs/project/PROJECT_STATUS.md", "docs/project/SECURITY_RULES.md",
    "docs/project/OPEN_ISSUES.md", "docs/project/WORKFLOW.md",
    "docs/project/ENVIRONMENT.md", "docs/baseline/INDEX.md",
    "docs/stage03/work-plan-v1.0.md", "docs/stage02c/conditional-closure.md",
    "docs/architecture/dependencies.json", "apps/web/package-lock.json",
    "docs/project/state.json", ENGINEERING_RULES,
)
HEX40 = re.compile(r"[0-9a-f]{40}")

def git(*args):
    # No hooks, remote requests, credential helpers or diff file contents.
    r = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True,
                       text=True, timeout=15, check=False)
    if r.returncode:
        raise ValueError("git metadata unavailable: " + args[0])
    return r.stdout.strip()

def state():
    return json.loads((ROOT / "docs/project/state.json").read_text(encoding="utf-8"))

def check():
    failures = [p for p in REQUIRED if not (ROOT / p).is_file()]
    s = state()
    if s.get("schema_version") != 1:
        failures.append("schema_version")
    if s.get("repository") != "ioannes78/intelligent-oa":
        failures.append("repository")
    b = s.get("baseline", {})
    for k in ("commit", "tree", "main_commit"):
        if not HEX40.fullmatch(str(b.get(k, ""))):
            failures.append("baseline." + k)
    if s.get("design_baselines") != ["OA-DESIGN-BL-V1.0", "OA-DD-BL-V1.0"]:
        failures.append("design_baselines")
    if not all(k in s.get("gates", {}) for k in ("G1", "G2", "C-OCI-01")):
        failures.append("gates")
    if not isinstance(s.get("next"), str) or not s["next"].strip():
        failures.append("next")
    if not isinstance(s.get("authorization"), str) or not s["authorization"].strip():
        failures.append("authorization")
    if s.get("engineering_workflow") != ENGINEERING_RULES:
        failures.append("engineering_workflow")
    return {"check": "PASS" if not failures else "FAIL", "failures": failures,
            "engineering_workflow": ENGINEERING_RULES,
            "gates": s.get("gates", {}), "scope": "entry files and state shape only; not G1/G2 acceptance"}

def environment():
    commands = ("git", "python3", "java", "javac", "mvn", "node", "npm",
                "psql", "pg_config", "tesseract", "pdftoppm", "docker", "podman", "runc")
    files = ("apps/web/package-lock.json", "apps/web/node_modules/vue/package.json",
             "services/ai-agent/.venv/bin/python", "services/workers/.venv/bin/python")
    return {"commands_present": {k: bool(shutil.which(k)) for k in commands},
            "files_present": {k: (ROOT/k).is_file() for k in files},
            "engineering_workflow": ENGINEERING_RULES,
            "expected_candidates": json.loads((ROOT/"docs/architecture/dependencies.json").read_text()),
            "scope": "presence only; version/build/runtime verification NOT-RUN"}

def snapshot():
    c = check()
    if c["check"] != "PASS":
        raise ValueError("entry checks failed; run check")
    s = state()
    # Ensure this exact checkout is the Git root, not a surrounding workspace.
    if Path(git("rev-parse", "--show-toplevel")).resolve() != ROOT:
        raise ValueError("repository root mismatch")
    head = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    base = s["baseline"]["commit"]
    observed_tree = git("rev-parse", base + "^{tree}")
    if observed_tree != s["baseline"]["tree"]:
        raise ValueError("fixed baseline tree mismatch")
    # Require the approved fixed checkpoint to be an ancestor of this checkout.
    if subprocess.run(["git", "-C", str(ROOT), "merge-base", "--is-ancestor", base, head],
                      capture_output=True, timeout=15).returncode:
        raise ValueError("HEAD not descended from fixed baseline")
    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    dirty = bool(git("status", "--porcelain", "--untracked-files=normal"))
    return {"repository": s["repository"], "branch": branch, "head": head,
            "tree": tree, "dirty": dirty, "baseline": s["baseline"], "gates": s["gates"],
            "stage02c": s["stage02c"], "stage03": s["stage03"], "task": s["task"],
            "engineering_workflow": s["engineering_workflow"],
            "next": s["next"], "authorization": s["authorization"],
            "scope": "local Git only; independently verify remote, access and CI before writes"}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("check", "environment", "snapshot"))
    a = p.parse_args()
    try:
        result = globals()[a.command]()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2 if result.get("check") == "FAIL" else 0
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError):
        print(json.dumps({"status": "BLOCKED", "reason": "required input or local Git verification failed"}))
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
