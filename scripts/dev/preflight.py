"""Offline full-stack readiness check; never downloads or starts services."""
from pathlib import Path
import json, shutil, sys
root = Path(__file__).resolve().parents[2]
checks = {x: bool(shutil.which(x)) for x in ['java','javac','mvn','node','npm','python3','git']}
checks['oci_cli'] = bool(shutil.which('docker') or shutil.which('podman'))
checks['npm_lock'] = (root/'apps/web/package-lock.json').is_file()
checks['vue_installed'] = (root/'apps/web/node_modules/vue/package.json').is_file()
checks['agent_venv'] = (root/'services/ai-agent/.venv/bin/python').is_file()
checks['worker_venv'] = (root/'services/workers/.venv/bin/python').is_file()
inputs_ready = all(checks.values())
print(json.dumps({'checks':checks,'prerequisite_paths_ready':inputs_ready,'full_stack_build_verified':False,'full_stack_ready':False,'note':'Offline path checks only; exit 0 would indicate input paths present, not build/service health.'},indent=2))
sys.exit(0 if inputs_ready else 2)
