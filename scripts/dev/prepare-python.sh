#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ ! -e services/ai-agent/.venv ]]; then python3 -m venv --without-pip --system-site-packages services/ai-agent/.venv; fi
if [[ ! -e services/workers/.venv ]]; then python3 -m venv --without-pip services/workers/.venv; fi
services/ai-agent/.venv/bin/python -c 'from importlib.metadata import version; assert version("fastapi")=="0.141.1" and version("pydantic")=="2.13.4" and version("uvicorn")=="0.52.1"; print("Agent lab dependency versions match")'
services/workers/.venv/bin/python -c 'import sys; assert sys.prefix!=sys.base_prefix; print("Worker venv ready")'
