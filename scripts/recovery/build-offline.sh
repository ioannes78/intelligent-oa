#!/usr/bin/env bash
# Restore local build dependencies in a new run directory; no online resolution.
set -euo pipefail
[[ $# == 4 ]] || { echo 'usage: bash scripts/recovery/build-offline.sh BUILD_TOOLS M2_CACHE NPM_CACHE RUN_DIR'; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
tools=$(realpath "$1"); m2=$(realpath "$2"); npmcache=$(realpath "$3")
run=$(realpath -m "$4")
[[ ! -e "$run" && ! -L "$run" && -d "$(dirname "$run")" ]]
[[ -d "$m2" && -d "$npmcache/_cacache" ]]
[[ ! -e "$root/apps/web/node_modules" && ! -e "$root/services/ai-agent/.venv" && ! -e "$root/services/workers/.venv" ]]
export JAVA_HOME="$tools/amazon-corretto-21.0.13.1.2-linux-x64"
export PATH="$JAVA_HOME/bin:$tools/apache-maven-3.10.3/bin:$PATH"
[[ -x "$JAVA_HOME/bin/javac" && -x "$tools/apache-maven-3.10.3/bin/mvn" ]]
# Never take a user Maven settings file or npm configuration with secrets.
mkdir -m 700 "$run"; mkdir -m 700 "$run/home" "$run/npm-cache" "$run/m2"
export HOME="$run/home" MAVEN_SKIP_RC=true
unset MAVEN_OPTS MAVEN_ARGS JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS _JAVA_OPTIONS
touch "$run/npm-user.conf" "$run/npm-global.conf"
export npm_config_userconfig="$run/npm-user.conf" npm_config_globalconfig="$run/npm-global.conf" npm_config_offline=true npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
export PYTHONDONTWRITEBYTECODE=1 PIP_NO_INDEX=1
# Avoid copying symlinks or nonregular cache objects to the execution workspace.
python3 - "$m2" "$npmcache/_cacache" "$run" <<'PY'
import os,sys,shutil
from pathlib import Path
run=Path(sys.argv[3])
for src,dest in [(Path(sys.argv[1]),run/'m2'),(Path(sys.argv[2]),run/'npm-cache/_cacache')]:
 for root,ds,fs in os.walk(src,followlinks=False):
  for n in ds+fs:
   p=Path(root)/n
   if p.is_symlink() or not (p.is_file() or p.is_dir()):raise SystemExit('unsafe cache entry')
 shutil.copytree(src,dest,dirs_exist_ok=True)
PY
cat > "$run/maven-settings.xml" <<'XML'
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"><mirrors><mirror><id>stage02c-central-only</id><mirrorOf>*</mirrorOf><url>https://repo.maven.apache.org/maven2/</url></mirror></mirrors></settings>
XML
"$JAVA_HOME/bin/javac" -version
mvn -version
node --version
npm --version
python3 --version
(cd "$root/apps/oa-server"; mvn -o -B -ntp -s "$run/maven-settings.xml" -Dmaven.repo.local="$run/m2" -DskipTests package) > "$run/maven.log" 2>&1
echo 'PASS Maven offline package'
(cd "$root/apps/web"; npm ci --offline --ignore-scripts --no-audit --no-fund --cache "$run/npm-cache" && npm run build) > "$run/npm.log" 2>&1
echo 'PASS npm offline ci and build'
(cd "$root"; bash scripts/dev/prepare-python.sh) > "$run/python.log" 2>&1
echo 'PASS Python host-package-based isolated lab venv preparation'
