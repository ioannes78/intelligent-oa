#!/usr/bin/env python3
"""Build/test the 03-A Java and Vue source in a fresh offline run directory.

Inputs must be independently verified and authorized before use. This command does
not restore tool archives, connect to services, or enforce an OS network sandbox.
"""
import argparse
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
JDK = 'amazon-corretto-21.0.13.1.2-linux-x64'
MAVEN = 'apache-maven-3.10.3'
REQUIRED_WEB_TESTS = {'pm01.test.mjs', 'pm01-session.test.mjs', 'pm01-page.test.mjs',
                      'pm01-web-session.test.mjs'}


def source_path(path, directory=True):
    """Reject symlinks in the selected input and its path, including parent directories."""
    absolute = path.absolute()
    if '..' in absolute.parts or any(p.is_symlink() for p in (absolute, *absolute.parents)):
        raise ValueError('unsafe input path')
    check = absolute.is_dir() if directory else absolute.is_file()
    if not check:
        raise ValueError('unavailable input')
    return absolute


def copy_tree(source, target, excluded=()):
    """Copy only directories and single-link regular files; do not copy configuration from caches."""
    target.mkdir(mode=0o700)
    for path in source.iterdir():
        if path.name in excluded:
            continue
        entry = path.lstat()
        if stat.S_ISDIR(entry.st_mode):
            if not path.name.startswith('.'):
                copy_tree(path, target / path.name, excluded)
        elif stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1:
            if not path.name.startswith('.'):
                shutil.copyfile(path, target / path.name)
        else:
            raise ValueError(f'non-regular or unsafe input in {source.name}')


def resolve_inputs(tools, m2, npm_cache, run):
    tools, m2, npm_cache = map(source_path, (tools, m2, npm_cache))
    cache = source_path(npm_cache / '_cacache')
    java_home = source_path(tools / JDK)
    javac = source_path(java_home / 'bin/javac', directory=False)
    mvn = source_path(tools / MAVEN / 'bin/mvn', directory=False)
    if not all(os.access(p, os.X_OK) for p in (javac, mvn)):
        raise ValueError('verified Java and Maven tools are not executable')
    if not all(shutil.which(name) for name in ('node', 'npm')):
        raise ValueError('Node.js and npm are required on PATH')
    run = run.absolute()
    source_path(run.parent)
    if run.exists() or run.is_symlink() or run.is_relative_to(ROOT):
        raise ValueError('use a new run directory outside the Git checkout')
    if any(run.is_relative_to(p) for p in (tools, m2, npm_cache)):
        raise ValueError('the run directory must not modify an input directory')
    return java_home, mvn, m2, cache, run


def call(command, workdir, env, logfile):
    with logfile.open('ab') as log:
        print(f'Running {Path(command[0]).name}', file=sys.stderr, flush=True)
        subprocess.run(command, cwd=workdir, env=env, stdin=subprocess.DEVNULL,
                       stdout=log, stderr=subprocess.STDOUT, check=True, timeout=600)


def build(java_home, mvn, m2, cache, run):
    run.mkdir(mode=0o700, exist_ok=False)
    for name in ('home', 'npm-cache', 'tmp'):
        (run / name).mkdir(mode=0o700)
    copy_tree(m2, run / 'm2', ('settings.xml', 'settings-security.xml', 'toolchains.xml', '.npmrc'))
    copy_tree(cache, run / 'npm-cache/_cacache')
    java_source = run / 'oa-server'
    web_source = run / 'web'
    copy_tree(ROOT / 'apps/oa-server', java_source, ('target', '.mvn', '.env', 'node_modules'))
    web_source.mkdir(mode=0o700)
    for name in ('index.html', 'package.json', 'package-lock.json', 'tsconfig.json', 'vite.config.ts'):
        shutil.copyfile(source_path(ROOT / 'apps/web' / name, directory=False), web_source / name)
    for name in ('src', 'public', 'tests'):
        copy_tree(source_path(ROOT / 'apps/web' / name), web_source / name)
    web_tests = {path.name for path in (web_source / 'tests').glob('*.test.mjs') if path.is_file()}
    if not REQUIRED_WEB_TESTS <= web_tests:
        raise ValueError('required Web test suite missing')
    for name in ('npm-user.conf', 'npm-global.conf'):
        (run / name).touch(mode=0o600)
    settings = run / 'maven-settings.xml'
    settings.write_text('<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"><mirrors>'
                        '<mirror><id>stage02c-central-only</id><mirrorOf>*</mirrorOf>'
                        '<url>https://repo.maven.apache.org/maven2/</url></mirror></mirrors></settings>\n')
    env = {
        'PATH': os.pathsep.join((str(java_home / 'bin'), str(mvn.parent), os.environ.get('PATH', os.defpath))),
        'HOME': str(run / 'home'), 'JAVA_HOME': str(java_home), 'TMPDIR': str(run / 'tmp'),
        'LANG': 'C.UTF-8', 'CI': 'true', 'MAVEN_SKIP_RC': 'true',
        'RAYON_NUM_THREADS': '2', 'UV_THREADPOOL_SIZE': '2',
        'npm_config_userconfig': str(run / 'npm-user.conf'),
        'npm_config_globalconfig': str(run / 'npm-global.conf'),
        'npm_config_cache': str(run / 'npm-cache'), 'npm_config_offline': 'true',
        'npm_config_audit': 'false', 'npm_config_fund': 'false',
        'npm_config_update_notifier': 'false', 'npm_config_ignore_scripts': 'true',
    }
    call([str(mvn), '-o', '-B', '-ntp', '-s', str(settings), f'-Dmaven.repo.local={run / "m2"}',
          'package'], java_source, env, run / 'maven.log')
    call(['npm', 'ci', '--offline', '--ignore-scripts', '--no-audit', '--no-fund'], web_source, env, run / 'npm.log')
    call(['npm', 'run', 'build'], web_source, env, run / 'npm.log')
    call(['node', '--test', *(f'tests/{name}' for name in sorted(web_tests))],
         web_source, env, run / 'web-tests.log')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-tools', required=True, type=Path, help='verified, restored JDK and Maven directory')
    parser.add_argument('--m2-cache', required=True, type=Path, help='verified Maven repository incl. plugins and test dependencies')
    parser.add_argument('--npm-cache', required=True, type=Path, help='verified npm cache directory containing _cacache')
    parser.add_argument('--run-dir', required=True, type=Path, help='new private scratch path outside the checkout')
    parser.add_argument('--check-only', action='store_true', help='check input paths; do not copy or execute tools')
    args = parser.parse_args(argv)
    try:
        inputs = resolve_inputs(args.build_tools, args.m2_cache, args.npm_cache, args.run_dir)
    except (OSError, ValueError) as exc:
        print(f'NOT-RUN: {exc}', file=sys.stderr)
        return 2
    if args.check_only:
        print('PATHS READY; provenance, cache completeness, and build remain unverified by this check.')
        return 0
    try:
        build(*inputs)
    except (OSError, ValueError, subprocess.SubprocessError):
        print('FAIL: offline build did not complete; check the private run directory and logs.', file=sys.stderr)
        return 1
    print('PASS: offline Maven package/tests, Vue build and browser-transport unit tests; no service was started by this runner.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
