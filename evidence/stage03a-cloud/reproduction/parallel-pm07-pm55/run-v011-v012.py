"""Run the synthetic V011-to-V012 proof in a disposable Unix-socket cluster."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_tree", type=Path)
    parser.add_argument("pg_bin", type=Path)
    parser.add_argument("pg_lib", type=Path)
    args = parser.parse_args()
    env = {"PATH": os.defpath, "LD_LIBRARY_PATH": str(args.pg_lib.resolve())}
    source = args.source_tree.resolve()
    os.umask(0o077)

    def run(binary, *arguments, input=None, check=True):
        command = [args.pg_bin.resolve() / binary, *map(str, arguments)]
        result = subprocess.run(command, env=env, text=True, capture_output=True, input=input, timeout=25)
        if check and result.returncode:
            raise RuntimeError(f"{binary}: {result.stderr}")
        return result

    with tempfile.TemporaryDirectory(prefix="oa-v011-v012-") as work:
        root = Path(work)
        data = root / "pgdata"
        socket = root / "socket"
        socket.mkdir(0o700)
        connection = ["-h", socket, "-p", "35435"]
        print(run("postgres", "--version").stdout.strip())
        run("initdb", "-D", data, "-U", "fixture_admin", "-A", "trust", "--no-locale", "-E", "UTF8")
        with (root / "postgres.log").open("w+") as log:
            server = subprocess.Popen(
                [args.pg_bin.resolve() / "postgres", "-D", data, "-h", "", "-k", socket, "-p", "35435"],
                env=env, stdout=log, stderr=log,
            )
            try:
                for _ in range(30):
                    if run("pg_isready", *connection, "-U", "fixture_admin", check=False).returncode == 0:
                        break
                    if server.poll() is not None:
                        raise RuntimeError("Temporary PostgreSQL stopped during startup")
                    time.sleep(0.15)
                else:
                    raise RuntimeError("Temporary PostgreSQL did not become ready")

                def sql(user, *options, db="oa_fixture", input=None):
                    return run("psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
                               *connection, "-U", user, "-d", db, *options, input=input)

                sql("fixture_admin", db="postgres", input="""
CREATE ROLE oa_fixture_owner LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE oa_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE DATABASE oa_fixture OWNER oa_fixture_owner;
""")
                owner = "oa_fixture_owner"
                verifier = source / "db/verification/stage03a_grant_execution_audit.sql"
                for version in range(1, 12):
                    migration, = (source / "db/oa").glob(f"V{version:03d}__*.sql")
                    sql(owner, "-f", migration)
                sql(owner, "-f", verifier)
                print("PASS opt-in absent on V011-only schema")

                migration, = (source / "db/oa").glob("V012__*.sql")
                sql(owner, "-f", migration)
                result = sql(owner, "-v", "oa_verify_v011_v012=on", "-f", verifier)
                expected = "PASS V011 to V012 projection, cursor, company scope, and tenant isolation"
                if expected not in result.stderr:
                    raise RuntimeError("Missing opt-in proof marker")
                print(expected)
                result = sql(owner, input="""
BEGIN;
SELECT set_config('oa.tenant_id', '3a110000-0000-4000-8000-000000000001', true);
SELECT count(*) FROM ops.audit_record;
SELECT set_config('oa.tenant_id', '3a110000-0000-4000-8000-000000000002', true);
SELECT count(*) FROM ops.audit_record;
ROLLBACK;
""").stdout.splitlines()
                if result[1::2] != ["0", "0"]:
                    raise RuntimeError("Audit fixtures survived rollback")
                print("PASS zero residual audit rows in both synthetic tenants")
            finally:
                if server.poll() is None:
                    server.terminate()
                server.wait(timeout=20)
                print("Stopped the private Unix-socket PostgreSQL cluster")


if __name__ == "__main__":
    main()
