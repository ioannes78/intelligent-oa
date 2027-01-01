"""Private, Unix-socket-only PM-04 ACL experiment with a disposable database."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

os.umask(0o077)
source = Path("/workspace/stage03a-source")
pg_root = Path("/workspace/stage03a-inputs/postgres17/usr/lib")
bin_dir = pg_root / "postgresql/17/bin"
pg_env = {**os.environ, "LD_LIBRARY_PATH": str(pg_root / "x86_64-linux-gnu")}
pilot = "11111111-0000-4000-8000-000000000001"
company = "11111111-0000-4000-8000-000000000010"
sister = "11111111-0000-4000-8000-000000000011"
other = "22222222-0000-4000-8000-000000000002"
reader = "pm04_fixture_reader"
executor = "pm04_fixture_executor"
database = "oa_stage03a_directory_fixture"


def process(*args, sql=None, allowed=True):
    run = subprocess.run([str(a) for a in args], input=sql, text=True, env=pg_env,
                         capture_output=True, timeout=30)
    if allowed and run.returncode:
        raise RuntimeError(run.stderr.strip())
    return run


def run_trial(socket_dir):
    def sql(user, statements, db=database, allowed=True):
        return process(bin_dir / "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
                       "-h", socket_dir, "-p", "35434", "-U", user, "-d", db,
                       sql=statements, allowed=allowed)

    sql("trial_admin", f"""
CREATE ROLE oa_directory_owner LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE oa_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE {reader} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE {executor} NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE DATABASE {database} OWNER oa_directory_owner;
""", "postgres")
    for version in range(1, 6):
        migration = next((source / "db/oa").glob(f"V{version:03d}__*.sql"))
        sql("oa_directory_owner", migration.read_text())
    sql("oa_directory_owner", (source / "qa/fixtures/stage03a_identity.sql").read_text())
    sql("trial_admin", f"""
BEGIN;
REVOKE CREATE,TEMPORARY ON DATABASE {database} FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA pm04_fixture;
REVOKE ALL ON SCHEMA pm04_fixture FROM PUBLIC;
GRANT USAGE ON SCHEMA iam TO {executor};
GRANT EXECUTE ON FUNCTION iam.current_tenant() TO {executor};
GRANT SELECT (tenant_id,id,name,state) ON iam.company TO {executor};
GRANT SELECT (tenant_id,company_id,id,name,state) ON iam.department TO {executor};
CREATE TABLE pm04_fixture.approval (
  singleton boolean PRIMARY KEY CHECK(singleton), tenant uuid NOT NULL,
  company uuid NOT NULL, valid_to timestamptz NOT NULL,
  allowed boolean NOT NULL, explicitly_denied boolean NOT NULL
);
INSERT INTO pm04_fixture.approval VALUES (true,'{pilot}','{company}',now()+interval '10 minutes',true,false);
GRANT USAGE ON SCHEMA pm04_fixture TO {reader},{executor};
GRANT SELECT ON pm04_fixture.approval TO {executor};
CREATE FUNCTION pm04_fixture.read_pilot()
RETURNS TABLE(kind text,id uuid,name text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET row_security = on
SET "oa.tenant_id" = '{pilot}'
AS $$
  WITH permitted AS (
    SELECT tenant, company FROM pm04_fixture.approval
    WHERE tenant = '{pilot}'::uuid AND company = '{company}'::uuid
      AND allowed AND NOT explicitly_denied AND statement_timestamp() < valid_to
  )
  SELECT 'COMPANY'::text,c.id,c.name::text
  FROM permitted p JOIN iam.company c ON (c.tenant_id,c.id) = (p.tenant,p.company)
  WHERE c.state='ACTIVE'
  UNION ALL
  SELECT 'DEPARTMENT'::text,d.id,d.name::text
  FROM permitted p JOIN iam.department d ON (d.tenant_id,d.company_id) = (p.tenant,p.company)
  JOIN iam.company c ON (c.tenant_id,c.id) = (p.tenant,p.company)
  WHERE d.state='ACTIVE' AND c.state='ACTIVE'
$$;
ALTER FUNCTION pm04_fixture.read_pilot() OWNER TO {executor};
REVOKE ALL ON FUNCTION pm04_fixture.read_pilot() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pm04_fixture.read_pilot() TO {reader};
COMMIT;
""")
    # Each psql call is a direct connection; no role-switching in the happy path.
    result = sql(reader, """
SELECT session_user=current_user AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
FROM pg_roles WHERE rolname=current_user;
SELECT NOT pg_has_role(p.rolowner,'MEMBER') AND prosecdef
FROM (SELECT proowner AS rolowner,prosecdef FROM pg_proc
      WHERE oid='pm04_fixture.read_pilot()'::regprocedure) p;
SELECT count(*)=2 AND bool_and(relrowsecurity AND relforcerowsecurity)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='iam' AND c.relname IN ('company','department');
""").stdout.splitlines()
    assert result == ["t", "t", "t"], result
    print("PASS direct login, isolated function owner, source FORCE RLS")
    for label, statement, role in [
        ("direct organization read", "SELECT name FROM iam.company;", reader),
        ("direct personnel read", "SELECT name FROM iam.person;", reader),
        ("direct organization update", "UPDATE iam.company SET name='forbidden' WHERE false;", reader),
        ("direct grant read", "SELECT * FROM pm04_fixture.approval;", reader),
        ("switch to execution role", f"SET ROLE {executor};", reader),
        ("existing PM-01 role cannot execute pilot function", "SELECT * FROM pm04_fixture.read_pilot();", "oa_runtime"),
    ]:
        output = sql(role, statement, allowed=False)
        assert output.returncode and "permission denied" in output.stderr, label
        print("PASS rejected", label)
    select = "SELECT kind,name FROM pm04_fixture.read_pilot() ORDER BY kind;"
    expected = ["COMPANY|Synthetic company A", "DEPARTMENT|Synthetic department A"]
    assert sql(reader, select).stdout.splitlines() == expected
    print("PASS fixed query yields only approved synthetic company/department")
    for label, route in [("sister company", f"company='{sister}'"), ("different tenant", f"tenant='{other}'"),
                          ("absent grant", "allowed=false"), ("explicit deny", "explicitly_denied=true"),
                          ("expired grant", "valid_to=statement_timestamp()")]:
        sql("trial_admin", f"UPDATE pm04_fixture.approval SET tenant='{pilot}',company='{company}',"
            "allowed=true,explicitly_denied=false,valid_to=now()+interval '10 minutes';")
        sql("trial_admin", f"UPDATE pm04_fixture.approval SET {route};")
        assert sql(reader, select).stdout.strip() == "", label
        print("PASS no projection for", label)
    sql("trial_admin", "UPDATE pm04_fixture.approval SET valid_to=now()+interval '10 minutes';")
    scoped = sql(reader, f"SET \"oa.tenant_id\"='{other}'; {select} SHOW \"oa.tenant_id\";").stdout.splitlines()
    assert scoped == [*expected, other], scoped
    print("PASS caller tenant label did not broaden query; prior label restored on exit")


def main():
    with tempfile.TemporaryDirectory(prefix="pm04-fixture-") as name:
        root = Path(name)
        cluster = root / "pgdata"
        socket_dir = root / "socket"
        socket_dir.mkdir(mode=0o700)
        process(bin_dir / "initdb", "-D", cluster, "-U", "trial_admin", "-A", "trust",
                "--no-locale", "-E", "UTF8")
        server = subprocess.Popen([str(bin_dir / "postgres"), "-D", str(cluster), "-h", "",
                                   "-k", str(socket_dir), "-p", "35434"], env=pg_env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(40):
                if (socket_dir / ".s.PGSQL.35434").exists():
                    break
                if server.poll() is not None:
                    raise RuntimeError("isolated PostgreSQL stopped during startup")
                time.sleep(.15)
            run_trial(socket_dir)
        finally:
            server.terminate()
            server.wait(timeout=20)
            print("Stopped temporary PostgreSQL")


if __name__ == "__main__":
    main()
