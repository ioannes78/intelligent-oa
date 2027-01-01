"""Disposes of a single localhost TLS PostgreSQL integration fixture after testing."""
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import tempfile
import time

helper = runpy.run_path(str(Path(__file__).with_name("acl-probe.py")))
process = helper["process"]
source, bin_dir, pg_env = (helper[k] for k in ("source", "bin_dir", "pg_env"))
out = Path("/workspace/stage03a-inputs/offline-run-03/oa-server")
tools = Path("/workspace/stage03a-inputs")
java = tools / "build-tools/amazon-corretto-21.0.13.1.2-linux-x64/bin"
jars = [next((out/f"oa-{m}/target").glob("*.jar"))
        for m in ("organization","identity","common","authorization","audit")]
jars.extend((tools/"m2/org/postgresql/postgresql").glob("*/*.jar"))
code = Path(__file__).with_name("DirectoryJdbcPilot.java")
args_cp = os.pathsep.join(map(str,jars))
db_name = "oa_stage03a_directory_fixture"
pw = secrets.token_hex(20)

with tempfile.TemporaryDirectory(prefix="pm04-jdbc-") as name:
    root = Path(name)
    shell = root/"socket"
    shell.mkdir(mode=0o700)
    process(java/"javac","-cp",args_cp,"-d",root,code)
    cert, key = root/"server.crt", root/"server.key"
    process("openssl","req","-x509","-nodes","-newkey","rsa:2048","-days","1","-subj","/CN=PM04 fixture",
            "-addext","subjectAltName=IP:127.0.0.1","-keyout",key,"-out",cert)
    key.chmod(0o600)
    cluster = root/"pgdata"
    process(bin_dir/"initdb","-D",cluster,"-U","trial_admin","-A","trust","--no-locale","-E","UTF8")
    (cluster/"pg_hba.conf").write_text("local all trial_admin trust\nlocal all oa_directory_owner trust\n"
        f"hostssl {db_name} oa_directory_owner 127.0.0.1/32 scram-sha-256\n")
    server=subprocess.Popen([str(bin_dir/"postgres"),"-D",str(cluster),"-h","127.0.0.1","-p","35435",
                "-k",str(shell),"-c","ssl=on","-c",f"ssl_cert_file={cert}","-c",f"ssl_key_file={key}"],
                env=pg_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def sql(user,stmt,database=db_name):
        return process(bin_dir/"psql","-X","-qAt","-v","ON_ERROR_STOP=1","-h",shell,"-p","35435",
                       "-U",user,"-d",database,sql=stmt)
    try:
        for n in range(40):
            if server.poll() is not None:
                raise RuntimeError("temporary TLS PostgreSQL did not start")
            if (shell/".s.PGSQL.35435").exists():
                ready=process(bin_dir/"pg_isready","-h",shell,"-p","35435",allowed=False)
                if ready.returncode==0:
                    break
            time.sleep(.15)
        sql("trial_admin",f"""CREATE ROLE oa_directory_owner LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS PASSWORD '{pw}';
CREATE ROLE oa_runtime LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
CREATE DATABASE {db_name} OWNER oa_directory_owner;""","postgres")
        for v in range(1,6):
            sql("oa_directory_owner",next((source/"db/oa").glob(f"V{v:03}__*.sql")).read_text())
        for fixture in ("stage03a_identity.sql","stage03a_pm01_authority.sql"):
            sql("oa_directory_owner",(source/"qa/fixtures"/fixture).read_text())
        for t in ("11111111-0000-4000-8000-00000000000","22222222-0000-4000-8000-00000000000"):
            tenant=t+("1" if t.startswith("1") else "2")
            account, appointment=t[:-1]+"50",t[:-1]+"60"
            sql("oa_directory_owner",f"""
BEGIN;
SELECT set_config('oa.tenant_id','{tenant}',true);
INSERT INTO iam.context_session(tenant_id,id,account_id,appointment_id,account_epoch,tenant_epoch,
row_version,created_by,updated_by)
VALUES ('{tenant}','bd2bfd2d-bc95-4a81-8e66-e930d48043b9','{account}','{appointment}',0,0,1,'{account}','{account}');
COMMIT;
""")
        sql("oa_directory_owner","""
CREATE SCHEMA pm04_fixture;
REVOKE ALL ON SCHEMA pm04_fixture FROM PUBLIC;
CREATE TABLE pm04_fixture.approval(
  tenant_id uuid NOT NULL, company_id uuid NOT NULL, appointment_id uuid NOT NULL,
  action text NOT NULL, role_version uuid NOT NULL, rule_version uuid NOT NULL,
  revision bigint NOT NULL, valid_from timestamptz NOT NULL, valid_to timestamptz NOT NULL,
  granted boolean NOT NULL, explicitly_denied boolean NOT NULL
);
ALTER TABLE pm04_fixture.approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE pm04_fixture.approval FORCE ROW LEVEL SECURITY;
CREATE POLICY trial_tenant ON pm04_fixture.approval
  USING (tenant_id=iam.current_tenant()) WITH CHECK (tenant_id=iam.current_tenant());
BEGIN;
SELECT set_config('oa.tenant_id','11111111-0000-4000-8000-000000000001',true);
INSERT INTO pm04_fixture.approval VALUES(
 '11111111-0000-4000-8000-000000000001','11111111-0000-4000-8000-000000000010',
 '11111111-0000-4000-8000-000000000060','org.read',
 '11111111-0000-4000-8000-0000000000ee','11111111-0000-4000-8000-0000000000ef',
 1,now()-interval '1 minute',now()+interval '10 minutes',true,false);
COMMIT;
""")
        subprocess.run([str(java/"java"),"-cp",str(root)+os.pathsep+args_cp,
                       "internal.intelligentoa.organization.DirectoryJdbcPilot",str(cert)],
                       env={**os.environ,"STAGE03A_PILOT_PASSWORD":pw},check=True,timeout=35)
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=15)
        print("Stopped temporary localhost PostgreSQL and removed fixture on exit")
