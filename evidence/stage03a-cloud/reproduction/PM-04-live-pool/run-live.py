"""Run the disposable independent-role PM-04 fixed-query evidence slice."""
from contextlib import ExitStack
from fixture_keycloak import identity
import hashlib
import os
import struct
import uuid
import zipfile
from pathlib import Path
import runpy
import secrets
import subprocess
import tempfile
import time

helper = runpy.run_path(str(Path(__file__).resolve().parent.parent / "pm04-pilot"/"acl-probe.py"))
process = helper["process"]
source, bin_dir, pg_env = (helper[k] for k in ("source", "bin_dir", "pg_env"))
source = Path("/workspace/stage03a-integration")
out = Path("/workspace/stage03a-inputs/offline-run-pm04-readiness/oa-server")
tools = Path("/workspace/stage03a-inputs")
java = tools / "build-tools/amazon-corretto-21.0.13.1.2-linux-x64/bin"
jar_file = out / "oa-bootstrap/target/oa-bootstrap-0.0.0-SNAPSHOT.jar"
code = Path(__file__).resolve().parent
def session_id(claims):
    digest = hashlib.sha256()
    for field in ("intelligent-oa:pm01:session:v1", claims["iss"], claims["sub"], claims["sid"]):
        data = field.encode()
        digest.update(struct.pack(">I", len(data)) + data)
    raw = bytearray(digest.digest()[:16])
    raw[6] = (raw[6] & 15) | 128
    raw[8] = (raw[8] & 63) | 128
    return uuid.UUID(bytes=bytes(raw))
db_name = "oa_pm04_fixed_pilot"
pw = secrets.token_hex(20)
reader_pw = secrets.token_hex(20)
keystore_pw = secrets.token_hex(20)

with tempfile.TemporaryDirectory(prefix="pm04-idp-") as name, ExitStack() as services:
    root = Path(name)
    shell = root/"socket"
    shell.mkdir(mode=0o700)
    with zipfile.ZipFile(jar_file) as jar:
        files = [name for name in jar.namelist() if name.startswith(("BOOT-INF/lib/", "BOOT-INF/classes/"))]
        jar.extractall(root, files)
    cp = os.pathsep.join((str(root), str(root/"BOOT-INF/classes"), str(root/"BOOT-INF/lib/*")))
    process(java/"javac","-cp",cp,"-d",root,code/"FixedDirectoryPilot.java",code/"DirectoryLoopback.java")
    cert, key = root/"server.crt", root/"server.key"
    process("openssl","req","-x509","-nodes","-newkey","rsa:2048","-days","1","-subj","/CN=PM04 fixture",
            "-addext","subjectAltName=IP:127.0.0.1","-keyout",key,"-out",cert)
    key.chmod(0o600)
    subprocess.run(["openssl","pkcs12","-export","-inkey",str(key),"-in",str(cert),"-out",str(root/"server.p12"),
                    "-passout","env:PM04_FIXTURE_KEYSTORE"],
                   env={**os.environ,"PM04_FIXTURE_KEYSTORE":keystore_pw}, check=True, capture_output=True)

    claims, other_claims = services.enter_context(identity(root, source, tools, java))

    cluster = root/"pgdata"
    process(bin_dir/"initdb","-D",cluster,"-U","trial_admin","-A","trust","--no-locale","-E","UTF8")
    (cluster/"pg_hba.conf").write_text("local all trial_admin trust\nlocal all oa_directory_owner trust\n"
        f"hostssl {db_name} oa_directory_owner 127.0.0.1/32 scram-sha-256\n"
        f"hostssl {db_name} pm04_reader 127.0.0.1/32 scram-sha-256\n")
    server=subprocess.Popen([str(bin_dir/"postgres"),"-D",str(cluster),"-h","127.0.0.1","-p","35436",
                "-k",str(shell),"-c","ssl=on","-c",f"ssl_cert_file={cert}","-c",f"ssl_key_file={key}"],
                env=pg_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def sql(user,stmt,database=db_name):
        return process(bin_dir/"psql","-X","-qAt","-v","ON_ERROR_STOP=1","-h",shell,"-p","35436",
                       "-U",user,"-d",database,sql=stmt)
    try:
        for n in range(40):
            if server.poll() is not None:
                raise RuntimeError("temporary TLS PostgreSQL did not start")
            if (shell/".s.PGSQL.35436").exists():
                ready=process(bin_dir/"pg_isready","-h",shell,"-p","35436",allowed=False)
                if ready.returncode==0:
                    break
            time.sleep(.15)
        sql("trial_admin",f"""CREATE ROLE oa_directory_owner LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS PASSWORD '{pw}';
CREATE ROLE oa_runtime LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
CREATE ROLE pm04_reader LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD '{reader_pw}';
CREATE ROLE pm04_executor NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
CREATE DATABASE {db_name} OWNER oa_directory_owner;""","postgres")
        for v in range(1,6):
            sql("oa_directory_owner",next((source/"db/oa").glob(f"V{v:03}__*.sql")).read_text())
        def bind_identity(sql_body):
            return sql_body.replace("https://fixture.invalid/realms/syn-one", claims["iss"]).replace(
                "'synthetic-one'", "'" + str(uuid.UUID(claims["sub"])) + "'").replace(
                "https://fixture.invalid/realms/syn-two", other_claims["iss"]).replace(
                "'synthetic-two'", "'" + str(uuid.UUID(other_claims["sub"])) + "'")
        for fixture in ("stage03a_identity.sql","stage03a_pm01_authority.sql"):
            sql("oa_directory_owner",bind_identity((source/"qa/fixtures"/fixture).read_text()))
        for t in ("11111111-0000-4000-8000-00000000000","22222222-0000-4000-8000-00000000000"):
            tenant=t+("1" if t.startswith("1") else "2")
            account, appointment=t[:-1]+"50",t[:-1]+"60"
            sql("oa_directory_owner",f"""
BEGIN;
SELECT set_config('oa.tenant_id','{tenant}',true);
INSERT INTO iam.context_session(tenant_id,id,account_id,appointment_id,account_epoch,tenant_epoch,
row_version,created_by,updated_by)
VALUES ('{tenant}','{session_id(claims if t.startswith("1") else other_claims)}','{account}','{appointment}',0,0,1,'{account}','{account}');
COMMIT;
""")
        sql("trial_admin",bind_identity((code.parent / "parallel-pm04/fixed-pilot.sql").read_text()))
        denied=(
            "SELECT name FROM iam.company",
            "SELECT name FROM iam.person",
            "SELECT * FROM pm04_fixture.pilot_grant",
            "SELECT * FROM pm04_fixture.continuation",
            "UPDATE iam.company SET name='denied' WHERE false",
            "SET ROLE pm04_executor",
        )
        for statement in denied:
            outcome = subprocess.run([str(bin_dir/"psql"),"-X","-qAt","-v","ON_ERROR_STOP=1",
                "-h","127.0.0.1","-p","35436","-U","pm04_reader","-d",db_name],
                input=statement+";\n",text=True,capture_output=True,timeout=8,
                env={**pg_env,"PGPASSWORD":reader_pw,"PGSSLROOTCERT":str(cert),"PGSSLMODE":"verify-full"})
            if outcome.returncode==0 or "permission denied" not in outcome.stderr:
                raise RuntimeError("Missing expected ACL denial: "+statement)
            print("PASS blocked direct reader action: "+statement,flush=True)
        subprocess.run([str(java/"java"),"-cp",cp,
                       "internal.intelligentoa.bootstrap.pm01.DirectoryLoopback",str(root)],
                       env={**os.environ,"PM04_FIXTURE_OWNER":pw,"PM04_FIXTURE_READER":reader_pw,"PM04_FIXTURE_KEYSTORE":keystore_pw},check=True,timeout=45)
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=15)
        print("Stopped temporary localhost PostgreSQL and removed fixture on exit")
