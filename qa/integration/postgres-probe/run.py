"""Stage 02-C synthetic loopback-only PostgreSQL/Flowable probe; no production data."""
import os, pwd, pathlib, secrets, socket, subprocess, tempfile
root=pathlib.Path(__file__).resolve().parents[3]
lab=root.parent/'oa-stage02c-tools/postgresql-lab'
bin=lab/'install/usr/lib/postgresql/17/bin'
share=lab/'install/usr/share/postgresql/17'
env=os.environ.copy()
env['LD_LIBRARY_PATH']=str(lab/'install/usr/lib/x86_64-linux-gnu')
evidence=lab/'evidence'
def run(args,**kw): return subprocess.run([str(x) for x in args],check=True,env=env,**kw)
with tempfile.TemporaryDirectory(prefix='pgprobe-',dir=lab) as tmp:
    tmp=pathlib.Path(tmp)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    data=tmp/'data'; password=secrets.token_hex(24)
    admin=secrets.token_hex(24); pwfile=tmp/'admin-password'; pwfile.write_text(admin+'\n'); pwfile.chmod(0o600)
    run([bin/'initdb','-D',data,'-L',share,'--auth-local=scram-sha-256','--pwfile='+str(pwfile),'--auth-host=scram-sha-256','--username='+pwd.getpwuid(os.getuid()).pw_name,'--locale=C.UTF-8','--encoding=UTF8'],stdout=subprocess.DEVNULL)
    # JIT is not needed for this probe, do not require optional LLVM code.
    try:
        run([bin/'pg_ctl','-D',data,'-l',evidence/'server.log','-o',f"-h 127.0.0.1 -p {port} -c unix_socket_directories='' -c jit=off -c max_connections=20 -c shared_buffers=32MB",'-w','start'])
        pwfile.unlink(); env['PGPASSWORD']=admin
        psql=[bin/'psql','-h','127.0.0.1','-p',str(port),'-d','postgres','-X','-v','ON_ERROR_STOP=1']
        run(psql+['-f',root/'qa/integration/postgres-probe/tenant-vector.sql'])
        run(psql,input=f"CREATE ROLE lab_flowable LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}';\nCREATE DATABASE lab_flowable OWNER lab_flowable;\n",text=True,stdout=subprocess.DEVNULL)
        env.pop('PGPASSWORD',None)
        env.update(OA_LAB_JDBC_URL=f'jdbc:postgresql://127.0.0.1:{port}/lab_flowable',OA_LAB_JDBC_USER='lab_flowable',OA_LAB_JDBC_PASSWORD=password)
        run(['bash',root/'scripts/dev/with-stage02c-maven.sh','-f',root/'qa/integration/flowable-probe/pom.xml','-Dtest=PostgresFlowableTransactionTest','test'],cwd=root,timeout=300)
    finally:
        if (data/'postmaster.pid').exists(): run([bin/'pg_ctl','-D',data,'-m','fast','-w','stop'])
