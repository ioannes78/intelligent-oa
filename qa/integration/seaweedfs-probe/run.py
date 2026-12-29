"""Disposable SeaweedFS + PostgreSQL/S3 PoC, synthetic files only, no real signing/sealing."""
import random,os,sys,pathlib,subprocess,tempfile,secrets,socket,signal,time,json,pwd,hashlib,urllib.request as ur,urllib.error as ue
root=pathlib.Path(__file__).resolve().parents[3]; tools=root.parent/'oa-stage02c-tools';lab=tools/'seaweedfs-lab'; pg=tools/'postgresql-lab/install'; pgbin=pg/'usr/lib/postgresql/17/bin'
sys.path.insert(0,str(lab/'install/python'))
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError,EndpointConnectionError
from botocore import UNSIGNED
env=os.environ.copy();env['LD_LIBRARY_PATH']=str(pg/'usr/lib/x86_64-linux-gnu')
def run(a,**kw):return subprocess.run([str(x) for x in a],env=env,check=True,**kw)
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def private(p,s):p.write_text(s);p.chmod(0o600)
def sha(b):return hashlib.sha256(b).hexdigest()
def check(name,cond):assert cond,name;print(name+': PASS',flush=True)
def denied(fn):
    try:fn()
    except ClientError as e:return e.response['ResponseMetadata']['HTTPStatusCode']==403
    return False
# Minimal valid synthetic PDF, no real contract or signature.
def pdf(label):
    stream=f'BT /F1 16 Tf 40 760 Td ({label}) Tj ET'.encode()
    obj=[b'<< /Type /Catalog /Pages 2 0 R >>',b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',b'<< /Length '+str(len(stream)).encode()+b' >>\nstream\n'+stream+b'\nendstream']
    b=b'%PDF-1.4\n'; offs=[]
    for i,o in enumerate(obj,1):offs.append(len(b));b+=f'{i} 0 obj\n'.encode()+o+b'\nendobj\n'
    xref=len(b);b+=b'xref\n0 6\n0000000000 65535 f \n'+b''.join(f'{o:010d} 00000 n \n'.encode() for o in offs)+f'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode();return b
with tempfile.TemporaryDirectory(prefix='s3probe-',dir=lab) as tmp:
    tmp=pathlib.Path(tmp);home=tmp/'home';home.mkdir(mode=0o700);data=tmp/'data';data.mkdir(mode=0o700)
    pgdata=tmp/'pg';pgport=port()
    # Standard SeaweedFS HTTP + 10000 gRPC addressing.
    reserved={pgport}
    def port_pair():
        for n in random.sample(range(15000,25000),100):
            if reserved.intersection((n,n+10000)):continue
            try:
                with socket.socket() as a,socket.socket() as b:
                    a.bind(('127.0.0.1',n));b.bind(('127.0.0.1',n+10000))
                reserved.update((n,n+10000));return n,n+10000
            except OSError:continue
        raise RuntimeError('no free loopback port pair')
    master,mg=port_pair();volume,vg=port_pair();filer,fg=port_pair();s3port,sg=port_pair()
    for part in ('master','volume','filer'):(data/part).mkdir()
    endpoint=f'http://127.0.0.1:{s3port}';keys={n:(secrets.token_hex(10),secrets.token_hex(24)) for n in ('admin','a','b','archive')}
    cfg=tmp/'s3.json'
    grants={'admin':['Admin','Read','Write','List','Tagging'],'a':['Read:oa-tenant-a','Write:oa-tenant-a','List:oa-tenant-a','Read:oa-archive-a','List:oa-archive-a'],'b':['Read:oa-tenant-b','Write:oa-tenant-b','List:oa-tenant-b'],'archive':['Read:oa-archive-a','Write:oa-archive-a','List:oa-archive-a']}
    private(cfg,json.dumps({'identities':[{'name':n,'credentials':[{'accessKey':k[0],'secretKey':k[1]}],'actions':grants[n]} for n,k in keys.items()]}))
    adminpw=secrets.token_hex(24);dbpw=secrets.token_hex(24);owner=pwd.getpwuid(os.getuid()).pw_name
    private(tmp/'pg-password',adminpw+'\n')
    def sql(s,user='oa_file',pw=dbpw,db='oa_file'):
        return subprocess.run([str(pgbin/'psql'),'-h','127.0.0.1','-p',str(pgport),'-U',user,'-d',db,'-X','-A','-t','-v','ON_ERROR_STOP=1'],input=s,text=True,capture_output=True,check=True,env=env|{'PGPASSWORD':pw}).stdout.strip()
    def client(identity):
        k=keys.get(identity,('unknown','invalid'))
        return boto3.client('s3',endpoint_url=endpoint,region_name='us-east-1',aws_access_key_id=k[0],aws_secret_access_key=k[1],config=Config(signature_version=UNSIGNED if identity=='anonymous' else 's3v4',s3={'addressing_style':'path'},proxies={},connect_timeout=2,read_timeout=45,retries={'total_max_attempts':1},request_checksum_calculation='when_required',response_checksum_validation='when_required'))
    def fetch(c,bucket,key,**kw):return c.get_object(Bucket=bucket,Key=key,**kw)['Body'].read()
    def put(c,bucket,key,b,**kw):return c.put_object(Bucket=bucket,Key=key,Body=b,Metadata={'sha256':sha(b)},**kw)
    processes=[];log=None
    def start():
        global log
        log=(lab/'evidence/weed.log').open('a')
        def launch(name,http,grpc,extra):
            args=[str(lab/'install/weed'),name,'-ip=127.0.0.1','-ip.bind=127.0.0.1',f'-port={http}',f'-port.grpc={grpc}',*extra]
            proc=subprocess.Popen(args,cwd=tmp,env=env|{'HOME':str(home),'XDG_CONFIG_HOME':str(home),'GOMAXPROCS':'4'},stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            processes.append(proc)
            deadline=time.monotonic()+40
            while time.monotonic()<deadline:
                if proc.poll() is not None:raise RuntimeError(name+' exited; see evidence log')
                try:
                    with socket.create_connection(('127.0.0.1',http),timeout=.5):pass
                    return
                except OSError:time.sleep(.5)
            raise RuntimeError(name+' startup timeout')
        launch('master',master,mg,[f'-mdir={data/"master"}','-peers=none','-volumeSizeLimitMB=64'])
        time.sleep(2)
        launch('volume',volume,vg,[f'-master=127.0.0.1:{master}',f'-dir={data/"volume"}','-max=32','-minFreeSpace=1','-preStopSeconds=0'])
        launch('filer',filer,fg,[f'-master=127.0.0.1:{master}',f'-defaultStoreDir={data/"filer"}','-saveToFilerLimit=0'])
        launch('s3',s3port,sg,[f'-filer=127.0.0.1:{filer}',f'-config={cfg}','-iam=false','-port.iceberg=0','-port.lance=0','-preStopSeconds=0'])
        deadline=time.monotonic()+40
        while time.monotonic()<deadline:
            if any(p.poll() is not None for p in processes):raise RuntimeError('weed component exited')
            try:client('admin').list_buckets();time.sleep(15);return
            except (EndpointConnectionError,ClientError):time.sleep(1)
        raise RuntimeError('S3 startup timeout')
    def stop():
        global log
        while processes:
            proc=processes.pop()
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGTERM)
                try:proc.wait(timeout=15)
                except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
        if log:log.close();log=None
    try:
        run([pgbin/'initdb','-D',pgdata,'-L',pg/'usr/share/postgresql/17','--auth-local=scram-sha-256','--pwfile='+str(tmp/'pg-password'),'--auth-host=scram-sha-256','--username='+owner,'--locale=C.UTF-8','--encoding=UTF8'],stdout=subprocess.DEVNULL)
        run([pgbin/'pg_ctl','-D',pgdata,'-l',lab/'evidence/pg.log','-o',f"-h 127.0.0.1 -p {pgport} -c unix_socket_directories='' -c jit=off -c max_connections=20 -c shared_buffers=32MB",'-w','start'])
        (tmp/'pg-password').unlink()
        sql(f"CREATE ROLE oa_file LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{dbpw}'; CREATE DATABASE oa_file OWNER {owner};",user=owner,pw=adminpw,db='postgres')
        # Owner is separate from the simulated application role; FORCE RLS and no default tenant context.
        sql("CREATE TABLE file_version(tenant_id text,doc_id text,version int, bucket text,object_key text,sha256 text CHECK(length(sha256)=64),size_bytes bigint CHECK(size_bytes>0),state text CHECK(state IN ('draft','archived')), PRIMARY KEY(tenant_id,doc_id,version),UNIQUE(bucket,object_key)); ALTER TABLE file_version ENABLE ROW LEVEL SECURITY; ALTER TABLE file_version FORCE ROW LEVEL SECURITY; CREATE POLICY tenant_scope ON file_version USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK(tenant_id=current_setting('app.tenant_id',true)); GRANT SELECT, INSERT ON file_version TO oa_file;",user=owner,pw=adminpw)
        start();a=client('a');b=client('b');arc=client('archive');adm=client('admin')
        check('FS01 actual S3 discovery',adm.list_buckets()['ResponseMetadata']['HTTPStatusCode']==200)
        listening=subprocess.check_output(['ss','-ltn'],text=True)
        for portnum in (pgport,master,volume,filer,s3port,mg,vg,fg,sg):
            matches=[x.split()[3] for x in listening.splitlines()[1:] if len(x.split())>4 and x.split()[3].endswith(':'+str(portnum))]
            assert matches and all(x.startswith(('127.0.0.1:','[::1]:')) for x in matches),(portnum,matches)
        check('FS02 data and grpc loopback listeners',True)
        for bucket in ('oa-tenant-a','oa-tenant-b','oa-archive-a'):adm.create_bucket(Bucket=bucket)
        if os.environ.get('OA_STAGE02C_PIPELINE_ONLY')!='1':
            put(b,'oa-tenant-b','private',b'private-synthetic')
            pydata=b'synthetic-python-object';put(a,'oa-tenant-a','interop/python',pydata)
            env.update(OA_S3_ENDPOINT=endpoint,OA_S3_KEY=keys['a'][0],OA_S3_SECRET=keys['a'][1],OA_S3_PY_SHA=sha(pydata),AWS_REQUEST_CHECKSUM_CALCULATION='WHEN_REQUIRED',AWS_RESPONSE_CHECKSUM_VALIDATION='WHEN_REQUIRED')
            run(['bash',root/'scripts/dev/with-stage02c-maven.sh','-f',root/'qa/integration/seaweedfs-probe/pom.xml','test'],cwd=root,timeout=240)
            javadata=fetch(a,'oa-tenant-a','interop/java')
            check('FS03 Java Python upload download',javadata==b'synthetic-java-object')
            check('FS04 SHA256 integrity and metadata',a.head_object(Bucket='oa-tenant-a',Key='interop/java')['Metadata']['sha256']==sha(javadata))
            check('FS05 anonymous access denied',denied(lambda:fetch(client('anonymous'),'oa-tenant-a','interop/python')))
            check('FS06 invalid credentials denied',denied(lambda:fetch(client('unknown'),'oa-tenant-a','interop/python')))
            check('FS07 tenant A read B denied',denied(lambda:fetch(a,'oa-tenant-b','private')))
            check('FS08 tenant B write A denied',denied(lambda:put(b,'oa-tenant-a','forbidden',b'not-authorized')))
            check('FS09 cross tenant list denied',denied(lambda:b.list_objects_v2(Bucket='oa-tenant-a')))
            original=pdf('Synthetic contract draft');scan=pdf('Synthetic scan stand-in - not a real seal')
            adm.put_bucket_versioning(Bucket='oa-tenant-a',VersioningConfiguration={'Status':'Enabled'})
            assert adm.get_bucket_versioning(Bucket='oa-tenant-a')['Status']=='Enabled'
            v1=put(a,'oa-tenant-a','native/version-test',original,ContentType='application/pdf')['VersionId']
            v2=put(a,'oa-tenant-a','native/version-test',scan,ContentType='application/pdf')['VersionId']
            check('FS10 native S3 versions retain old and new bytes',v1!=v2 and fetch(a,'oa-tenant-a','native/version-test',VersionId=v1)==original and fetch(a,'oa-tenant-a','native/version-test',VersionId=v2)==scan)
            key1='contracts/a01/v1.pdf';key2='contracts/a01/v2-scan.pdf'
            put(a,'oa-tenant-a',key1,original,ContentType='application/pdf')
            put(arc,'oa-archive-a',key2,scan,ContentType='application/pdf')
            # Verify objects before recording business facts. Fixed synthetic keys only.
            assert sha(fetch(a,'oa-tenant-a',key1))==sha(original) and sha(fetch(a,'oa-archive-a',key2))==sha(scan)
            sql(f"BEGIN; SET LOCAL app.tenant_id='A'; INSERT INTO file_version VALUES ('A','a01',1,'oa-tenant-a','{key1}','{sha(original)}',{len(original)},'draft'),('A','a01',2,'oa-archive-a','{key2}','{sha(scan)}',{len(scan)},'archived'); COMMIT;")
            sql(f"BEGIN; SET LOCAL app.tenant_id='B'; INSERT INTO file_version VALUES ('B','b01',1,'oa-tenant-b','private','{sha(b'private-synthetic')}',17,'draft'); COMMIT;")
            row=sql("BEGIN; SET LOCAL app.tenant_id='A'; SELECT version||':'||state||':'||sha256 FROM file_version ORDER BY version; COMMIT;")
            check('FS11 verified object and version metadata association',f'1:draft:{sha(original)}' in row and f'2:archived:{sha(scan)}' in row)
            check('FS12 PostgreSQL RLS excludes other tenant',sql("BEGIN; SET LOCAL app.tenant_id='A'; SELECT count(*) FROM file_version WHERE tenant_id='B'; COMMIT;").splitlines()[-2]=='0')
            check('FS13 metadata default deny without context',sql("SELECT count(*) FROM file_version;")=='0')
            check('FS14 tenant cannot overwrite archived scan',denied(lambda:put(a,'oa-archive-a',key2,b'overwrite')))
            check('FS15 tenant cannot delete archived scan',denied(lambda:a.delete_object(Bucket='oa-archive-a',Key=key2)))
            check('FS16 archive is readable by assigned tenant not B',fetch(a,'oa-archive-a',key2)==scan and denied(lambda:fetch(b,'oa-archive-a',key2)))
            stop();start();a=client('a')
            check('FS17 files and native previous version survive restart',fetch(a,'oa-tenant-a',key1)==original and fetch(a,'oa-archive-a',key2)==scan and fetch(a,'oa-tenant-a','native/version-test',VersionId=v1)==original)
            check('FS18 archived file SHA256 matches persisted metadata after restart',sha(fetch(a,'oa-archive-a',key2))==sha(scan) and sha(scan) in sql("BEGIN; SET LOCAL app.tenant_id='A'; SELECT sha256 FROM file_version WHERE state='archived'; COMMIT;"))
            check('FS19 archive permission survives restart',denied(lambda:put(a,'oa-archive-a',key2,b'overwrite')))
        if os.environ.get('OA_STAGE02C_INTEGRATED')=='1':
            aipw=secrets.token_hex(24)
            sql(f"CREATE ROLE oa_ai LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{aipw}'; CREATE DATABASE oa_ai OWNER {owner};",user=owner,pw=adminpw,db='postgres')
            env.update(OA_AI_PGPORT=str(pgport),OA_AI_DBPW=aipw,OA_AI_ADMINPW=adminpw,OA_AI_ADMIN=owner,OA_PSQL=str(pgbin/'psql'),OA_S3_ENDPOINT=endpoint,OA_S3_KEY=keys['a'][0],OA_S3_SECRET=keys['a'][1])
            run(['python',root/'qa/integration/agent-probe/run.py'],cwd=root,timeout=400)
    finally:
        stop()
        if (pgdata/'postmaster.pid').exists():run([pgbin/'pg_ctl','-D',pgdata,'-m','fast','-w','stop'])
