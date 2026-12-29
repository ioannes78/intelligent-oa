"""Isolated real RabbitMQ + PostgreSQL delivery PoC, synthetic events only."""
import os, pathlib, pwd, secrets, socket, subprocess, tempfile, time, signal, sys
root=pathlib.Path(__file__).resolve().parents[3]
tools=root.parent/'oa-stage02c-tools'
lab=tools/'rabbitmq-lab'
rabbit=lab/'install/rabbitmq_server-4.4.2'
erl=lab/'install/usr/lib/erlang'
pg=tools/'postgresql-lab/install'
pgbin=pg/'usr/lib/postgresql/17/bin'
sys.path.insert(0,str(lab/'install/python'))
import pika
env=os.environ.copy()
env['LD_LIBRARY_PATH']=str(pg/'usr/lib/x86_64-linux-gnu')
def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); return s.getsockname()[1]
def run(args,**kw): return subprocess.run([str(x) for x in args],env=env,check=True,**kw)
def check(name,condition):
    assert condition,name
    print(name+': PASS',flush=True)
def private(path,content):
    path.write_text(content); path.chmod(0o600)
def publish(channel,queue,mid,body=b'synthetic-event'):
    channel.basic_publish(exchange='',routing_key=queue,body=body,properties=pika.BasicProperties(message_id=mid,delivery_mode=2,content_type='text/plain'),mandatory=True)
def get(channel,q,timeout=10):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        m,p,b=channel.basic_get(q,auto_ack=False)
        if m: return m,p,b
        time.sleep(.15)
    raise AssertionError('no message in '+q)
with tempfile.TemporaryDirectory(prefix='mqprobe-',dir=lab) as tmp:
    tmp=pathlib.Path(tmp); data=tmp/'pg'; home=tmp/'home'; home.mkdir(mode=0o700)
    pgport,amqpport,epmdport,distport=[port() for _ in range(4)]
    assert len({pgport,amqpport,epmdport,distport})==4
    password=secrets.token_hex(24); admin=secrets.token_hex(24); dbpw=secrets.token_hex(24)
    private(home/'.erlang.cookie',secrets.token_hex(24)); (home/'.erlang.cookie').chmod(0o400)
    private(tmp/'pg-password',admin+'\n')
    conf=tmp/'rabbitmq.conf'
    private(conf,f'''listeners.tcp.1 = 127.0.0.1:{amqpport}
distribution.listener.interface = 127.0.0.1
distribution.listener.port_range.min = {distport}
distribution.listener.port_range.max = {distport}
default_user = oa_lab
default_pass = {password}
default_vhost = oa_lab
vm_memory_high_watermark.absolute = 512MiB
disk_free_limit.absolute = 100MB
''')
    qenv=env|{'PATH':str(erl/'bin')+':'+env['PATH'],'HOME':str(home),'ERL_EPMD_PORT':str(epmdport),'ERL_EPMD_ADDRESS':'127.0.0.1','RABBITMQ_NODENAME':'oa_lab@localhost','RABBITMQ_NODE_PORT':str(amqpport),'RABBITMQ_DIST_PORT':str(distport),'RABBITMQ_CONFIG_FILE':str(conf),'RABBITMQ_MNESIA_BASE':str(tmp/'mnesia'),'RABBITMQ_LOG_BASE':str(tmp/'logs'),'RABBITMQ_PID_FILE':str(tmp/'rabbit.pid'),'RABBITMQ_ENABLED_PLUGINS_FILE':str(tmp/'plugins'),'RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS':'+S 2:2 +A 4 -kernel inet_dist_use_interface {127,0,0,1}','RABBITMQ_CTL_ERL_ARGS':'+S 1:1 +A 2 -kernel inet_dist_use_interface {127,0,0,1}'}
    private(tmp/'plugins','[].\n')
    def connect():
        return pika.BlockingConnection(pika.ConnectionParameters('127.0.0.1',amqpport,'oa_lab',pika.PlainCredentials('oa_lab',password),connection_attempts=1,socket_timeout=2,stack_timeout=4,heartbeat=15,blocked_connection_timeout=10))
    proc=None; epmd=None; serverlog=None
    def start():
        global proc,serverlog
        serverlog=(lab/'evidence/broker.log').open('a')
        proc=subprocess.Popen([str(rabbit/'sbin/rabbitmq-server')],env=qenv,stdout=serverlog,stderr=subprocess.STDOUT,start_new_session=True)
        deadline=time.monotonic()+80
        while time.monotonic()<deadline:
            if proc.poll() is not None: raise RuntimeError('rabbitmq exited, see broker.log')
            try:
                c=connect();c.close();return
            except (pika.exceptions.AMQPConnectionError,OSError): time.sleep(1)
        raise RuntimeError('broker startup timeout')
    def stop():
        global proc,serverlog
        if proc is not None and proc.poll() is None:
            # Signal the isolated process group only; no host services or package manager.
            os.killpg(proc.pid,signal.SIGTERM)
            try: proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid,signal.SIGKILL);proc.wait()
        if serverlog: serverlog.close();serverlog=None
        proc=None
    def sql(s,db='oa_lab',user='oa_lab',pw=dbpw):
        return subprocess.run([str(pgbin/'psql'),'-h','127.0.0.1','-p',str(pgport),'-d',db,'-U',user,'-X','-A','-t','-v','ON_ERROR_STOP=1'],input=s,text=True,capture_output=True,check=True,env=env|{'PGPASSWORD':pw}).stdout.strip()
    def relay(mid,ch,mark=True):
        if sql(f"SELECT count(*) FROM lab_outbox WHERE id='{mid}' AND sent=false;")!='1': return False
        publish(ch,'events',mid)
        if mark: sql(f"UPDATE lab_outbox SET sent=true WHERE id='{mid}';")
        return True
    def process(ch,m,props,ack=True):
        # Only fixed synthetic IDs are accepted in this probe. No production SQL interpolation.
        mid=props.message_id; assert mid in ('e01','e02')
        sql(f"BEGIN; WITH first AS (INSERT INTO lab_inbox VALUES ('worker','{mid}') ON CONFLICT DO NOTHING RETURNING event_id) INSERT INTO lab_effect SELECT event_id FROM first; COMMIT;")
        if ack: ch.basic_ack(m.delivery_tag)
    try:
        run([pgbin/'initdb','-D',data,'-L',pg/'usr/share/postgresql/17','--auth-local=scram-sha-256','--pwfile='+str(tmp/'pg-password'),'--auth-host=scram-sha-256','--username='+pwd.getpwuid(os.getuid()).pw_name,'--locale=C.UTF-8','--encoding=UTF8'],stdout=subprocess.DEVNULL)
        run([pgbin/'pg_ctl','-D',data,'-l',lab/'evidence/pg.log','-o',f"-h 127.0.0.1 -p {pgport} -c unix_socket_directories='' -c jit=off -c max_connections=20 -c shared_buffers=32MB",'-w','start'])
        (tmp/'pg-password').unlink()
        sql(f"CREATE ROLE oa_lab LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{dbpw}'; CREATE DATABASE oa_lab OWNER oa_lab;",db='postgres',user=pwd.getpwuid(os.getuid()).pw_name,pw=admin)
        sql("CREATE TABLE lab_fact(id text PRIMARY KEY); CREATE TABLE lab_outbox(id text PRIMARY KEY REFERENCES lab_fact(id),sent boolean NOT NULL DEFAULT false); CREATE TABLE lab_inbox(consumer text,event_id text, PRIMARY KEY(consumer,event_id)); CREATE TABLE lab_effect(event_id text PRIMARY KEY);")
        epmd=subprocess.Popen([str(erl/'bin/epmd'),'-address','127.0.0.1','-port',str(epmdport)],env=qenv,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT,start_new_session=True)
        start()
        c=connect();ch=c.channel();ch.confirm_delivery()
        check('MQ01 real broker AMQP connection',c.is_open)
        # Verify loopback binding on broker data, distribution, EPMD and PG ports.
        listens=subprocess.check_output(['ss','-ltn'],text=True)
        for p in (amqpport,epmdport,distport,pgport):
            lines=[x.split()[3] for x in listens.splitlines()[1:] if len(x.split())>4 and x.split()[3].endswith(':'+str(p))]
            assert lines and all(x.startswith(('127.0.0.1:','[::1]:')) for x in lines),(p,lines)
        check('MQ02 all test network listeners loopback',True)
        for q in ('python-to-java','java-to-python','events','dead','retry-done'): ch.queue_declare(q,durable=True)
        publish(ch,'python-to-java','py-01',b'python synthetic event')
        env.update(OA_AMQP_PORT=str(amqpport),OA_AMQP_PASSWORD=password)
        run(['bash',root/'scripts/dev/with-stage02c-maven.sh','-f',root/'qa/integration/rabbitmq-probe/pom.xml','test'],cwd=root,timeout=180)
        c.process_data_events()
        m,p,b=get(ch,'java-to-python'); check('MQ03 Java Python bidirectional delivery',p.message_id=='java-01' and b==b'java synthetic event');ch.basic_ack(m.delivery_tag)
        try: publish(ch,'not-a-real-destination','bad-route')
        except pika.exceptions.UnroutableError: check('MQ04 mandatory unroutable rejection',True)
        else: raise AssertionError('unroutable message accepted')
        sql("BEGIN; INSERT INTO lab_fact VALUES ('rollback'); INSERT INTO lab_outbox(id) VALUES ('rollback'); ROLLBACK;")
        check('MQ05 business and outbox rollback',sql("SELECT count(*) FROM lab_outbox;")=='0' and sql("SELECT count(*) FROM lab_fact;")=='0')
        sql("BEGIN; INSERT INTO lab_fact VALUES ('e01'); INSERT INTO lab_outbox(id) VALUES ('e01'); COMMIT;")
        check('MQ06 committed outbox pending',sql("SELECT count(*) FROM lab_outbox WHERE sent=false;")=='1')
        # Producer crash window: confirmed publish, no DB sent flag, then retry.
        assert relay('e01',ch,mark=False)
        check('MQ07 confirm-before-mark duplicate window',sql("SELECT count(*) FROM lab_outbox WHERE sent=false;")=='1')
        assert relay('e01',ch)
        check('MQ08 confirm then sent marker',sql("SELECT count(*) FROM lab_outbox WHERE sent=true;")=='1')
        m,p,b=get(ch,'events');process(ch,m,p,ack=False); c.close() # commit-before-ack disconnect
        c=connect();ch=c.channel();ch.confirm_delivery()
        m,p,b=get(ch,'events');check('MQ09 unacked message redelivered',m.redelivered and p.message_id=='e01');process(ch,m,p)
        m,p,b=get(ch,'events');process(ch,m,p)
        check('MQ10 Inbox dedup prevents second effect',sql("SELECT count(*) FROM lab_inbox;")=='1' and sql("SELECT count(*) FROM lab_effect;")=='1')
        # Bounded retry: dead-letter to retry queue, TTL dead-letters back; final explicit DLQ.
        ch.queue_declare('retry-wait',durable=True,arguments={'x-message-ttl':500,'x-dead-letter-exchange':'','x-dead-letter-routing-key':'retry-done'})
        ch.queue_declare('work-fails',durable=True,arguments={'x-dead-letter-exchange':'','x-dead-letter-routing-key':'retry-wait'})
        publish(ch,'work-fails','poison')
        m,p,b=get(ch,'work-fails');ch.basic_nack(m.delivery_tag,requeue=False)
        m,p,b=get(ch,'retry-done');check('MQ11 TTL retry and x-death',p.message_id=='poison' and bool(p.headers.get('x-death')))
        publish(ch,'dead','poison',b);ch.basic_ack(m.delivery_tag)
        m,p,b=get(ch,'dead');check('MQ12 retry exhaustion DLQ',p.message_id=='poison');ch.basic_ack(m.delivery_tag)
        # Persistent confirm before restart; another committed outbox cannot publish while down.
        publish(ch,'events','e02');c.close();stop()
        sql("BEGIN; INSERT INTO lab_fact VALUES ('e02'); INSERT INTO lab_outbox(id) VALUES ('e02'); COMMIT;")
        try: connect()
        except (pika.exceptions.AMQPConnectionError,OSError): check('MQ13 broker down outbox remains pending',sql("SELECT count(*) FROM lab_outbox WHERE id='e02' AND sent=false;")=='1')
        else: raise AssertionError('broker unexpectedly reachable')
        start();c=connect();ch=c.channel();ch.confirm_delivery()
        m,p,b=get(ch,'events');check('MQ14 persistent message survives broker stop/start',p.message_id=='e02');process(ch,m,p)
        assert relay('e02',ch)
        m,p,b=get(ch,'events');process(ch,m,p)
        check('MQ15 restart relay duplicate still one effect',sql("SELECT count(*) FROM lab_effect WHERE event_id='e02';")=='1' and sql("SELECT count(*) FROM lab_outbox WHERE sent=false;")=='0')
        c.close()
    finally:
        stop()
        if epmd is not None and epmd.poll() is None:
            os.killpg(epmd.pid,signal.SIGTERM);epmd.wait(timeout=10)
        if (data/'postmaster.pid').exists(): run([pgbin/'pg_ctl','-D',data,'-m','fast','-w','stop'])
