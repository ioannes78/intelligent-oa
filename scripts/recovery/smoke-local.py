"""Bounded loopback-only V8 lab smoke. Starts only owned child processes and stops them."""
import argparse,json,os,signal,socket,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]

def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        return s.getsockname()[1]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build-tools',required=True,type=Path)
    a=p.parse_args()
    java=a.build_tools.resolve()/'amazon-corretto-21.0.13.1.2-linux-x64/bin/java'
    jar=ROOT/'apps/oa-server/oa-bootstrap/target/oa-bootstrap-0.0.0-SNAPSHOT.jar'
    agent=ROOT/'services/ai-agent/.venv/bin/python'
    worker=ROOT/'services/workers/.venv/bin/python'
    web=ROOT/'apps/web/dist'
    if not all(x.is_file() for x in (java,jar,agent,worker,web/'index.html')):
        raise SystemExit('missing prior build outputs')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    procs=[];passed=[]
    with tempfile.TemporaryDirectory(prefix='oa-loopback-smoke-') as tmp:
        env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':tmp,'PYTHONDONTWRITEBYTECODE':'1','NO_PROXY':'127.0.0.1,localhost'}
        logs=[]
        def start(name,argv,cwd):
            log=open(Path(tmp)/(name+'.log'),'wb');logs.append(log)
            q=subprocess.Popen([str(x) for x in argv],cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            procs.append(q);return q
        def get(q,url,timeout=35):
            end=time.monotonic()+timeout
            while time.monotonic()<end:
                if q.poll() is not None:raise RuntimeError('child stopped before health')
                try:
                    with opener.open(url,timeout=2) as r:return r.read()
                except (OSError,urllib.error.URLError):time.sleep(.25)
            raise RuntimeError('health timeout')
        try:
            j,p,w=port(),port(),port()
            q=start('oa',[java,'-jar',jar,'--server.address=127.0.0.1',f'--server.port={j}'],ROOT)
            b=json.loads(get(q,f'http://127.0.0.1:{j}/api/lab/health'))
            assert b=={'status':'ok','mode':'stage02c-synthetic','component':'oa'}
            passed.append('OA actual HTTP health')
            q2=start('agent',[agent,'-m','uvicorn','src.api.lab:app','--host','127.0.0.1','--port',str(p)],ROOT/'services/ai-agent')
            b=json.loads(get(q2,f'http://127.0.0.1:{p}/lab/health'))
            assert b=={'status':'ok','mode':'stage02c-synthetic','component':'agent','external_model':False,'formal_execution':False}
            passed.append('Agent actual HTTP health; model and formal execution off')
            for action in ('approve','pay'):
                try:opener.open(urllib.request.Request(f'http://127.0.0.1:{p}/lab/{action}',method='POST'),timeout=2)
                except urllib.error.HTTPError as e:
                    assert e.code==404
                else:raise AssertionError('forbidden endpoint unexpectedly present')
            passed.append('Agent approval/payment endpoints absent')
            q3=start('web',[worker,'-m','http.server',str(w),'--bind','127.0.0.1','--directory',web],ROOT)
            assert get(q3,f'http://127.0.0.1:{w}/')==(web/'index.html').read_bytes()
            passed.append('Web built index actual HTTP')
            b=json.loads(subprocess.check_output([str(worker),'-m','src.execution.lab'],cwd=ROOT/'services/workers',env=env,timeout=15))
            assert b['component']=='worker' and b['consuming'] is False and b['formal_execution'] is False
            passed.append('Worker non-consuming synthetic probe')
        finally:
            for q in reversed(procs):
                if q.poll() is None:
                    os.killpg(q.pid,signal.SIGTERM)
                    try:q.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        os.killpg(q.pid,signal.SIGKILL);q.wait(timeout=5)
            for log in logs:log.close()
        assert all(q.poll() is not None for q in procs)
    print(json.dumps({'status':'PASS-LIMITED','passed':passed,'count':len(passed),'all_owned_processes_stopped':True,
                      'scope':'V8 synthetic Java/Agent/web/worker only; no DB/broker/storage or real model'},indent=2))
if __name__=='__main__':main()
