"""Stage 02-C actual local health integration. Never opens a public port."""
from pathlib import Path
import json, os, socket, subprocess, time, urllib.request, signal
from jsonschema import Draft202012Validator
root=Path(__file__).resolve().parents[2]
tools=root.parent/'oa-stage02c-tools/install'
java=tools/'amazon-corretto-21.0.13.1.2-linux-x64/bin/java'
jar=root/'apps/oa-server/oa-bootstrap/target/oa-bootstrap-0.0.0-SNAPSHOT.jar'
agent=root/'services/ai-agent'; web=root/'apps/web'; evidence=root/'evidence'
validator=Draft202012Validator(json.loads((root/'contracts/schemas/lab-health.schema.json').read_text()))
procs=[]; handles=[]; opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
# Preflight two fixed loopback ports before starting; never kill existing processes.
for port in (8080,5173,8000):
 with socket.socket() as s: s.bind(('127.0.0.1',port))
def spawn(label,cmd,cwd):
 handle=(evidence/(label+'-service.log')).open('w'); handles.append(handle)
 p=subprocess.Popen(cmd,cwd=cwd,stdout=handle,stderr=handle,start_new_session=True,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}); procs.append((label,p)); return p
def request(url,p=None):
 for _ in range(100):
  if p is not None and p.poll() is not None: raise RuntimeError('service exited before readiness: '+str(p.returncode))
  try:
   with opener.open(url,timeout=1) as r: return r.status,r.read()
  except OSError: time.sleep(.2)
 raise RuntimeError('local service readiness timeout')
try:
 p=spawn('oa',[str(java),'-jar',str(jar)],root)
 status,data=request('http://127.0.0.1:8080/api/lab/health',p); assert status==200; validator.validate(json.loads(data)); assert json.loads(data)['component']=='oa'; print('PASS STACK-01 real Spring Boot HTTP health',flush=True)
 a=spawn('agent',[str(agent/'.venv/bin/python'),'-m','uvicorn','src.api.lab:app','--host','127.0.0.1','--port','8000','--no-access-log'],agent)
 status,data=request('http://127.0.0.1:8000/lab/health',a); assert status==200; validator.validate(json.loads(data)); assert json.loads(data)['component']=='agent'; print('PASS STACK-02 real FastAPI loopback HTTP health',flush=True)
 w=spawn('web',['node','node_modules/vite/bin/vite.js','--host','127.0.0.1','--port','5173','--strictPort'],web)
 status,data=request('http://127.0.0.1:5173/',w); assert status==200 and '智能 OA'.encode() in data; print('PASS STACK-03 real Vite development page served',flush=True)
 status,data=request('http://127.0.0.1:5173/api/lab/health',w); assert status==200; validator.validate(json.loads(data)); assert json.loads(data)['component']=='oa'; print('PASS STACK-04 Vite reverse proxy to real Spring Boot API',flush=True)
 # Node client separately verifies the same-origin path; no external requests.
 subprocess.run(['node','--input-type=module','-e',"const r=await fetch('http://127.0.0.1:5173/api/lab/health');const v=await r.json();if(r.status!==200||v.component!=='oa'||v.mode!=='stage02c-synthetic')process.exit(2);console.log('PASS STACK-05 Node same-origin HTTP request')"],check=True,timeout=10)
finally:
 for label,p in reversed(procs):
  if p.poll() is None:
   os.killpg(p.pid,signal.SIGTERM)
   try:p.wait(timeout=8)
   except subprocess.TimeoutExpired: os.killpg(p.pid,signal.SIGKILL);p.wait()
  print(f'STOP {label} exit={p.returncode}',flush=True)
 for h in handles:h.close()
