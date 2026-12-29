from pathlib import Path
import json, os, re, subprocess, sys, tomllib, xml.etree.ElementTree as ET
import yaml
from jsonschema import Draft202012Validator, ValidationError
root=Path(__file__).resolve().parents[2]
passed=[]
def check(condition,name):
    if not condition: raise AssertionError(name)
    passed.append(name); print('PASS '+name,flush=True)
def readj(name): return json.loads((root/name).read_text())
modules=readj('docs/architecture/modules.json')['oa_modules']
ns={'m':'http://maven.apache.org/POM/4.0.0'}
parent=ET.parse(root/'apps/oa-server/pom.xml')
check(len(modules)==18 and [n.text for n in parent.findall('m:modules/m:module',ns)]==modules,'INIT-01 all 18 EB-02 modules declared')
for m in modules:
    d=ET.parse(root/f'apps/oa-server/{m}/pom.xml')
    assert d.findtext('m:artifactId',namespaces=ns)==m
    assert d.findtext('m:parent/m:artifactId',namespaces=ns)=='oa-parent'
    assert d.findtext('m:parent/m:relativePath',namespaces=ns)=='../pom.xml'
check(True,'INIT-02 Maven child XML parsed and parent links consistent')
check(all((root/x).is_dir() for x in ['apps/web','apps/oa-server','services/ai-agent','services/workers','contracts','db','infra','qa','docs','scripts','.github']),'INIT-03 EB-02 root structure present')
for service in ['ai-agent','workers']:
    with (root/f'services/{service}/pyproject.toml').open('rb') as f: assert tomllib.load(f)['project']['version']=='0.0.0'
check(True,'INIT-04 Python project manifests parsed')
pkg=readj('apps/web/package.json'); cfg=readj('apps/web/tsconfig.json')
check(pkg['private'] is True and pkg['dependencies']['vue']=='3.5.48' and cfg['compilerOptions']['strict'] is True,'INIT-05 Vue candidate manifest and strict TS config')
compose=yaml.safe_load((root/'infra/compose/compose.dev.yaml').read_text())
check(compose['networks']['lab']['internal'] is True and all('ports' not in s and s['networks']==['lab'] for s in compose['services'].values()),'SAFE-01 internal network and zero host port mappings (config)')
check(all(s['pull_policy']=='never' and re.fullmatch(r'\$\{[A-Z_]+:\?provide verified digest\}',s['image']) for s in compose['services'].values()),'SAFE-02 no auto-pull and required image placeholders')
check(all(re.fullmatch(r'[A-Z_]+=',line) for line in (root/'infra/compose/.env.example').read_text().splitlines() if line and not line.startswith('#')),'SAFE-03 no actual credentials in env example')
check(all(not list((root/f'db/{part}').rglob('*.sql')) for part in ['oa','ai','workflow']),'SAFE-04 no generated production migrations')
check(not (root/'.git').exists() and not list((root/'.github/workflows').glob('*.y*ml')),'SAFE-05 no repository initialization or workflow trigger')
schema=readj('contracts/schemas/lab-health.schema.json'); Draft202012Validator.check_schema(schema); v=Draft202012Validator(schema)
api=yaml.safe_load((root/'contracts/openapi/lab-health.yaml').read_text()); ref=api['paths']['/api/lab/health']['get']['responses']['200']['content']['application/json']['schema']['$ref']; check((root/'contracts/openapi'/ref).resolve()==(root/'contracts/schemas/lab-health.schema.json').resolve(),'CT-01 lab OpenAPI pointer resolves to local schema')
for component in ['oa','agent','worker']: v.validate(readj(f'contracts/examples/{component}-health.json'))
check(True,'CT-02 three valid sample contracts accepted')
for sample in ({'status':'ok','mode':'stage02c-synthetic','component':'agent','external_model':True,'formal_execution':False},{'status':'ok','mode':'stage02c-synthetic','component':'worker','formal_execution':True,'consuming':False},{'status':'ok','mode':'stage02c-synthetic','component':'agent','formal_execution':False},{'status':'ok','mode':'stage02c-synthetic','component':'oa','unexpected':1}):
    assert not v.is_valid(sample)
check(True,'CT-03 reject four unsafe or malformed contracts')
# Real FastAPI ASGI in isolated interpreter; no sockets or model calls.
agent=root/'services/ai-agent'; py=agent/'.venv/bin/python'
probe='''import json\nfrom fastapi.testclient import TestClient\nfrom src.api.lab import app\nwith TestClient(app) as c:\n r=c.get('/lab/health'); assert r.status_code==200\n assert c.post('/lab/approve').status_code==404\n assert c.post('/lab/pay').status_code==404\n assert c.get('/docs').status_code==404\n print(json.dumps(r.json()))'''
result=subprocess.run([str(py),'-c',probe],cwd=agent,check=True,capture_output=True,text=True,timeout=20,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
v.validate(json.loads(result.stdout)); check(True,'RUN-01 real FastAPI ASGI and forbidden endpoint absence')
worker=root/'services/workers'; result=subprocess.run([str(worker/'.venv/bin/python'),'-m','src.execution.lab'],cwd=worker,check=True,capture_output=True,text=True,timeout=20,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
v.validate(json.loads(result.stdout)); check(True,'RUN-02 isolated worker subprocess reports non-consuming state')
# Compare installed direct dependency versions with the lab manifest in its interpreter.
expected=tomllib.loads((agent/'pyproject.toml').read_text())['project']['dependencies']
version_probe='import json; from importlib.metadata import version; print(json.dumps({p:version(p) for p in ["fastapi","pydantic","uvicorn"]}))'
result=subprocess.run([str(agent/'.venv/bin/python'),'-c',version_probe],capture_output=True,text=True,check=True,timeout=10)
actual=json.loads(result.stdout); check(all(actual[k]==v for k,v in (item.split('==') for item in expected)),'RUN-03 actual lab Python versions match direct metadata')
import runpy
checker=runpy.run_path(str(root/'scripts/dev/check_compose_inputs.py'))
# Synthetic values are test data; never written to a runtime environment or printed.
env={k:'registry.invalid/image@sha256:'+'a'*64 for k in checker['IMAGES']}; env.update({k:chr(65+i)*24 for i,k in enumerate(checker['PASSWORDS'])})
check(not checker['errors'](env) and bool(checker['errors']({})),'SAFE-06 compose input shape accepts synthetic valid and rejects missing values')
env[checker['PASSWORDS'][1]]=env[checker['PASSWORDS'][0]]; env[checker['IMAGES'][0]]='registry.invalid/image:latest'
check(len(checker['errors'](env))>=2,'SAFE-07 reject reused secrets and mutable image tag')
print(f'TOTAL {len(passed)} checks passed; this skeleton checker does not run Vue/Maven/container builds')
