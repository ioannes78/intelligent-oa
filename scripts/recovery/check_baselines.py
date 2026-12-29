"""Verify archived source snapshots and approved identifier coverage; no design changes."""
from pathlib import Path
import json,hashlib,re,collections
ROOT=Path(__file__).resolve().parents[2]
B=ROOT/'docs/baseline'
m=json.loads((B/'source-manifest.json').read_text())
errors=[]
for r in m['documents']+m['assets']:
 p=ROOT/r['path']
 if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=r['sha256'] or p.stat().st_size!=r['size']:
  errors.append(r['path'])
 if r.get('registered_sequence') is not None and (r['sequence']!=r['registered_sequence'] or r['blocks']!=r['registered_blocks']):
  errors.append('revision '+r['path'])
def read(part,name):return (B/part/(name+'.md')).read_text()
def rows(s):
 return [l.strip().strip('|').split('|') for l in s.splitlines() if l.startswith('|')]
def ids(s,prefix):return {r[0].strip().split()[0] for r in rows(s) if re.match(prefix,r[0].strip())}
d='OA-DESIGN-BL-V1.0';dd='OA-DD-BL-V1.0'
srs=read(d,'BL-02'); eng=read(d,'BL-05'); test=read(dd,'DEL-14')
pattern=r'^(?:ORG|IAM|BASE|FORM|OBJ|WF|DOC|AG|KN|CTR|SEAL|APP|MSG|SEC|INT|OPS|NFR|EVAL)-\d{2}(?:\s|$)'
s=ids(srs,pattern); e=ids(eng,pattern); t=ids(test,pattern)
reqrows=[r for r in rows(eng) if re.fullmatch(pattern,r[0].strip()) and len(r)>=6]
pkg={r[0].strip() for r in rows(eng) if re.fullmatch(r'0[2-7]-[A-E]',r[0].strip())}
at=ids(srs,r'^AT-\d{2}$')
# Raw table first-column IDs, with optional explanatory suffix in detailed test plan.
cf=ids(test,r'^CF-\d{2}(?:\s|$)')
qa_ok=all(r[4].strip()=='QA-'+r[0].strip() and r[3].strip() in pkg for r in reqrows)
counts={'srs':len(s),'engineering':len(e),'del14':len(t),'engineering_rows':len(reqrows),'work_packages':len(pkg),'AT':len(at),'CF':len(cf),
 'ADR':len(ids(read(d,'BL-03'),r'^ADR-\d{2}$')),'TDR':len(ids(read(d,'BL-04'),r'^TDR-\d{2}$')),'POC':len(ids(read(d,'BL-04'),r'^POC-\d{2}$'))}
expected={'srs':144,'engineering':144,'del14':144,'engineering_rows':144,'work_packages':21,'AT':14,'CF':8,'ADR':12,'TDR':18,'POC':12}
if counts!=expected:errors.append('number coverage')
if s!=e or s!=t or not qa_ok:errors.append('traceability')
print(json.dumps({'status':'PASS' if not errors else 'FAIL','files':len(m['documents'])+len(m['assets']),'counts':counts,'qa_and_work_package':qa_ok,'missing_eng':sorted(s-e),'missing_del14':sorted(s-t),'extra_del14':sorted(t-s),'errors':errors},ensure_ascii=False,indent=2))
raise SystemExit(bool(errors))
