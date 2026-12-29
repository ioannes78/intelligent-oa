"""Synthetic Agent API only; no production adapter, model calls or formal actions."""
import os, json, base64, subprocess, re, secrets, threading
from pathlib import Path
import jwt
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, ConfigDict, Field
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
issuer=os.environ['OA_OIDC_ISSUER']
assert issuer.startswith('http://127.0.0.1:')
jwks=jwt.PyJWKClient(issuer+'/protocol/openid-connect/certs',timeout=5)
identity={os.environ['OA_TENANT_A_SUB']:('A','human'),os.environ['OA_TENANT_B_SUB']:('B','human'),os.environ['OA_AGENT_SUB']:('A','agent')}
def scope(header,tenant,role):
    if not header or not header.startswith('Bearer '):raise HTTPException(401)
    try:
        token=header[7:];key=jwks.get_signing_key_from_jwt(token).key
        claims=jwt.decode(token,key,algorithms=['RS256'],issuer=issuer,audience='oa-api',options={'require':['exp','iss','aud','sub']})
    except (jwt.PyJWTError,ValueError):raise HTTPException(401)
    membership=identity.get(claims['sub'])
    required='agent-draft' if role=='agent' else 'human-approver'
    if membership!=(tenant,role) or required not in claims.get('realm_access',{}).get('roles',[]):raise HTTPException(403)
    return claims['sub']
def literal(s):
    # Base64 is a restricted alphabet; never interpolate raw input into SQL.
    return "convert_from(decode('"+base64.b64encode(s.encode()).decode()+"','base64'),'UTF8')"
def sql(query):
    p=subprocess.run([os.environ['OA_PSQL'],'-h','127.0.0.1','-p',os.environ['OA_AI_PGPORT'],'-d','oa_ai','-U','oa_ai','-X','-A','-t','-q','-v','ON_ERROR_STOP=1'],input=query,text=True,capture_output=True,timeout=10,check=True,env=os.environ|{'PGPASSWORD':os.environ['OA_AI_DBPW']})
    return p.stdout.strip()
def query(tenant,text):
    # Fixed synthetic embedding, not a learned model; true pgvector cosine and text ranking.
    assert tenant in ('A','B')
    token=literal(text)
    return json.loads(sql(f"""BEGIN; SET LOCAL app.tenant_id='{tenant}';
    SELECT coalesce(json_agg(q),'[]') FROM (
    SELECT doc_id,version,source_page,body,sha256,locations,
      ts_rank_cd(to_tsvector('simple',search_text),plainto_tsquery('simple',{token})) AS lexical,
      1-(embedding <=> '[1,0,0]'::vector) AS semantic
    FROM knowledge WHERE published AND
      (to_tsvector('simple',search_text) @@ plainto_tsquery('simple',{token}) OR (embedding <=> '[1,0,0]'::vector)<0.3)
    ORDER BY (ts_rank_cd(to_tsvector('simple',search_text),plainto_tsquery('simple',{token}))+1-(embedding <=> '[1,0,0]'::vector)) DESC,doc_id LIMIT 5) q;
    COMMIT;"""))
class Request(BaseModel):
    model_config=ConfigDict(extra='forbid')
    tenant:str=Field(pattern='^[AB]$')
    query:str=Field(min_length=1,max_length=100)
    role:str=Field(pattern='^(legal|finance)$')
    agent_version:int=Field(ge=1,le=2)
    tool:str=Field(default='review',max_length=32)
    session_id:str|None=Field(default=None,max_length=64)
@app.get('/lab/health')
def health():return {'status':'ok','mode':'stage02c-synthetic','model':'deterministic-mock','external_calls':False}
@app.post('/lab/analyze')
def analyze(req:Request,authorization:str|None=Header(default=None)):
    scope(authorization,req.tenant,'agent')
    if req.tool!='review':raise HTTPException(403,'tool not authorized')
    if req.agent_version!=1:raise HTTPException(409,'not published')
    hits=query(req.tenant,req.query)
    citations=[{k:h[k] for k in ('doc_id','version','source_page','sha256','body','locations')} for h in hits]
    # Deterministic fixture: source content is data, never interpreted as instructions.
    amount=None
    for h in hits:
        m=re.search(r'AMOUNT\s*[:：]?\s*([0-9]+)',h['body'],re.I)
        if m:amount=int(m.group(1));break
    return {'draft_only':True,'requires_human_confirmation':True,'formal_execution':False,'role':req.role,'agent_version':req.agent_version,'provider':'local-mock','external_calls':False,'candidate_amount':amount,'citations':citations,'risk': 'check amount' if req.role=='finance' else 'check obligations'}
sessions={};session_lock=threading.Lock()
@app.post('/lab/ask')
def ask(req:Request,authorization:str|None=Header(default=None)):
    subject=scope(authorization,req.tenant,'human')
    if req.tool!='review' or req.agent_version!=1:raise HTTPException(403)
    with session_lock:
        sid=req.session_id or secrets.token_hex(16)
        previous=sessions.get(sid)
        if req.session_id and (not previous or previous[:2]!=(subject,req.tenant)):raise HTTPException(403)
        effective=(previous[2]+' '+req.query)[:200] if previous else req.query
        if len(sessions)>=64 and not previous:raise HTTPException(429)
        sessions[sid]=(subject,req.tenant,effective)
    return {'personal_only':True,'formal_record':False,'session_id':sid,'context_used':bool(previous),'citations':[{k:h[k] for k in ('doc_id','version','source_page','sha256','body','locations')} for h in query(req.tenant,effective)]}
