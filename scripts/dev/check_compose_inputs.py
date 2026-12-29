"""Verify required local environment variables without logging their values or running Compose."""
import os, re, sys
IMAGES=('OA_PG_IMAGE','AI_PG_VECTOR_IMAGE','AUTH_PG_IMAGE','KEYCLOAK_IMAGE','RABBITMQ_IMAGE')
PASSWORDS=('OA_PG_PASSWORD','AI_PG_PASSWORD','AUTH_PG_PASSWORD','KEYCLOAK_ADMIN_PASSWORD','RABBITMQ_PASSWORD')
def errors(env):
    failures=[]
    for key in IMAGES:
        if re.fullmatch(r'[a-zA-Z0-9._:/-]+@sha256:[0-9a-f]{64}',env.get(key,'')) is None:
            failures.append(key+': verified digest reference required')
    vals=[env.get(k,'') for k in PASSWORDS]
    for key,val in zip(PASSWORDS,vals):
        if len(val)<20 or val.strip()!=val or any(c in val for c in '\r\n'):
            failures.append(key+': isolated secret required')
    present=[v for v in vals if v]
    if len(set(present))!=len(present): failures.append('Secret values must not be reused between services')
    return failures
if __name__=='__main__':
    e=errors(os.environ)
    for item in e: print(item)
    if not e: print('Input shape passed; actual image trust, secret entropy and service health still unverified.')
    sys.exit(2 if e else 0)
