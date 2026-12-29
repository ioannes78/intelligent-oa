"""Disposable real AMQP -> S3 -> OCR -> PostgreSQL indexing worker, fixed synthetic event only."""
import os,sys,pathlib,hashlib,json,subprocess,base64,csv,io,re
root=pathlib.Path(__file__).resolve().parents[3];tools=root.parent/'oa-stage02c-tools'
sys.path[:0]=[str(tools/'seaweedfs-lab/install/python'), str(tools/'rabbitmq-lab/install/python')]
import boto3,pika
from botocore.config import Config
def lit(s):return "convert_from(decode('"+base64.b64encode(s.encode()).decode()+"','base64'),'UTF8')"
def db(q):
    return subprocess.run([os.environ['OA_PSQL'],'-h','127.0.0.1','-p',os.environ['OA_AI_PGPORT'],'-d','oa_ai','-U','oa_index','-X','-q','-A','-t','-v','ON_ERROR_STOP=1'],input=q,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=15,env=os.environ|{'PGPASSWORD':os.environ['OA_INDEX_PW']}).stdout.strip()
c=pika.BlockingConnection(pika.ConnectionParameters('127.0.0.1',int(os.environ['OA_MQ_PORT']),'oa_lab',pika.PlainCredentials('oa_lab',os.environ['OA_MQ_PW']),heartbeat=0,blocked_connection_timeout=5))
ch=c.channel()
try:
    m,p,b=ch.basic_get('ocr',auto_ack=False)
    assert m is not None
    e=json.loads(b)
    if e.get('tenant')!='A' or e.get('key')!='ocr/contract.pdf' or p.message_id!='ocr-01':
        ch.basic_nack(m.delivery_tag,requeue=False);print('WORKER invalid event rejected',flush=True);sys.exit(0)
    s3=boto3.client('s3',endpoint_url=os.environ['OA_S3_ENDPOINT'],region_name='us-east-1',aws_access_key_id=os.environ['OA_S3_KEY'],aws_secret_access_key=os.environ['OA_S3_SECRET'],config=Config(signature_version='s3v4',s3={'addressing_style':'path'},proxies={},request_checksum_calculation='when_required',response_checksum_validation='when_required'))
    img=s3.get_object(Bucket='oa-tenant-a',Key=e['key'])['Body'].read()
    digest=hashlib.sha256(img).hexdigest()
    if digest!=e['sha256']:
        ch.basic_nack(m.delivery_tag,requeue=False);print('WORKER hash mismatch rejected',flush=True);sys.exit(0)
    # Fixed one-page synthetic scan: never process arbitrary PDF inputs in this probe.
    png=subprocess.run(['pdftoppm','-f','1','-l','1','-r','144','-png','-singlefile','-'],input=img,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20,check=True).stdout
    assert png.startswith(b'\x89PNG\r\n\x1a\n')
    raw=subprocess.run(['tesseract','stdin','stdout','--tessdata-dir',os.environ['OA_TESSDATA'],'-l','eng+chi_sim','--psm','6','tsv'],input=png,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25,check=True).stdout.decode()
    assert raw.startswith('level\tpage_num\t'), 'OCR engine did not emit TSV metadata'
    rows=[r for r in csv.DictReader(io.StringIO(raw),delimiter='\t') if r.get('text','').strip() and int(r['level'])==5]
    # Preserve recognized source text and locate every word; only OCR result, not ground truth.
    lines={}
    for r in rows:lines.setdefault((r['page_num'],r['block_num'],r['par_num'],r['line_num']),[]).append(r['text'])
    text='\n'.join(' '.join(line) for line in lines.values())
    boxes=[{k:int(r[k]) for k in ('page_num','left','top','width','height')}|{'text':r['text'],'confidence':float(r['conf'])} for r in rows]
    assert '12000' in text and 'AMOUNT' in text and '合同金额' in ''.join(text.split()),repr(text)
    assert any(r['text']=='12000' and r['width']>0 and r['height']>0 for r in boxes)
    payload=lit(text);bbox=lit(json.dumps(boxes,ensure_ascii=False));h=lit(digest)
    # Inbox and knowledge insert commit atomically. Replay cannot create second version.
    db(f"""BEGIN; SET LOCAL app.tenant_id='A';
    WITH first AS (INSERT INTO inbox VALUES ('A','ocr-01') ON CONFLICT DO NOTHING RETURNING event_id)
    INSERT INTO knowledge (tenant_id,doc_id,version,published,source_page,body,search_text,sha256,embedding,locations)
    SELECT 'A','ocr-contract',1,true,1,{payload},'contract amount',{h},'[1,0,0]',{bbox}::jsonb FROM first;
    COMMIT;""")
    ch.basic_ack(m.delivery_tag)
    print('WORKER OCR Chinese+English, coordinates, hash, atomic index: PASS',flush=True)
finally:c.close()
