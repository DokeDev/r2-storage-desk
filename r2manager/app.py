import csv, hashlib, io, json, os, re, secrets, sqlite3, threading, uuid, tempfile, zipfile
from datetime import datetime, timezone, timedelta
from contextlib import contextmanager
from pathlib import Path
import boto3
from botocore.config import Config
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response, JSONResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field

DATA = Path(os.getenv('R2_DATA_DIR', 'data'))
DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
# Local mode deliberately keeps credentials only in process memory unless a key is supplied.
MASTER = os.getenv('R2_MASTER_KEY')
CIPHER = Fernet(MASTER.encode()) if MASTER else None
MEMORY = {}
TOKEN = secrets.token_urlsafe(32)
LOCK = threading.Lock()
WORKERS = set()
TYPES = {'image':'jpg jpeg png webp gif avif svg heic', 'video':'mp4 mov mkv webm avi', 'audio':'mp3 aac wav flac ogg', 'document':'pdf doc docx xls xlsx ppt pptx txt md', 'archive':'zip 7z rar tar gz tar.gz', 'code':'json csv xml html js css sql'}

def now(): return datetime.now(timezone.utc).isoformat()
@contextmanager
def db():
    c = sqlite3.connect(DATA / 'manager.sqlite3', timeout=30)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA journal_mode=WAL')
    try:
        with c: yield c
    finally: c.close()

def init():
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS connections(id TEXT PRIMARY KEY, config TEXT, credential TEXT);
        CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, config TEXT, status TEXT, cursor TEXT, scanned INTEGER DEFAULT 0, error TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS objects(connection_id TEXT,bucket TEXT,key TEXT,size INTEGER,modified TEXT,etag TEXT,first_seen TEXT,PRIMARY KEY(connection_id,bucket,key));
        CREATE TABLE IF NOT EXISTS results(job_id TEXT,key TEXT,payload TEXT,PRIMARY KEY(job_id,key));''')
        c.execute("UPDATE jobs SET status='paused' WHERE status='running'")
init()

class Connection(BaseModel):
    name: str = Field(min_length=1,max_length=100)
    account_id: str = ''
    access_key: str = ''
    secret_key: str = ''
    jurisdiction: str = 'default'
    buckets: list[str] = Field(default_factory=list)
    demo: bool = False

class Scan(BaseModel):
    connection_id: str
    bucket: str
    prefixes: list[str] = Field(min_length=1,max_length=100)
    recursive: bool = True
    file_types: list[str] = Field(default_factory=list)
    extensions: list[str] = Field(default_factory=list)
    exclude_prefixes: list[str] = Field(default_factory=list)
    keyword: str = ''
    modified_before_days: int | None = Field(default=None,ge=0)
    modified_after: datetime | None = None
    modified_before: datetime | None = None
    first_seen_before_days: int | None = Field(default=None,ge=0)
    size_min: int | None = Field(default=None,ge=0)
    size_max: int | None = Field(default=None,ge=0)
    zero_only: bool = False
    access_zero_days: int | None = Field(default=None,ge=1)

def normalized(prefixes,recursive=True):
    ps = sorted(set(p if not p or p.endswith('/') else p+'/' for p in prefixes))
    return [p for p in ps if not recursive or not any(p.startswith(q) for q in ps if q!=p)]

def config_connection(x):
    if not x.demo and (not re.fullmatch(r'[a-fA-F0-9]{32}',x.account_id) or not x.access_key or not x.secret_key):
        raise HTTPException(400,'请填写有效的 Account ID 和 R2 访问密钥')
    if x.jurisdiction not in ['default','eu','us','fedramp']: raise HTTPException(400,'无效地域')
    d=x.model_dump(exclude={'access_key','secret_key'})
    d['endpoint']=f"https://{x.account_id}{'.'+x.jurisdiction if x.jurisdiction!='default' else ''}.r2.cloudflarestorage.com"
    return d

def connection(cid, *, no_retries=False):
    with db() as c: r=c.execute('SELECT * FROM connections WHERE id=?',(cid,)).fetchone()
    if not r: raise HTTPException(404,'连接不存在')
    d=json.loads(r['config'])
    if d['demo']: return d,None
    credential=json.loads(CIPHER.decrypt(r['credential'].encode())) if r['credential'] and CIPHER else MEMORY.get(cid)
    if not credential: raise HTTPException(409,'重启后临时凭据已清除，请重新创建连接，或配置主密钥持久保存')
    return d,client(d,credential,True) if no_retries else client(d,credential)

def client(d,cred,no_retries=False):
    return boto3.client('s3',endpoint_url=d['endpoint'],region_name='auto',aws_access_key_id=cred['access_key'],aws_secret_access_key=cred['secret_key'],verify='/etc/ssl/cert.pem' if Path('/etc/ssl/cert.pem').exists() else True,config=Config(retries={'max_attempts':0 if no_retries else 4,'mode':'standard'},connect_timeout=10,read_timeout=30))

def load_local_source():
    pointer=DATA/'source-config.json'
    path=os.getenv('R2_SOURCE_CONFIG')
    if not path and pointer.exists(): path=json.loads(pointer.read_text())['path']
    if not path: return
    cfg=json.loads(Path(path).read_text())
    endpoint=cfg['endpoint'].rstrip('/')
    match=re.fullmatch(r'https://([a-fA-F0-9]{32})(?:\.(eu|us|fedramp))?\.r2\.cloudflarestorage\.com',endpoint)
    if not match: raise RuntimeError('本地引用配置的 R2 endpoint 无效')
    x=Connection(name='本地引用 · '+Path(path).parent.parent.name,account_id=match[1],jurisdiction=match[2] or 'default',access_key=cfg['access_key_id'],secret_key=cfg['secret_access_key'],buckets=[cfg['bucket']])
    d=config_connection(x)
    cid='local-'+hashlib.sha256((str(Path(path).resolve())+endpoint+cfg['bucket']+cfg['access_key_id']).encode()).hexdigest()[:24]
    cred={'access_key':x.access_key,'secret_key':x.secret_key}
    MEMORY[cid]=cred
    # The pointer stores a path only; credentials remain in the original file and process memory.
    with db() as c: c.execute('INSERT OR REPLACE INTO connections VALUES(?,?,?)',(cid,json.dumps(d),None))

load_local_source()

def bucket_check(d,bucket):
    if not bucket or (d['buckets'] and bucket not in d['buckets']): raise HTTPException(403,'桶不在连接授权范围内')

def demo_objects():
    for i in range(1257):
        yield {'Key':f"{'media' if i%2 else 'docs'}/{'nested/' if i%5==0 else ''}sample-{i:04d}.{['jpg','mp4','pdf','tar.gz','JSON'][i%5]}",'Size':i*524288,'LastModified':datetime.now(timezone.utc)-timedelta(days=i%365),'ETag':f'demo-{i}'}
    yield {'Key':'media/','Size':0,'LastModified':datetime.now(timezone.utc),'ETag':'folder'}
    yield {'Key':'media/empty.txt','Size':0,'LastModified':datetime.now(timezone.utc),'ETag':'empty'}

def page(d,s3,bucket,prefix,token=None,recursive=True):
    if d['demo']:
        objs=[o for o in demo_objects() if o['Key'].startswith(prefix) and (recursive or '/' not in o['Key'][len(prefix):])]
        start=int(token or 0); end=start+200
        return objs[start:end], str(end) if end<len(objs) else None
    args={'Bucket':bucket,'Prefix':prefix,'MaxKeys':500}
    if token: args['ContinuationToken']=token
    if not recursive: args['Delimiter']='/'
    r=s3.list_objects_v2(**args)
    return r.get('Contents',[]),r.get('NextContinuationToken')

def classify(key):
    low=key.lower(); ext='tar.gz' if low.endswith('.tar.gz') else low.rsplit('.',1)[-1] if '.' in low.rsplit('/',1)[-1] else ''
    return next((t for t,v in TYPES.items() if ext in v.split()),'other'),ext

def matches(o,s):
    if o['placeholder']: return False
    if any(o['key'].startswith(p) for p in s['exclude_prefixes']): return False
    if s['file_types'] and o['type'] not in s['file_types']: return False
    if s['extensions'] and o['extension'] not in [x.lower().lstrip('.') for x in s['extensions']]: return False
    if s['keyword'].casefold() not in o['key'].casefold(): return False
    if s['size_min'] is not None and o['size']<s['size_min']: return False
    if s['size_max'] is not None and o['size']>s['size_max']: return False
    if s['zero_only'] and o['size']!=0: return False
    modified=datetime.fromisoformat(o['modified'])
    anchor=datetime.fromisoformat(s['anchor'])
    if s['modified_before_days'] is not None and modified>=anchor-timedelta(days=s['modified_before_days']): return False
    for field, before in [('modified_after',False),('modified_before',True)]:
        if s[field]:
            bound=datetime.fromisoformat(s[field]).replace(tzinfo=timezone.utc) if datetime.fromisoformat(s[field]).tzinfo is None else datetime.fromisoformat(s[field])
            if (modified>bound if before else modified<bound): return False
    if s['first_seen_before_days'] is not None and datetime.fromisoformat(o['first_seen'])>=anchor-timedelta(days=s['first_seen_before_days']): return False
    if s['access_zero_days']: return False # No log adapter: unknown must never match zero.
    return True

def worker(jid):
    try:
        with db() as c: j=c.execute('SELECT * FROM jobs WHERE id=?',(jid,)).fetchone()
        s=json.loads(j['config']); d,s3=connection(s['connection_id']); bucket_check(d,s['bucket'])
        cursor=json.loads(j['cursor']); index=cursor['index']; token=cursor['token']
        while index<len(s['prefixes']):
            with db() as c:
                if c.execute('SELECT status FROM jobs WHERE id=?',(jid,)).fetchone()[0]!='running': return
            items,nxt=page(d,s3,s['bucket'],s['prefixes'][index],token,s['recursive'])
            with db() as c:
                c.execute('BEGIN IMMEDIATE')
                if c.execute('SELECT status FROM jobs WHERE id=?',(jid,)).fetchone()[0]!='running': return
                for item in items:
                    key=item['Key']; identity=(s['connection_id'],s['bucket'],key)
                    old=c.execute('SELECT first_seen FROM objects WHERE connection_id=? AND bucket=? AND key=?',identity).fetchone()
                    first=old[0] if old else now(); modified=item['LastModified'].isoformat()
                    c.execute('INSERT OR REPLACE INTO objects VALUES(?,?,?,?,?,?,?)',identity+(item['Size'],modified,item.get('ETag',''),first))
                    typ,ext=classify(key)
                    o={'key':key,'size':item['Size'],'modified':modified,'first_seen':first,'etag':item.get('ETag',''),'type':typ,'extension':ext,'placeholder':key.endswith('/') and item['Size']==0,'access_status':'unknown','successful_reads':None,'traffic_bytes':None,'last_observed_access':None,'reference_status':'unknown','reason':'满足元数据条件；访问与引用数据尚未接入'}
                    if matches(o,s): c.execute('INSERT OR REPLACE INTO results VALUES(?,?,?)',(jid,key,json.dumps(o)))
                if nxt: token=nxt
                else: index+=1; token=None
                c.execute('UPDATE jobs SET cursor=?, scanned=scanned+? WHERE id=?',(json.dumps({'index':index,'token':token}),len(items),jid))
        with db() as c: c.execute("UPDATE jobs SET status='completed' WHERE id=? AND status='running'",(jid,))
    except Exception:
        with db() as c: c.execute("UPDATE jobs SET status='failed',error=? WHERE id=? AND status='running'",('扫描失败，请检查网络、凭据有效性及桶读取权限；可恢复重试。',jid))
    finally:
        with LOCK: WORKERS.discard(jid)
        with db() as c:
            state=c.execute('SELECT status FROM jobs WHERE id=?',(jid,)).fetchone()
        if state and state[0]=='running': launch(jid)

def launch(jid):
    with LOCK:
        if jid in WORKERS: return
        WORKERS.add(jid)
    threading.Thread(target=worker,args=(jid,),daemon=True).start()

app=FastAPI(title='R2 文件管家',docs_url='/api/docs',redoc_url=None)
@app.exception_handler(RequestValidationError)
async def validation_error(request,exc):
    return JSONResponse(status_code=422,content={'detail':'输入格式无效，请检查字段：'+', '.join('.'.join(map(str,e['loc'])) for e in exc.errors())})

@app.middleware('http')
async def guard(request:Request,call_next):
    host=request.headers.get('host','').split(':')[0]
    if host not in ['127.0.0.1','localhost','testserver']: return Response('仅支持本机访问',403)
    if request.url.path.startswith('/api/') and request.method!='GET' and request.headers.get('x-csrf-token')!=TOKEN: return Response('会话校验失败，请刷新页面',403)
    r=await call_next(request)
    r.headers['X-Content-Type-Options']='nosniff'; r.headers['Cache-Control']='no-store'
    r.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    return r

@app.get('/')
def home(): return FileResponse(Path(__file__).parent/'static/index.html')
@app.get('/static/{name}')
def static(name:str):
    if name not in ['app.js','style.css','access.js','cleanup.js','operations.js']: raise HTTPException(404)
    return FileResponse(Path(__file__).parent/'static'/name)
@app.get('/api/session')
def session(): return {'csrf_token':TOKEN,'mode':'local_only','persistent_credentials':bool(CIPHER)}
@app.post('/api/connections/test')
def test_connection(x:Connection):
    d=config_connection(x)
    if x.demo: return {'ok':True,'buckets':['demo-bucket'],'message':'模拟数据，不连接云端'}
    s3=client(d,x.model_dump())
    try:
        if x.buckets:
            for b in x.buckets: s3.list_objects_v2(Bucket=b,MaxKeys=1)
            buckets=x.buckets
        else: buckets=[b['Name'] for b in s3.list_buckets()['Buckets']]
        return {'ok':True,'buckets':buckets,'message':'只读连接测试成功'}
    except Exception: raise HTTPException(400,'连接测试失败：请检查凭据、地域与权限；若无法枚举桶，请填写已授权桶名后重试。')
@app.post('/api/connections')
def create_connection(x:Connection):
    test_connection(x); d=config_connection(x); cid=uuid.uuid4().hex
    cred={'access_key':x.access_key,'secret_key':x.secret_key}
    encrypted=CIPHER.encrypt(json.dumps(cred).encode()).decode() if CIPHER and not x.demo else None
    if not CIPHER: MEMORY[cid]=cred
    with db() as c: c.execute('INSERT INTO connections VALUES(?,?,?)',(cid,json.dumps(d),encrypted))
    return {'id':cid,**d}
@app.get('/api/connections')
def connections():
    with db() as c: return [{'id':r['id'],**json.loads(r['config'])} for r in c.execute('SELECT id,config FROM connections')]
@app.get('/api/connections/{cid}/buckets')
def buckets(cid:str):
    d,s3=connection(cid)
    if d['demo']: return ['demo-bucket']
    if d['buckets']: return d['buckets']
    try: return [b['Name'] for b in s3.list_buckets()['Buckets']]
    except Exception: raise HTTPException(400,'无枚举桶权限，请创建指定桶连接')
@app.get('/api/connections/{cid}/prefixes')
def prefixes(cid:str,bucket:str,prefix:str='',token:str|None=None):
    d,s3=connection(cid); bucket_check(d,bucket)
    if prefix and not prefix.endswith('/'): raise HTTPException(400,'目录前缀必须以 / 结尾')
    if d['demo']:
        values=sorted({prefix+o['Key'][len(prefix):].split('/')[0]+'/' for o in demo_objects() if o['Key'].startswith(prefix) and '/' in o['Key'][len(prefix):]})
        return {'prefixes':values,'next_token':None}
    args={'Bucket':bucket,'Prefix':prefix,'Delimiter':'/','MaxKeys':500}
    if token: args['ContinuationToken']=token
    try:
        r=s3.list_objects_v2(**args); return {'prefixes':[p['Prefix'] for p in r.get('CommonPrefixes',[])],'next_token':r.get('NextContinuationToken')}
    except Exception: raise HTTPException(400,'目录读取失败，请检查权限与网络')
@app.post('/api/scans')
def create_scan(x:Scan):
    d,_=connection(x.connection_id); bucket_check(d,x.bucket)
    if x.size_min is not None and x.size_max is not None and x.size_min>x.size_max: raise HTTPException(400,'最小大小不能大于最大大小')
    s=x.model_dump(mode='json'); s['prefixes']=normalized(x.prefixes,x.recursive); s['anchor']=now()
    s['exclude_prefixes']=normalized(s['exclude_prefixes'])
    jid=uuid.uuid4().hex
    with db() as c: c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?)',(jid,json.dumps(s),'running',json.dumps({'index':0,'token':None}),0,None,now()))
    launch(jid); return {'id':jid}
@app.get('/api/scans')
def scans():
    with db() as c: return [dict(r) for r in c.execute("SELECT id,status,scanned,created,json_extract(config,'$.connection_id') AS connection_id,json_extract(config,'$.bucket') AS bucket FROM jobs ORDER BY created DESC LIMIT 30")]
@app.get('/api/scans/{jid}')
def scan(jid:str):
    with db() as c:
        r=c.execute('SELECT * FROM jobs WHERE id=?',(jid,)).fetchone()
        if not r: raise HTTPException(404,'扫描不存在')
        rows=c.execute('SELECT payload FROM results WHERE job_id=?',(jid,))
        count=0; total=0; types={}; folders={}
        for row in rows:
            o=json.loads(row[0]); count+=1; total+=o['size']
            for groups,key in [(types,o['type']),(folders,o['key'].split('/')[0] if '/' in o['key'] else '(根目录)')]:
                v=groups.setdefault(key,{'count':0,'bytes':0}); v['count']+=1; v['bytes']+=o['size']
        return {**dict(r),'config':json.loads(r['config']),'matched':count,'bytes':total,'types':types,'folders':folders,'coverage':{'status':'unknown','message':'未接入访问日志，读取次数、流量及最后访问时间未知'}}

def result_rows(jid,q,sort,descending,prefix="",recursive=True):
    if sort not in ['key','size','modified','first_seen','extension']: raise HTTPException(400,'无效排序字段')
    direction='DESC' if descending else 'ASC'
    # q is a literal substring, not a LIKE pattern.
    sql=f"SELECT payload FROM results WHERE job_id=? AND instr(lower(key),lower(?))>0 AND substr(key,1,length(?))=? AND (? OR instr(substr(key,length(?)+1),'/')=0) ORDER BY json_extract(payload,'$.{sort}') {direction},key"
    return sql,(jid,q,prefix,prefix,recursive,prefix)
@app.get('/api/scans/{jid}/objects')
def objects(jid:str,q:str='',sort:str='key',descending:bool=False,page:int=1,page_size:int=50,prefix:str='',recursive:bool=True):
    if page<1 or not 1<=page_size<=200: raise HTTPException(400,'无效分页')
    sql,args=result_rows(jid,q,sort,descending,prefix,recursive)
    with db() as c:
        total=c.execute('SELECT count(*) FROM ('+sql+')',args).fetchone()[0]
        rows=c.execute(sql+' LIMIT ? OFFSET ?',args+(page_size,(page-1)*page_size)).fetchall()
    return {'total':total,'items':ACCESS['decorate'](jid,[json.loads(r[0]) for r in rows])}
@app.get('/api/scans/{jid}/export')
def export(jid:str,format:str='csv',q:str='',sort:str='key',descending:bool=False,prefix:str='',recursive:bool=True):
    from fastapi.responses import StreamingResponse
    if format not in ['csv','json']: raise HTTPException(400,'格式仅支持 csv/json')
    sql,args=result_rows(jid,q,sort,descending,prefix,recursive)
    apply_protection=ACCESS['decorator'](jid)
    def stream():
        with db() as c:
            rows=c.execute(sql,args)
            if format=='json':
                yield '['; first=True
                for r in rows:
                    yield ('' if first else ',')+json.dumps(apply_protection([json.loads(r[0])])[0]); first=False
                yield ']'
            else:
                cols=['key','size','type','extension','modified','first_seen','access_status','successful_reads','traffic_bytes','reference_status','protected','protection_reasons']
                out=io.StringIO(); writer=csv.writer(out); writer.writerow(cols); yield '\ufeff'+out.getvalue()
                for r in rows:
                    o=apply_protection([json.loads(r[0])])[0]; values=[o.get(k) for k in cols]
                    values=["'"+v if isinstance(v,str) and v.startswith(('=','+','-','@','\t','\r','\n')) else v for v in values]
                    out.seek(0);out.truncate();writer.writerow(values);yield out.getvalue()
    return StreamingResponse(stream(),media_type='application/json' if format=='json' else 'text/csv',headers={'Content-Disposition':f'attachment; filename="r2-report.{format}"'})
@app.post('/api/scans/{jid}/{action}')
def control(jid:str,action:str):
    if action not in ['pause','resume','cancel']: raise HTTPException(404)
    with db() as c:
        r=c.execute('SELECT status FROM jobs WHERE id=?',(jid,)).fetchone()
        if not r: raise HTTPException(404)
        allowed={'pause':['running'],'resume':['paused','failed'],'cancel':['paused','running','failed']}
        if r[0] not in allowed[action]: raise HTTPException(409,'当前状态不能执行此操作')
        status={'pause':'paused','resume':'running','cancel':'cancelled'}[action]
        c.execute('UPDATE jobs SET status=?,error=NULL WHERE id=?',(status,jid))
    if action=='resume': launch(jid)
    return {'status':status}
@app.get('/api/scans/{jid}/preview')
def preview(jid:str,key:str):
    with db() as c:
        r=c.execute('SELECT payload FROM results WHERE job_id=? AND key=?',(jid,key)).fetchone()
        j=c.execute('SELECT config FROM jobs WHERE id=?',(jid,)).fetchone()
    if not r or not j: raise HTTPException(404)
    s=json.loads(j[0]);d,s3=connection(s['connection_id']);bucket_check(d,s['bucket'])
    if d['demo']: return Response('模拟对象：'+key+'\n真实连接支持最多 64 KiB 的纯文本预览。',media_type='text/plain')
    typ,ext=classify(key)
    if typ not in ['code','document'] and ext!='svg': return Response('该类型仅提供元数据；图片可使用受限图片预览。',media_type='text/plain')
    # HTML and SVG are always rendered as plain text.
    try:
        obj=s3.get_object(Bucket=s['bucket'],Key=key,Range='bytes=0-65535'); body=obj['Body']
        try: content=body.read(65536)
        finally: body.close()
    except Exception: raise HTTPException(400,'预览失败，对象可能已变化或无读取权限')
    typ,ext=classify(key)
    if typ not in ['code','document'] and ext!='svg': return Response('该类型仅提供元数据，避免自动读取大文件。',media_type='text/plain')
    return Response(content.decode('utf-8',errors='replace'),media_type='text/plain',headers={'Content-Security-Policy':"sandbox; default-src 'none'"})

@app.get('/api/scans/{jid}/image')
def image(jid:str,key:str):
    with db() as c:
        row=c.execute('SELECT payload FROM results WHERE job_id=? AND key=?',(jid,key)).fetchone()
        job=c.execute('SELECT config FROM jobs WHERE id=?',(jid,)).fetchone()
    if not row or not job: raise HTTPException(404)
    o=json.loads(row[0]); mime={'jpg':'image/jpeg','jpeg':'image/jpeg','png':'image/png','gif':'image/gif','webp':'image/webp','avif':'image/avif'}.get(o['extension'])
    if not mime or o['size']>5*1024*1024: raise HTTPException(400,'仅支持 5 MiB 以内的 JPEG/PNG/GIF/WebP/AVIF；SVG 请用纯文本预览')
    s=json.loads(job[0]); d,s3=connection(s['connection_id']); bucket_check(d,s['bucket'])
    if d['demo']: raise HTTPException(400,'模拟数据没有实际图片内容')
    try:
        r=s3.get_object(Bucket=s['bucket'],Key=key,Range='bytes=0-5242879',IfMatch=o['etag']); body=r['Body']
        try: content=body.read(5*1024*1024+1)
        finally: body.close()
        if len(content)>5*1024*1024: raise ValueError()
    except Exception: raise HTTPException(400,'图片读取失败，对象可能已变化')
    return Response(content,media_type=mime)

@app.get('/api/scans/{jid}/download')
def download(jid:str,key:str):
    from fastapi.responses import RedirectResponse
    with db() as c:
        row=c.execute('SELECT payload FROM results WHERE job_id=? AND key=?',(jid,key)).fetchone()
        job=c.execute('SELECT config FROM jobs WHERE id=?',(jid,)).fetchone()
    if not row or not job: raise HTTPException(404)
    s=json.loads(job[0]);d,s3=connection(s['connection_id']);bucket_check(d,s['bucket'])
    if d['demo']: raise HTTPException(400,'模拟数据无真实文件可下载')
    url=s3.generate_presigned_url('get_object',Params={'Bucket':s['bucket'],'Key':key,'ResponseContentDisposition':'attachment'},ExpiresIn=60)
    return RedirectResponse(url,headers={'Referrer-Policy':'no-referrer'})

@app.get('/api/scans/{jid}/folders')
def result_folders(jid:str,prefix:str='',q:str=''):
    with db() as c:
        if not c.execute('SELECT 1 FROM jobs WHERE id=?',(jid,)).fetchone(): raise HTTPException(404)
        rows=c.execute('SELECT key FROM results WHERE job_id=? AND substr(key,1,length(?))=? AND instr(lower(key),lower(?))>0',(jid,prefix,prefix,q))
        folders=set()
        for r in rows:
            rest=r[0][len(prefix):]
            if '/' in rest: folders.add(prefix+rest.split('/',1)[0]+'/')
    return {'prefixes':sorted(folders)}

@app.get('/api/scans/{jid}/selection')
def result_selection(jid:str,q:str='',sort:str='key',descending:bool=False,prefix:str='',recursive:bool=True):
    sql,args=result_rows(jid,q,sort,descending,prefix,recursive)
    with db() as c:
        job=c.execute('SELECT status FROM jobs WHERE id=?',(jid,)).fetchone()
        if not job: raise HTTPException(404)
        if job[0]=='running': raise HTTPException(409,'请先暂停或完成扫描，再选择全部筛选结果')
        rows=c.execute(sql+' LIMIT 5001',args).fetchall()
    if len(rows)>5000: raise HTTPException(400,'全部选择最多 5000 项，请缩小目录或搜索范围')
    items=[json.loads(r[0]) for r in rows]
    return {'items':[{'key':o['key'],'size':o['size']} for o in items], 'total':len(items),'bytes':sum(o['size'] for o in items)}

class BatchDownload(BaseModel):
    scan_id: str
    keys: list[str] = Field(min_length=1,max_length=100)

@app.post('/api/batch-downloads')
def batch_download(x:BatchDownload):
    from starlette.background import BackgroundTask
    keys=list(dict.fromkeys(x.keys))
    with db() as c:
        job=c.execute('SELECT config FROM jobs WHERE id=?',(x.scan_id,)).fetchone()
        if not job: raise HTTPException(404,'扫描不存在')
        items=[]
        for key in keys:
            row=c.execute('SELECT payload FROM results WHERE job_id=? AND key=?',(x.scan_id,key)).fetchone()
            if not row: raise HTTPException(403,'选中项不属于本次扫描结果')
            items.append(json.loads(row[0]))
    limit=256*1024*1024
    if sum(o['size'] for o in items)>limit: raise HTTPException(400,'每批下载最多 256 MiB，请减少选中文件')
    s=json.loads(job[0]);d,s3=connection(s['connection_id']);bucket_check(d,s['bucket'])
    fd,path=tempfile.mkstemp(prefix='r2-download-',suffix='.zip');os.close(fd)
    try:
        manifest=[];written=0
        with zipfile.ZipFile(path,'w',compression=zipfile.ZIP_STORED) as archive:
            for i,o in enumerate(items,1):
                basename=o['key'].rsplit('/',1)[-1] or 'file'
                basename=re.sub(r'[<>:"/\\|?*\x00-\x1f\x7f]', '_',basename)[:100].rstrip('. ') or 'file'
                name=f'{i:04d}_'+basename+('.demo.txt' if d['demo'] else '')
                manifest.append({'entry':name,'key':o['key'],'size':o['size'],'demo':d['demo']})
                if d['demo']:
                    archive.writestr(name,'模拟文件占位说明，不是真实对象内容。\n'+o['key']);continue
                response=s3.get_object(Bucket=s['bucket'],Key=o['key'],IfMatch=o['etag'])
                body=response['Body'];size=0
                try:
                    with archive.open(name,'w',force_zip64=True) as out:
                        while True:
                            chunk=body.read(1024*1024)
                            if not chunk: break
                            size+=len(chunk);written+=len(chunk)
                            if written>limit or size>o['size']: raise ValueError('changed')
                            out.write(chunk)
                    if size!=o['size']: raise ValueError('changed')
                finally: body.close()
            archive.writestr('manifest.json',json.dumps(manifest,ensure_ascii=False,indent=2))
        return FileResponse(path,media_type='application/zip',filename='r2-selected.zip',background=BackgroundTask(os.unlink,path))
    except Exception:
        Path(path).unlink(missing_ok=True)
        raise HTTPException(400,'打包失败：对象可能已变化、无读取权限或网络异常；未生成部分下载，请重新扫描后重试') from None

from .backups import install as install_backups
BACKUPS = install_backups(app, db, connection, page, normalized, now, DATA)

from .folder_picker import install as install_folder_picker
install_folder_picker(app)

from .restores import install as install_restores
RESTORES = install_restores(app, db, connection, now)

from .access import install as install_access
ACCESS = install_access(app, db, connection, now)

from .access_sync import install as install_access_sync
ACCESS_SYNC = install_access_sync(app, db, connection, now, ACCESS, CIPHER)

from .deletions import install as install_deletions
DELETIONS = install_deletions(app, db, connection, now, BACKUPS, RESTORES)

from .file_ops import install as install_file_ops
FILE_OPS = install_file_ops(app, db, connection, now, DATA, BACKUPS, RESTORES, DELETIONS)
