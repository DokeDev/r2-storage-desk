"""Opt-in collectors: read Logpush objects from R2 or query Cloudflare R2 telemetry."""
from datetime import datetime,timezone,timedelta
import gzip
import hashlib
import io
import json
import re
import ssl
import tempfile
import threading
import uuid
from pathlib import Path
from urllib.request import Request as URLRequest,build_opener,HTTPSHandler,HTTPRedirectHandler
from fastapi import HTTPException
from pydantic import BaseModel,Field
from .access import MAX_IMPORT,instant,field

UTC=timezone.utc


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


def cloudflare_query(account,token,payload):
    url=f'https://api.cloudflare.com/client/v4/accounts/{account}/workers/observability/telemetry/query'
    context=ssl.create_default_context(cafile='/etc/ssl/cert.pem' if Path('/etc/ssl/cert.pem').exists() else None)
    opener=build_opener(HTTPSHandler(context=context),NoRedirect())
    req=URLRequest(url,data=json.dumps(payload).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},method='POST')
    with opener.open(req,timeout=30) as response:
        content=response.read(48*1024*1024+1)
    if len(content)>48*1024*1024:raise ValueError('query response too large')
    result=json.loads(content)
    if not result.get('success',False):raise ValueError('Cloudflare query rejected')
    return result['result']


class SyncConfig(BaseModel):
    mode:str=Field(pattern='^(log_bucket|r2_api)$')
    log_connection_id:str=''
    log_bucket:str=''
    log_prefix:str=''
    account_id:str=''
    api_token:str=Field(default='',max_length=4096)
    enabled:bool=False
    interval_seconds:int=Field(default=300,ge=60,le=86400)
    lookback_hours:int=Field(default=24,ge=1,le=168)
    confirm_complete_delivery:bool=False


def install(app,db,connection,now,access,cipher):
    memory={};workers=set();lock=threading.Lock();scheduler=[None]
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS access_sync(source_id TEXT PRIMARY KEY,config TEXT,secret TEXT,status TEXT,last_success TEXT,last_attempt TEXT,error TEXT,next_run TEXT,cursor TEXT);
        CREATE TABLE IF NOT EXISTS access_sync_files(source_id TEXT,key TEXT,etag TEXT,PRIMARY KEY(source_id,key));''')
        c.execute("UPDATE access_sync SET status='idle',error='上次同步在程序退出时中断，可重试' WHERE status='running'")

    def configuration(sid):
        with db() as c:r=c.execute('SELECT * FROM access_sync WHERE source_id=?',(sid,)).fetchone()
        if not r:raise HTTPException(400,'请先配置自动同步方式')
        return dict(r)

    def public_config(sid):
        try:r=configuration(sid)
        except HTTPException:return {'configured':False}
        return {'configured':True,**json.loads(r['config']),'status':r['status'],'last_success':r['last_success'],'last_attempt':r['last_attempt'],'error':r['error'],'next_run':r['next_run'],'worker_active':sid in workers,'has_token':bool(r['secret'] or memory.get(sid)),'persistent_token':bool(r['secret'])}

    def marker(sid,start,end,complete):
        h=hashlib.sha256(('sync-coverage:'+start+end+str(complete)).encode()).hexdigest()
        with db() as c:c.execute('INSERT OR IGNORE INTO access_imports VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(uuid.uuid4().hex,sid,h,start,end,int(complete),0,0,0,0,0,0,now()))

    def read_object(s3,bucket,key,etag):
        response=s3.get_object(Bucket=bucket,Key=key,IfMatch=etag);body=response['Body']
        raw=tempfile.TemporaryFile();size=0
        try:
            while True:
                chunk=body.read(1024*1024)
                if not chunk:break
                size+=len(chunk)
                if size>MAX_IMPORT:raise ValueError('compressed log exceeds 64 MiB')
                raw.write(chunk)
        except Exception:raw.close();raise
        finally:body.close()
        raw.seek(0);return raw

    def log_bucket(sid,cfg,source,start,end,old_cursor):
        access['scope'](cfg['log_connection_id'],cfg['log_bucket']);d,s3=connection(cfg['log_connection_id'])
        if d['demo']:raise ValueError('a real log bucket is required')
        cursor=old_cursor;downloaded=0;scanned=0;done=False
        while scanned<20000 and downloaded<100:
            args={'Bucket':cfg['log_bucket'],'Prefix':cfg['log_prefix'],'MaxKeys':200}
            if cursor:args['ContinuationToken']=cursor
            page=s3.list_objects_v2(**args)
            for o in page.get('Contents',[]):
                scanned+=1;key=o['Key'];etag=o.get('ETag','')
                if not key.lower().endswith(('.jsonl','.json','.log','.json.gz','.jsonl.gz','.log.gz','.gz')):continue
                with db() as c:old=c.execute('SELECT etag FROM access_sync_files WHERE source_id=? AND key=?',(sid,key)).fetchone()
                if old and old[0]==etag:continue
                if o['Size']>MAX_IMPORT:raise ValueError('log object too large')
                with read_object(s3,cfg['log_bucket'],key,etag) as raw,tempfile.TemporaryFile() as decoded:
                    reader=gzip.GzipFile(fileobj=raw) if key.lower().endswith('.gz') else raw
                    length=0;lo=None;hi=None
                    text=None
                    try:
                        text=io.TextIOWrapper(reader,encoding='utf-8-sig')
                        for line in iter(lambda:text.readline(1024*1024+1),''):
                            if len(line)>1024*1024:raise ValueError('log line too large')
                            if not line.strip():continue
                            row=json.loads(line);stamp=instant(field(row,'timestamp','EdgeStartTimestamp','$metadata.timestamp'))
                            lo=stamp if lo is None else min(lo,stamp);hi=stamp if hi is None else max(hi,stamp)
                            output=(json.dumps(row,ensure_ascii=False)+'\n').encode();length+=len(output)
                            if length>MAX_IMPORT:raise ValueError('expanded log exceeds 64 MiB')
                            decoded.write(output)
                    finally:
                        if text is not None:text.detach()
                        if reader is not raw:reader.close()
                    if lo is not None:access['import_file'](decoded,source,lo.isoformat(),(hi+timedelta(microseconds=1)).isoformat(),False,False,'jsonl')
                with db() as c:c.execute('INSERT OR REPLACE INTO access_sync_files VALUES(?,?,?)',(sid,key,etag))
                downloaded+=1
                # Finish a page before saving its continuation token (at most 200 new files).
            cursor=page.get('NextContinuationToken')
            with db() as c:c.execute('UPDATE access_sync SET cursor=? WHERE source_id=?',(cursor,sid))
            if not cursor:done=True;break
        with db() as c:
            bad=c.execute('SELECT count(*) FROM access_imports WHERE source_id=? AND start<? AND end>? AND (sampled=1 OR unmapped>0 OR missing_ids>0)',(sid,end,start)).fetchone()[0]
        marker(sid,start,end,done and cfg['confirm_complete_delivery'] and not bad)
        return {'files':downloaded,'listing_complete':done}

    def r2_api(sid,cfg,source,start,end,secret):
        token=cipher.decrypt(secret.encode()).decode() if secret and cipher else memory.get(sid)
        if not token:raise ValueError('Cloudflare API token must be entered again')
        offset=None;seen=set();total=0;limit=2000;query_id=uuid.uuid4().hex
        for _ in range(1000):
            payload={'queryId':query_id,'timeframe':{'from':int(instant(start).timestamp()*1000),'to':int(instant(end).timestamp()*1000)},'view':'events','limit':limit,'dry':True,'parameters':{'datasets':['r2'],'filters':[{'key':'$metadata.service','operation':'eq','type':'string','value':source['bucket']}],'filterCombination':'and'}}
            if offset:payload['offset']=offset;payload['offsetDirection']='next'
            result=cloudflare_query(cfg['account_id'],token,payload)
            block=result.get('events')
            if not isinstance(block,dict) or not isinstance(block.get('events'),list):raise ValueError('unexpected observability response')
            events=block['events'];count=block.get('count');f=tempfile.TemporaryFile();lo=None;hi=None
            try:
                for event in events:
                    raw=event.get('source');row=json.loads(raw) if isinstance(raw,str) else dict(raw) if isinstance(raw,dict) else None
                    if row is None:raise ValueError('missing telemetry source')
                    meta=event.get('$metadata',{})
                    if event.get('dataset') not in [None,'r2']:raise ValueError('wrong dataset')
                    metadata=dict(row.get('$metadata') or {});metadata.setdefault('timestamp',event.get('timestamp'));row['$metadata']=metadata
                    if meta.get('id'):row['event_id']=meta['id']
                    if 'bucket' not in row and meta.get('service'):row['bucket']=meta['service']
                    stamp=instant(field(row,'timestamp','$metadata.timestamp'))
                    if not instant(start)<=stamp<instant(end):raise ValueError('event outside query window')
                    lo=stamp if lo is None else min(lo,stamp);hi=stamp if hi is None else max(hi,stamp)
                    f.write((json.dumps(row,ensure_ascii=False)+'\n').encode())
                    if f.tell()>MAX_IMPORT:raise ValueError('log page too large')
                if events:access['import_file'](f,source,lo.isoformat(),(hi+timedelta(microseconds=1)).isoformat(),False,False,'jsonl')
            finally:f.close()
            total+=len(events)
            if not events or len(events)<limit and (count is None or total>=count):
                marker(sid,start,end,True);return {'events':total,'listing_complete':True}
            offset=events[-1].get('$metadata',{}).get('id')
            if not offset or offset in seen:raise ValueError('pagination cursor missing or repeated')
            seen.add(offset)
        raise ValueError('query page limit reached; narrow collection window')

    def run(sid):
        try:
            row=configuration(sid);cfg=json.loads(row['config']);src=access['source'](sid)
            end=datetime.now(UTC)-timedelta(minutes=10);start=end-timedelta(hours=cfg['lookback_hours'])
            if cfg['mode']=='r2_api':summary=r2_api(sid,cfg,src,start.isoformat(),end.isoformat(),row['secret'])
            else:summary=log_bucket(sid,cfg,src,start.isoformat(),end.isoformat(),row['cursor'])
            with db() as c:c.execute("UPDATE access_sync SET status='idle',last_success=?,error=?,next_run=? WHERE source_id=?",(now(),None if summary['listing_complete'] else '本轮达到读取上限，后续同步将继续；覆盖尚未完整',(datetime.now(UTC)+timedelta(seconds=cfg['interval_seconds'])).isoformat(),sid))
        except Exception:
            with db() as c:c.execute("UPDATE access_sync SET status='failed',error=?,next_run=? WHERE source_id=?",('同步失败，请检查日志是否启用、账户权限、凭据和日志格式；已有证据保留，不把失败时段算作零访问。',(datetime.now(UTC)+timedelta(minutes=5)).isoformat(),sid))
        finally:
            with lock:workers.discard(sid)

    def launch(sid):
        with lock:
            if sid in workers:return
            if len(workers)>=2:raise HTTPException(409,'已有两个日志同步任务运行，请稍后重试')
            workers.add(sid)
        with db() as c:c.execute("UPDATE access_sync SET status='running',last_attempt=?,error=NULL WHERE source_id=?",(now(),sid))
        threading.Thread(target=run,args=(sid,),daemon=True).start()

    def scheduler_loop():
        while True:
            try:
                with db() as c:rows=c.execute('SELECT source_id,config,next_run FROM access_sync').fetchall()
                enabled=[r for r in rows if json.loads(r['config'])['enabled']]
                if not enabled:return
                for r in enabled:
                    if r['source_id'] not in workers and (not r['next_run'] or r['next_run']<=now()):
                        try:launch(r['source_id'])
                        except HTTPException:pass
            except Exception:return
            threading.Event().wait(5)

    def start_scheduler():
        if scheduler[0] is None or not scheduler[0].is_alive():
            scheduler[0]=threading.Thread(target=scheduler_loop,daemon=True);scheduler[0].start()

    @app.put('/api/access/sources/{sid}/sync')
    def configure(sid:str,x:SyncConfig):
        src=access['source'](sid);cfg=x.model_dump(exclude={'api_token'})
        if sid in workers:raise HTTPException(409,'同步运行中，请等待本轮结束再修改配置')
        secret=None
        if x.mode=='r2_api':
            if src['source_type']!='r2' or not re.fullmatch(r'[a-fA-F0-9]{32}',x.account_id):raise HTTPException(400,'R2 API 同步需要 R2 来源和有效 Account ID')
            owner,_=connection(src['connection_id'])
            if owner.get('account_id') and owner['account_id'].lower()!=x.account_id.lower():raise HTTPException(400,'日志查询账户必须与来源的 R2 连接账户一致')
            if x.api_token:
                if '\r' in x.api_token or '\n' in x.api_token:raise HTTPException(400,'API Token 格式无效')
                if cipher:secret=cipher.encrypt(x.api_token.encode()).decode()
                else:memory[sid]=x.api_token
            else:
                try:secret=configuration(sid)['secret']
                except HTTPException:pass
                if not secret and not memory.get(sid):raise HTTPException(400,'请填写 Cloudflare API Token，不是 R2 Secret Access Key')
        else:
            access['scope'](x.log_connection_id,x.log_bucket)
            d,_=connection(x.log_connection_id)
            if d['demo']:raise HTTPException(400,'自动同步需要真实的日志桶连接')
            memory.pop(sid,None)
            cfg['log_prefix']=x.log_prefix if not x.log_prefix or x.log_prefix.endswith('/') else x.log_prefix+'/'
        with db() as c:c.execute('INSERT OR REPLACE INTO access_sync VALUES(?,?,?,?,?,?,?,?,?)',(sid,json.dumps(cfg),secret,'idle',None,None,None,(datetime.now(UTC)+timedelta(seconds=x.interval_seconds)).isoformat(),None))
        if x.enabled:start_scheduler()
        return public_config(sid)

    @app.get('/api/access/sources/{sid}/sync')
    def get_config(sid:str):access['source'](sid);return public_config(sid)

    @app.post('/api/access/sources/{sid}/sync-now')
    def sync_now(sid:str):access['source'](sid);configuration(sid);launch(sid);return {'status':'running'}

    start_scheduler()
    return {'workers':workers}
