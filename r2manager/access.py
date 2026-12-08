"""Source-scoped access evidence. Unknown coverage is never converted to zero usage."""
import csv
import gzip
from datetime import datetime,timezone
import hashlib
import io
import json
import re
import tempfile
from urllib.parse import urlsplit, unquote
import uuid
from fastapi import HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel,Field
from starlette.concurrency import run_in_threadpool

UTC=timezone.utc
MAX_IMPORT=64*1024*1024


def instant(value):
    if isinstance(value,(int,float)) or isinstance(value,str) and re.fullmatch(r'\d+(?:\.\d+)?',value):
        n=float(value)
        for divisor in (1e9,1e6,1e3,1):
            seconds=n/divisor
            if 946684800<=seconds<7258118400:return datetime.fromtimestamp(seconds,UTC)
        raise ValueError('invalid timestamp')
    d=datetime.fromisoformat(str(value).replace('Z','+00:00'))
    if d.tzinfo is None:raise ValueError('timezone required')
    return d.astimezone(UTC)


def field(row,*names):
    for name in names:
        if name in row and row[name] is not None and row[name]!='':return row[name]
        node=row
        for part in name.split('.'):
            if not isinstance(node,dict) or part not in node:break
            node=node[part]
        else:
            if node is not None and node!='':return node
    return None


def flag(v):return v is True or isinstance(v,str) and v.lower() in ['true','1','yes'] or type(v) is int and v==1


class Source(BaseModel):
    connection_id:str
    bucket:str=Field(min_length=1)
    name:str=Field(min_length=1,max_length=100)
    source_type:str=Field(pattern='^(cdn|r2)$')
    prefix:str=''
    hosts:list[str]=Field(default_factory=list,max_length=100)
    url_path_prefix:str='/'
    object_key_prefix:str=''
    decode_url_path:bool=True
    covers_all_routes:bool=False


class Protection(BaseModel):
    connection_id:str
    bucket:str=Field(min_length=1)
    kind:str=Field(pattern='^(key|prefix)$')
    value:str=Field(max_length=1024)
    reason:str=Field(min_length=1,max_length=300)
    expires_at:datetime|None=None
    confirm_all:bool=False


class MappingError(Exception):pass


def normalized_record(row,cfg):
    if not isinstance(row,dict):raise ValueError('record must be an object')
    bucket=field(row,'bucket')
    if bucket is not None and bucket!=cfg['bucket']:return None
    provided_method=field(row,'method','ClientRequestMethod','request.method')
    if provided_method is not None and str(provided_method).upper() not in ['GET','HEAD']:return None
    key=field(row,'key','resource.key')
    host=field(row,'host','ClientRequestHost')
    if key is None:
        uri=field(row,'url','path','ClientRequestURI','request.uri')
        if not isinstance(uri,str):raise MappingError()
        if uri.startswith(('http://','https://')):
            parsed=urlsplit(uri);host=parsed.hostname or host
        elif uri.startswith('/'):
            parsed=urlsplit('https://mapping.invalid'+uri)
        else:raise MappingError()
        if cfg['hosts'] and not host:raise MappingError()
        if cfg['hosts'] and str(host).lower() not in cfg['hosts']:return None
        path=parsed.path
        prefix=cfg['url_path_prefix']
        if not path.startswith(prefix):raise MappingError()
        path=path[len(prefix):]
        # Decode only URL input, once. Raw R2 resource.key/key are never decoded.
        if cfg['decode_url_path']:path=unquote(path,encoding='utf-8',errors='strict')
        key=cfg['object_key_prefix']+path
    elif cfg['hosts'] and cfg['source_type']=='cdn' and host is not None and str(host).lower() not in cfg['hosts']:
        return None
    if not isinstance(key,str) or not key or len(key.encode())>1024 or '\x00' in key:raise MappingError()
    if not key.startswith(cfg['prefix']):return None
    timestamp=instant(field(row,'timestamp','EdgeStartTimestamp','$metadata.timestamp')).isoformat()
    action=field(row,'action')
    method=field(row,'method','ClientRequestMethod','request.method') or {'GetObject':'GET','HeadObject':'HEAD'}.get(action)
    if method is None:
        if action:return None
        raise ValueError('missing method')
    method=str(method).upper()
    if method not in ['GET','HEAD']:return None
    status=field(row,'status','EdgeResponseStatus','response.status')
    if status is None and cfg['source_type']=='r2':
        code=field(row,'response.errorCode')
        if code=='NotModified':status=304
        elif 'response' in row and isinstance(row['response'],dict) and 'errorCode' in row['response'] and row['response']['errorCode'] is None:status=200
        else:raise ValueError('missing status')
    status=int(status)
    if not 100<=status<=599:raise ValueError('invalid status')
    size=field(row,'bytes','EdgeResponseBytes','response.bytes')
    if size is not None:
        size=int(size)
        if size<0:raise ValueError('negative bytes')
        if cfg['source_type']=='r2' and size==0:size=None
    interface=field(row,'interface')
    external=cfg['source_type']=='cdn' or interface=='Public'
    if flag(field(row,'internal','tool_request')):external=False
    event=field(row,'event_id','RayID','$metadata.id','id')
    payload={'key':key,'timestamp':timestamp,'method':method,'status':status,'bytes':size,'external':bool(external)}
    fingerprint=hashlib.sha256(json.dumps(payload,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
    identity=hashlib.sha256(('id:'+str(event) if event is not None else 'synthetic:'+fingerprint).encode()).hexdigest()
    return payload,identity,fingerprint,event is not None


def install(app,db,connection,now):
    with db() as c:c.executescript('''
    CREATE TABLE IF NOT EXISTS access_sources(id TEXT PRIMARY KEY,config TEXT,created TEXT);
    CREATE TABLE IF NOT EXISTS access_imports(id TEXT PRIMARY KEY,source_id TEXT,file_hash TEXT,start TEXT,end TEXT,complete INTEGER,sampled INTEGER,unmapped INTEGER,missing_ids INTEGER,rows INTEGER,inserted INTEGER,duplicates INTEGER,created TEXT,UNIQUE(source_id,file_hash));
    CREATE TABLE IF NOT EXISTS access_events(source_id TEXT,event_id TEXT,fingerprint TEXT,key TEXT,ts TEXT,method TEXT,status INTEGER,bytes INTEGER,external INTEGER,PRIMARY KEY(source_id,event_id));
    CREATE INDEX IF NOT EXISTS access_event_window ON access_events(source_id,ts,key);
    CREATE TABLE IF NOT EXISTS protections(id TEXT PRIMARY KEY,connection_id TEXT,bucket TEXT,kind TEXT,value TEXT,reason TEXT,expires TEXT,created TEXT);
    ''')

    def scope(cid,bucket):
        d,_=connection(cid)
        if not bucket or d['buckets'] and bucket not in d['buckets']:raise HTTPException(403,'桶不在连接授权范围内')

    def source(sid):
        with db() as c:r=c.execute('SELECT * FROM access_sources WHERE id=?',(sid,)).fetchone()
        if not r:raise HTTPException(404,'日志来源不存在')
        return {'id':r['id'],**json.loads(r['config'])}

    def protection_rules(cid,bucket):
        with db() as c:return [dict(r) for r in c.execute('SELECT * FROM protections WHERE connection_id=? AND bucket=? AND (expires IS NULL OR expires>?)',(cid,bucket,now()))]

    def reasons(key,rules):return [r['reason'] for r in rules if (key==r['value'] if r['kind']=='key' else key.startswith(r['value']))]

    def decorator(jid):
        with db() as c:job=c.execute('SELECT config FROM jobs WHERE id=?',(jid,)).fetchone()
        if not job:return lambda items:items
        cfg=json.loads(job['config']);rules=protection_rules(cfg['connection_id'],cfg['bucket'])
        def apply(items):
            for o in items:
                why=reasons(o['key'],rules);o['protected']=bool(why);o['protection_reasons']=why
            return items
        return apply

    def decorate(jid,items):return decorator(jid)(items)

    @app.post('/api/access/sources')
    def create_source(x:Source):
        scope(x.connection_id,x.bucket);cfg=x.model_dump()
        cfg['prefix']=x.prefix if not x.prefix or x.prefix.endswith('/') else x.prefix+'/'
        if not x.url_path_prefix.startswith('/') or not x.url_path_prefix.endswith('/') or '?' in x.url_path_prefix or '#' in x.url_path_prefix:raise HTTPException(400,'URL 路径前缀必须以 / 开始和结束，不能含查询参数或片段')
        hosts=[h.strip().lower() for h in x.hosts]
        if any(not h or any(ch in h for ch in '/?#:@') for h in hosts):raise HTTPException(400,'域名只填写主机名，不包含协议、端口或路径；也可不限定域名')
        cfg['hosts']=sorted(set(hosts));sid=uuid.uuid4().hex
        with db() as c:c.execute('INSERT INTO access_sources VALUES(?,?,?)',(sid,json.dumps(cfg,ensure_ascii=False),now()))
        return {'id':sid,**cfg}

    @app.get('/api/access/sources')
    def sources():
        with db() as c:return [{'id':r['id'],**json.loads(r['config'])} for r in c.execute('SELECT * FROM access_sources ORDER BY created DESC')]

    def import_file(file,cfg,start,end,complete,sampled,format):
        file.seek(0);h=hashlib.sha256()
        for data in iter(lambda:file.read(1024*1024),b''):h.update(data)
        file_hash=h.hexdigest();sid=cfg['id'];file.seek(0)
        # Decode without retaining original logs or sensitive visitor fields.
        text=io.TextIOWrapper(file,encoding='utf-8-sig',newline='')
        csv.field_size_limit(1024*1024)
        rows=csv.DictReader(text) if format=='csv' else (json.loads(line) for line in iter(lambda:text.readline(1024*1024+1),'') if line.strip())
        inserted=duplicates=unmapped=missing_ids=count=0
        iid=uuid.uuid4().hex
        try:
            with db() as c:
                c.execute('BEGIN IMMEDIATE')
                old=c.execute('SELECT * FROM access_imports WHERE source_id=? AND file_hash=?',(sid,file_hash)).fetchone()
                if old:
                    if old['start']!=start or old['end']!=end or old['complete']!=int(complete) or sampled and not old['sampled']:raise HTTPException(409,'同一文件已按其他覆盖声明导入，不能通过重复导入扩大覆盖范围')
                    return {**dict(old),'already_imported':True}
                for row in rows:
                    count+=1
                    sample=field(row,'SampleInterval','_sample_interval') if isinstance(row,dict) else None
                    if sample is not None and float(sample)>1:sampled=True
                    if count>1000000:raise ValueError('too many rows')
                    # Drop non-read operation rows before object-key mapping.
                    action=field(row,'action') if isinstance(row,dict) else None
                    if action and action not in ['GetObject','HeadObject']:continue
                    try:record=normalized_record(row,cfg)
                    except MappingError:unmapped+=1;continue
                    if record is None:continue
                    o,eid,fingerprint,has_id=record
                    if not start<=o['timestamp']<end:raise ValueError('timestamp outside declared window')
                    if not has_id:missing_ids+=1
                    old_event=c.execute('SELECT fingerprint FROM access_events WHERE source_id=? AND event_id=?',(sid,eid)).fetchone()
                    if old_event:
                        if old_event[0]!=fingerprint:raise ValueError('same event id has inconsistent content')
                        duplicates+=1;continue
                    c.execute('INSERT INTO access_events VALUES(?,?,?,?,?,?,?,?,?)',(sid,eid,fingerprint,o['key'],o['timestamp'],o['method'],o['status'],o['bytes'],int(o['external'])))
                    inserted+=1
                c.execute('INSERT INTO access_imports VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(iid,sid,file_hash,start,end,int(complete),int(sampled),unmapped,missing_ids,count,inserted,duplicates,now()))
            return {'id':iid,'rows':count,'inserted':inserted,'duplicates':duplicates,'unmapped':unmapped,'missing_ids':missing_ids,'already_imported':False}
        finally:text.detach()

    @app.post('/api/access/sources/{sid}/imports')
    async def import_logs(sid:str,request:Request,start:str,end:str,complete:bool=False,sampled:bool=False,format:str='jsonl',compressed:bool=False):
        cfg=source(sid);scope(cfg['connection_id'],cfg['bucket'])
        if format not in ['jsonl','csv']:raise HTTPException(400,'仅支持 JSONL 或 CSV')
        try:a,b=instant(start),instant(end)
        except Exception:raise HTTPException(400,'覆盖起止时间必须包含时区') from None
        if a>=b:raise HTTPException(400,'覆盖起始时间必须早于截止时间')
        total=0
        with tempfile.TemporaryFile() as file:
            async for chunk in request.stream():
                total+=len(chunk)
                if total>MAX_IMPORT:raise HTTPException(413,'单次日志最多 64 MiB，请拆分后导入')
                file.write(chunk)
            def ingest():
                if not compressed:return import_file(file,cfg,a.isoformat(),b.isoformat(),complete,sampled,format)
                file.seek(0)
                with gzip.GzipFile(fileobj=file) as packed,tempfile.TemporaryFile() as unpacked:
                    length=0
                    while True:
                        block=packed.read(1024*1024)
                        if not block:break
                        length+=len(block)
                        if length>MAX_IMPORT:raise ValueError('expanded logs too large')
                        unpacked.write(block)
                    return import_file(unpacked,cfg,a.isoformat(),b.isoformat(),complete,sampled,format)
            try:return await run_in_threadpool(ingest)
            except HTTPException:raise
            except Exception:raise HTTPException(400,'日志导入失败，未提交本次数据。请检查字段、时间范围、重复事件 ID 和文件格式；不会回显原始日志。') from None

    @app.get('/api/access/sources/{sid}/imports')
    def imports(sid:str):
        source(sid)
        with db() as c:return [dict(r) for r in c.execute('SELECT * FROM access_imports WHERE source_id=? ORDER BY created DESC LIMIT 100',(sid,))]

    @app.post('/api/protections')
    def protect(x:Protection):
        scope(x.connection_id,x.bucket)
        if x.kind=='key' and not x.value:raise HTTPException(400,'请输入完整对象键')
        if x.kind=='prefix' and not x.value and not x.confirm_all:raise HTTPException(400,'保护整个桶需要显式确认')
        expires=x.expires_at
        if expires and (expires.tzinfo is None or expires.astimezone(UTC)<=datetime.now(UTC)):raise HTTPException(400,'保护到期时间必须包含时区且晚于现在')
        value=x.value if x.kind=='key' or not x.value or x.value.endswith('/') else x.value+'/'
        pid=uuid.uuid4().hex
        with db() as c:c.execute('INSERT INTO protections VALUES(?,?,?,?,?,?,?,?)',(pid,x.connection_id,x.bucket,x.kind,value,x.reason,expires.astimezone(UTC).isoformat() if expires else None,now()))
        return {'id':pid}

    @app.get('/api/protections')
    def protections(connection_id:str,bucket:str):
        scope(connection_id,bucket)
        with db() as c:return [dict(r) for r in c.execute('SELECT * FROM protections WHERE connection_id=? AND bucket=? ORDER BY created DESC',(connection_id,bucket))]

    @app.delete('/api/protections/{pid}')
    def unprotect(pid:str):
        with db() as c:
            row=c.execute('SELECT * FROM protections WHERE id=?',(pid,)).fetchone()
            if not row:raise HTTPException(404)
            scope(row['connection_id'],row['bucket']);c.execute('DELETE FROM protections WHERE id=?',(pid,))
        return {'removed':True}

    def coverage(cfg,start,end,external):
        if not cfg:return {'sufficient':False,'reason':'尚未接入日志来源','ranges':[]}
        with db() as c:rows=c.execute('SELECT * FROM access_imports WHERE source_id=? AND start<? AND end>? ORDER BY start',(cfg['id'],end,start)).fetchall()
        ranges=[];cursor=start
        for r in rows:
            if r['complete'] and not r['sampled'] and not r['unmapped'] and not r['missing_ids']:
                ranges.append({'start':r['start'],'end':r['end']})
                if r['start']<=cursor and r['end']>cursor:cursor=r['end']
        enough=cursor>=end
        reason='已覆盖声明的统计窗口'
        if not enough:reason='日志覆盖不足、存在间断、采样、未映射记录或缺少唯一事件 ID'
        elif cfg['source_type']=='r2':enough=False;reason='R2 日志为尽力交付，且不完整覆盖 CDN 命中；仅提供观察到的证据'
        elif external and not cfg['covers_all_routes']:enough=False;reason='尚未确认日志覆盖此范围全部外部访问入口'
        return {'sufficient':enough,'reason':reason,'ranges':ranges,'window_start':start,'window_end':end,'source_type':cfg['source_type'],'scope_prefix':cfg['prefix']}

    def analysis_context(scan_id,source_id,start,end,external):
        with db() as c:job=c.execute('SELECT config,status FROM jobs WHERE id=?',(scan_id,)).fetchone()
        if not job:raise HTTPException(404,'请先选择一个扫描任务')
        scan=json.loads(job['config']);cfg=source(source_id) if source_id else None
        if cfg and (cfg['connection_id']!=scan['connection_id'] or cfg['bucket']!=scan['bucket']):raise HTTPException(400,'日志来源与扫描的连接或桶不一致')
        try:a,b=instant(start).isoformat(),instant(end).isoformat()
        except Exception:raise HTTPException(400,'统计窗口必须包含时区') from None
        if a>=b:raise HTTPException(400,'统计窗口无效')
        cov=coverage(cfg,a,b,external);cov['inventory_complete']=job['status']=='completed'
        return scan,cfg,a,b,cov,protection_rules(scan['connection_id'],scan['bucket'])

    def metrics_rows(c,scan_id,cfg,start,end,external,sort="key",descending=False):
        # A single selected source avoids counting the same CDN request twice with R2 origin logs.
        sql='''WITH usage AS (
        SELECT key,count(*) AS requests,sum(CASE WHEN status>=400 THEN 1 ELSE 0 END) AS errors,sum(CASE WHEN method='GET' AND status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS gets,
        sum(CASE WHEN method='GET' AND status=304 THEN 1 ELSE 0 END) AS get304,
        sum(CASE WHEN method='HEAD' AND (status BETWEEN 200 AND 299 OR status=304) THEN 1 ELSE 0 END) AS heads,
        sum(CASE WHEN status=304 THEN 1 ELSE 0 END) AS not_modified,
        sum(bytes) AS bytes_total,
        sum(CASE WHEN bytes IS NULL THEN 1 ELSE 0 END) AS bytes_missing,
        count(*) AS record_count
        FROM access_events WHERE source_id=? AND ts>=? AND ts<? AND (?=0 OR external=1) GROUP BY key), latest AS (SELECT key,max(ts) AS last_seen,max(CASE WHEN status BETWEEN 200 AND 299 OR status=304 THEN ts ELSE NULL END) AS last_success FROM access_events WHERE source_id=? AND ts<? AND (?=0 OR external=1) GROUP BY key)
        SELECT r.key,r.payload,u.*,l.last_seen,l.last_success FROM results r LEFT JOIN usage u ON r.key=u.key LEFT JOIN latest l ON r.key=l.key WHERE job_id=?'''
        orders={'key':'r.key','size':"json_extract(r.payload,'$.size')",'reads':'coalesce(u.gets,0)+coalesce(u.get304,0)','traffic':'coalesce(u.bytes_total,0)','last_access':'l.last_seen'}
        if sort not in orders:raise HTTPException(400,'排序字段无效')
        sql+=' ORDER BY '+orders[sort]+(' DESC' if descending else ' ASC')+',r.key'
        return c.execute(sql,(cfg['id'] if cfg else '',start,end,int(external),cfg['id'] if cfg else '',end,int(external),scan_id))

    def evidence(row,cfg,cov,rules):
        o=json.loads(row['payload']);within=cfg is not None and o['key'].startswith(cfg['prefix']);enough=cov['sufficient'] and within
        gets=int(row['gets'] or 0);heads=int(row['heads'] or 0);nm=int(row['not_modified'] or 0);reads=gets+int(row['get304'] or 0)
        why=reasons(o['key'],rules);active=bool(row['requests'])
        status='protected' if why else 'active' if active else 'no_access_observed' if enough else 'unknown'
        traffic=(int(row['bytes_total'] or 0) if enough and not row['bytes_missing'] else None)
        return {**o,'protected':bool(why),'protection_reasons':why,'access_status':status,'get_count':gets if enough else None,'head_count':heads if enough else None,'not_modified_count':nm if enough else None,'observed_gets':gets,'observed_heads':heads,'observed_304':nm,'observed_reads':reads,'observed_requests':int(row['requests'] or 0),'observed_errors':int(row['errors'] or 0),'successful_reads':reads if enough else None,'traffic_bytes':traffic,'observed_bytes':row['bytes_total'],'last_observed_access':row['last_seen'] if within else None,'last_successful_access':row['last_success'] if within else None,'coverage_sufficient':bool(enough),'byte_semantics':'cdn_edge_response_bytes' if cfg and cfg['source_type']=='cdn' else 'r2_content_length_estimate' if cfg else 'unknown','reason':'人工保护' if why else '观察到访问，不能视为未使用' if active else '在声明的完整日志范围内未观察到访问；不代表无引用' if enough else '日志或入口覆盖不足，无法判断是否闲置'}

    def matches(o,q,status,reads_max,bytes_max,exclude_protected,last_before_days=None,size_min=None,start=None,end=None):
        if q.casefold() not in o['key'].casefold():return False
        if status!='all' and o['access_status']!=status:return False
        if exclude_protected and o['protected']:return False
        if reads_max is not None and (o['successful_reads'] is None or o['successful_reads']>reads_max):return False
        if bytes_max is not None and (o['traffic_bytes'] is None or o['traffic_bytes']>bytes_max):return False
        if size_min is not None and o['size']<size_min:return False
        if last_before_days is not None:
            from datetime import timedelta
            cutoff=instant(end)-timedelta(days=last_before_days)
            if not o['coverage_sufficient'] or instant(start)>cutoff or not o['last_observed_access'] or instant(o['last_observed_access'])>=cutoff:return False
        return True

    @app.get('/api/access/analysis')
    def analyze(scan_id:str,start:str,end:str,source_id:str='',external_only:bool=True,q:str='',status:str='all',reads_max:int|None=None,bytes_max:int|None=None,exclude_protected:bool=False,page:int=1,page_size:int=50,last_before_days:int|None=None,size_min:int|None=None,sort:str='key',descending:bool=False):
        if page<1 or not 1<=page_size<=200 or status not in ['all','active','no_access_observed','unknown','protected'] or reads_max is not None and reads_max<0 or bytes_max is not None and bytes_max<0:raise HTTPException(400,'分析筛选或分页无效')
        if sort not in ['key','size','reads','traffic','last_access'] or last_before_days is not None and last_before_days<0 or size_min is not None and size_min<0:raise HTTPException(400,'筛选或排序无效')
        scan,cfg,a,b,cov,rules=analysis_context(scan_id,source_id,start,end,external_only)
        summary={'active':0,'no_access_observed':0,'unknown':0,'protected':0};items=[];total=size=0
        with db() as c:
            for row in metrics_rows(c,scan_id,cfg,a,b,external_only,sort,descending):
                o=evidence(row,cfg,cov,rules);summary[o['access_status']]+=1
                if matches(o,q,status,reads_max,bytes_max,exclude_protected,last_before_days,size_min,a,b):
                    if (page-1)*page_size<=total<page*page_size:items.append(o)
                    total+=1;size+=o['size']
        return {'items':items,'total':total,'bytes':size,'summary':summary,'coverage':cov,'scan':scan}

    @app.get('/api/access/export')
    def export(scan_id:str,start:str,end:str,source_id:str='',external_only:bool=True,q:str='',status:str='all',reads_max:int|None=None,bytes_max:int|None=None,exclude_protected:bool=False,last_before_days:int|None=None,size_min:int|None=None,sort:str='key',descending:bool=False):
        if sort not in ['key','size','reads','traffic','last_access'] or last_before_days is not None and last_before_days<0 or size_min is not None and size_min<0:raise HTTPException(400,'筛选或排序无效')
        scan,cfg,a,b,cov,rules=analysis_context(scan_id,source_id,start,end,external_only)
        def stream():
            with db() as c:
                for row in metrics_rows(c,scan_id,cfg,a,b,external_only,sort,descending):
                    o=evidence(row,cfg,cov,rules)
                    if matches(o,q,status,reads_max,bytes_max,exclude_protected,last_before_days,size_min,a,b):yield json.dumps(o,ensure_ascii=False)+'\n'
        return StreamingResponse(stream(),media_type='application/x-ndjson',headers={'Content-Disposition':'attachment; filename="access-analysis.jsonl"'})

    return {'decorate':decorate,'decorator':decorator,'source':source,'import_file':import_file,'scope':scope}
