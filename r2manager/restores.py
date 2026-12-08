"""Frozen restore plans. Writes are create-only, including multipart completion."""
import base64
from datetime import datetime
import hashlib
import io
import json
import math
from pathlib import Path
from typing import Literal
import threading
import uuid
from botocore.exceptions import ClientError
from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from .backups import checked_path

CHUNK = 1024 * 1024
MULTIPART_THRESHOLD = 64 * CHUNK
PART_SIZE = 64 * CHUNK
METADATA_FIELDS = {'ContentType','ContentEncoding','ContentDisposition','ContentLanguage','CacheControl','Expires','Metadata'}


class PlanRequest(BaseModel):
    source_directory: str = Field(min_length=1,max_length=2000)
    connection_id: str
    bucket: str = Field(min_length=1)
    target_prefix: str = Field(default='',max_length=1024)
    existing_policy: Literal['skip','overwrite'] = 'skip'


class ExecuteRequest(BaseModel):
    confirm_bucket: str
    confirm_overwrite: bool = False
    overwrite_bucket: str = ''


class Interrupted(Exception):
    pass


class PartReader(io.RawIOBase):
    def __init__(self, file, start, size):
        self.file,self.start,self.size,self.position=file,start,size,0
        self.file.seek(start)
    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.position
    def seek(self, offset, whence=0):
        pos=offset if whence==0 else self.position+offset if whence==1 else self.size+offset
        if not 0<=pos<=self.size: raise ValueError('invalid seek')
        self.file.seek(self.start+pos);self.position=pos;return pos
    def read(self, n=-1):
        n=self.size-self.position if n is None or n<0 else min(n,self.size-self.position)
        value=self.file.read(n);self.position+=len(value);return value


def hash_stream(file, check=lambda:None, size=None, combined=None):
    sha,md5=hashlib.sha256(),hashlib.md5()
    left=size
    while left is None or left:
        check();chunk=file.read(CHUNK if left is None else min(CHUNK,left))
        if not chunk:
            if left: raise ValueError('short file')
            break
        sha.update(chunk);md5.update(chunk)
        if combined is not None: combined.update(chunk)
        if left is not None:left-=len(chunk)
    return sha.hexdigest(),base64.b64encode(md5.digest()).decode()


def missing(exc):
    return isinstance(exc,ClientError) and str(exc.response.get('Error',{}).get('Code')) in ['404','NoSuchKey','NotFound']


def conflict(exc):
    return isinstance(exc,ClientError) and str(exc.response.get('Error',{}).get('Code')) in ['412','PreconditionFailed','409','ConditionalRequestConflict']


def metadata_args(metadata):
    if not isinstance(metadata,dict):raise ValueError('invalid metadata')
    result={}
    for key,value in metadata.items():
        if key not in METADATA_FIELDS:continue
        if key=='Metadata':
            if not isinstance(value,dict) or not all(isinstance(k,str) and isinstance(v,str) for k,v in value.items()):raise ValueError('invalid custom metadata')
            if any('\r' in k+v or '\n' in k+v for k,v in value.items()):raise ValueError('invalid header')
        elif key=='Expires':
            value=datetime.fromisoformat(value.replace('Z','+00:00'))
            if value.tzinfo is None:raise ValueError('timezone missing')
        elif not isinstance(value,str) or '\r' in value or '\n' in value:raise ValueError('invalid metadata header')
        result[key]=value
    return result


def install(app,db,connection,now):
    workers=set();lock=threading.Lock()
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS restores(id TEXT PRIMARY KEY,config TEXT,status TEXT,phase TEXT,error TEXT,created TEXT,updated TEXT);
        CREATE TABLE IF NOT EXISTS restore_items(job_id TEXT,key TEXT,payload TEXT,status TEXT,uploaded INTEGER DEFAULT 0,etag TEXT,upload_id TEXT,parts TEXT DEFAULT '[]',error TEXT,PRIMARY KEY(job_id,key));''')
        c.execute("UPDATE restores SET status='paused' WHERE status IN ('preparing','running')")

    def job_row(jid):
        with db() as c:r=c.execute('SELECT * FROM restores WHERE id=?',(jid,)).fetchone()
        if not r:raise HTTPException(404,'恢复任务不存在')
        return dict(r)

    def check(jid):
        if job_row(jid)['status'] not in ['preparing','running']:raise Interrupted()

    def target(cfg):
        d,s3=connection(cfg['connection_id'])
        if d['demo']:raise ValueError('模拟连接不能作为真实恢复目标')
        if d['buckets'] and cfg['bucket'] not in d['buckets']:raise ValueError('目标桶不在连接白名单内')
        return s3

    def exists(s3,bucket,key):
        try:return s3.head_object(Bucket=bucket,Key=key)
        except Exception as exc:
            if missing(exc):return None
            raise

    def local_file(cfg,o):
        path=checked_path(Path(cfg['source_directory']),o['local_path'])
        if not path.is_file():raise ValueError('本地文件缺失')
        if path.stat().st_size!=o['size']:raise ValueError('本地文件大小已变化')
        return path

    def manifest_header(root):
        path=checked_path(root,'summary.json')
        if path.stat().st_size>2*1024*1024:raise ValueError('备份摘要过大')
        with path.open(encoding='utf-8') as f:summary=json.load(f)
        if summary.get('demo'):raise ValueError('模拟备份只有占位文件，不能恢复到真实桶')
        if summary.get('status')!='completed' or not summary.get('listing_complete'):raise ValueError('备份尚未完整完成')
        if type(summary.get('total_objects')) is not int or summary['total_objects']<0:raise ValueError('备份缺少有效对象总数')
        return summary

    def prepare(jid,cfg):
        root=Path(cfg['source_directory']);summary=manifest_header(root);s3=target(cfg)
        with db() as c:c.execute('DELETE FROM restore_items WHERE job_id=?',(jid,))
        count=0
        with checked_path(root,'manifest.jsonl').open(encoding='utf-8') as manifest:
            for line in iter(lambda:manifest.readline(1024*1024+1),''):
                check(jid)
                if len(line)>1024*1024:raise ValueError('单条备份清单过大')
                o=json.loads(line)
                if o.get('demo') or o.get('status')!='done':raise ValueError('清单包含模拟或未完成对象')
                key=o.get('key');size=o.get('size');sha=o.get('sha256')
                if not isinstance(key,str) or not 1<=len(key.encode('utf-8'))<=1024 or '\x00' in key:raise ValueError('对象键无效')
                if type(size) is not int or not 0<=size<=5*1024**4:raise ValueError('对象大小无效')
                if not isinstance(sha,str) or len(sha)!=64 or any(x not in '0123456789abcdef' for x in sha):raise ValueError('SHA-256 无效')
                if not isinstance(o.get('local_path'),str):raise ValueError('本地映射路径无效')
                dest=cfg['target_prefix']+key
                if len(dest.encode('utf-8'))>1024:raise ValueError('添加前缀后对象键过长')
                o={k:o[k] for k in ['key','size','sha256','local_path']};o['target_key']=dest
                # Re-read metadata from this same JSON record, with an explicit whitelist.
                raw=json.loads(line);o['metadata']=raw.get('metadata',{});metadata_args(o['metadata'])
                path=local_file(cfg,o)
                with path.open('rb') as f:actual,_=hash_stream(f,lambda:check(jid))
                if actual!=sha:raise ValueError('本地文件 SHA-256 校验失败')
                present=exists(s3,cfg['bucket'],dest)
                overwrite=present is not None and cfg.get('existing_policy','skip')=='overwrite'
                if overwrite:
                    if not present.get('ETag'):raise ValueError('目标缺少 ETag，无法受控覆盖')
                    o['expected_target']={'etag':present['ETag'],'size':present.get('ContentLength'),'modified':present['LastModified'].isoformat() if present.get('LastModified') else None}
                o['action']='overwrite' if overwrite else 'skip' if present is not None else 'create'
                with db() as c:
                    c.execute('INSERT INTO restore_items(job_id,key,payload,status) VALUES(?,?,?,?)',(jid,key,json.dumps(o,ensure_ascii=False),'skipped_exists' if present is not None and not overwrite else 'pending'))
                    c.execute('UPDATE restores SET updated=? WHERE id=?',(now(),jid))
                count+=1
        if count!=summary['total_objects']:raise ValueError('备份清单对象数量不匹配')
        with db() as c:c.execute("UPDATE restores SET status='planned',error=NULL,updated=? WHERE id=? AND status='preparing'",(now(),jid))

    def item_update(jid,key,**values):
        with db() as c:
            c.execute('UPDATE restore_items SET '+','.join(k+'=?' for k in values)+' WHERE job_id=? AND key=?',tuple(values.values())+(jid,key))
            c.execute('UPDATE restores SET updated=? WHERE id=?',(now(),jid))

    def abort(s3,cfg,item):
        if item['upload_id']:
            try:
                o=json.loads(item['payload']);s3.abort_multipart_upload(Bucket=cfg['bucket'],Key=o['target_key'],UploadId=item['upload_id'])
                item_update(cfg['id'],item['key'],upload_id=None,parts='[]')
            except ClientError as exc:
                if str(exc.response.get('Error',{}).get('Code'))=='NoSuchUpload':item_update(cfg['id'],item['key'],upload_id=None,parts='[]')
                else:raise

    def upload(jid,cfg,s3,item):
        check(jid);o=json.loads(item['payload']);key=o['target_key']
        present=exists(s3,cfg['bucket'],key)
        if o.get('action')=='overwrite':
            expected=o['expected_target']
            modified=present['LastModified'].isoformat() if present and present.get('LastModified') else None
            if present is None or present.get('ETag')!=expected['etag'] or present.get('ContentLength')!=expected['size'] or modified!=expected['modified']:
                abort(s3,cfg,item);item_update(jid,item['key'],status='skipped_changed',error='目标对象自计划生成后已变化或消失，请重新生成计划。');return
            condition={'IfMatch':expected['etag']}
        else:
            if present is not None:
                abort(s3,cfg,item);item_update(jid,item['key'],status='skipped_exists',error=None);return
            condition={'IfNoneMatch':'*'}
        path=local_file(cfg,o)
        with path.open('rb') as f:
            sha,md5=hash_stream(f,lambda:check(jid))
            if sha!=o['sha256']:raise ValueError('本地文件 SHA-256 校验失败')
            f.seek(0);check(jid);meta=metadata_args(o['metadata'])
            if o['size']<MULTIPART_THRESHOLD:
                response=s3.put_object(Bucket=cfg['bucket'],Key=key,Body=f,ContentLength=o['size'],ContentMD5=md5,**condition,**meta)
            else:
                upload_id=item['upload_id'];parts=json.loads(item['parts']);part_size=max(PART_SIZE,math.ceil(o['size']/9999/CHUNK)*CHUNK)
                if not upload_id:
                    upload_id=s3.create_multipart_upload(Bucket=cfg['bucket'],Key=key,**meta)['UploadId']
                    item_update(jid,item['key'],upload_id=upload_id,parts='[]');parts=[]
                combined=hashlib.sha256();done={p['PartNumber']:p for p in parts};total_parts=math.ceil(o['size']/part_size)
                for number in range(1,total_parts+1):
                    check(jid);start=(number-1)*part_size;length=min(part_size,o['size']-start)
                    f.seek(start);_,part_md5=hash_stream(f,lambda:check(jid),length,combined)
                    if number not in done:
                        part=PartReader(f,start,length)
                        response=s3.upload_part(Bucket=cfg['bucket'],Key=key,UploadId=upload_id,PartNumber=number,Body=part,ContentLength=length,ContentMD5=part_md5)
                        done[number]={'PartNumber':number,'ETag':response['ETag']}
                        item_update(jid,item['key'],parts=json.dumps([done[n] for n in sorted(done)]),uploaded=min(o['size'],sum(min(part_size,o['size']-(n-1)*part_size) for n in done)))
                if combined.hexdigest()!=o['sha256']:raise ValueError('分片上传期间本地内容已变化')
                check(jid)
                response=s3.complete_multipart_upload(Bucket=cfg['bucket'],Key=key,UploadId=upload_id,MultipartUpload={'Parts':[done[n] for n in sorted(done)]},**condition)
            # A successful write is recorded even if pause arrived during the committing request.
            item_update(jid,item['key'],status='done',uploaded=o['size'],etag=response.get('ETag'),upload_id=None,parts='[]',error=None)

    def cleanup_cancelled(jid,cfg,s3):
        with db() as c:items=c.execute('SELECT * FROM restore_items WHERE job_id=? AND upload_id IS NOT NULL',(jid,)).fetchall()
        for item in items:
            try:abort(s3,cfg,item)
            except Exception:item_update(jid,item['key'],error='取消后未完成分片清理失败，请检查目标桶的未完成上传。')

    def run(jid):
        cfg=None;s3=None
        try:
            job=job_row(jid);cfg=json.loads(job['config']);check(jid)
            if job['phase']=='planning':prepare(jid,cfg)
            else:
                s3=target(cfg);last=None
                while True:
                    check(jid)
                    with db() as c:item=c.execute("SELECT * FROM restore_items WHERE job_id=? AND status IN ('pending','failed') AND (? IS NULL OR key>?) ORDER BY key LIMIT 1",(jid,last,last)).fetchone()
                    if not item:break
                    last=item['key']
                    try:upload(jid,cfg,s3,item)
                    except Interrupted:raise
                    except Exception as exc:
                        if conflict(exc):
                            # Atomic create-only conflict: no existing object was overwritten.
                            with db() as c:fresh=c.execute('SELECT * FROM restore_items WHERE job_id=? AND key=?',(jid,item['key'])).fetchone()
                            try:abort(s3,cfg,fresh)
                            except Exception:pass
                            item_update(jid,item['key'],status='skipped_changed' if json.loads(item['payload']).get('action')=='overwrite' else 'skipped_exists',error='目标对象已存在或发生并发冲突，已保留目标内容。')
                        elif isinstance(exc,ClientError) and str(exc.response.get('Error',{}).get('Code'))=='NoSuchUpload':
                            item_update(jid,item['key'],status='failed',upload_id=None,parts='[]',uploaded=0,error='原分片任务已过期；重试会创建新的分片上传。')
                        else:item_update(jid,item['key'],status='failed',error='恢复失败：请检查读写权限、网络、本地文件是否变化及分片上传状态。')
                with db() as c:
                    failed=c.execute("SELECT count(*) FROM restore_items WHERE job_id=? AND status='failed'",(jid,)).fetchone()[0]
                    unfinished=c.execute('SELECT count(*) FROM restore_items WHERE job_id=? AND upload_id IS NOT NULL',(jid,)).fetchone()[0]
                    c.execute("UPDATE restores SET status=?,updated=? WHERE id=? AND status='running'",('completed_with_errors' if failed or unfinished else 'completed',now(),jid))
        except Interrupted:pass
        except Exception as exc:
            message='恢复计划校验失败：请检查完整备份清单、文件 SHA-256、路径和目标桶读取权限。' if job_row(jid)['phase']=='planning' else '恢复任务失败，请检查目标连接及权限后重试。'
            with db() as c:c.execute("UPDATE restores SET status='failed',error=?,updated=? WHERE id=? AND status IN ('preparing','running')",(message,now(),jid))
        finally:
            if cfg and job_row(jid)['status']=='cancelled':
                try:cleanup_cancelled(jid,cfg,s3 or target(cfg))
                except Exception:
                    with db() as c:c.execute('UPDATE restores SET error=? WHERE id=?',('取消后分片清理未完成，请检查目标连接和未完成上传。',jid))
            with lock:workers.discard(jid)
            if job_row(jid)['status'] in ['running','preparing']:launch(jid)

    def launch(jid):
        with lock:
            if jid in workers:return
            workers.add(jid)
        threading.Thread(target=run,args=(jid,),daemon=True).start()

    @app.post('/api/restores')
    def create(x:PlanRequest):
        d,_=connection(x.connection_id)
        if d['demo']:raise HTTPException(400,'请选择真实 R2 目标连接；模拟备份不能恢复到真实桶')
        if d['buckets'] and x.bucket not in d['buckets']:raise HTTPException(403,'目标桶不在连接授权范围内')
        root=Path(x.source_directory).expanduser()
        if not root.is_absolute() or not root.is_dir():raise HTTPException(400,'请选择有效的本地备份文件夹')
        root=root.resolve()
        try:manifest_header(root);checked_path(root,'manifest.jsonl').stat()
        except Exception:raise HTTPException(400,'请选择包含完整 summary.json 和 manifest.jsonl 的真实备份文件夹；模拟或不完整备份不能恢复') from None
        jid=uuid.uuid4().hex;prefix=x.target_prefix
        if '\x00' in prefix:raise HTTPException(400,'目标附加目录不能包含空字符')
        if prefix and not prefix.endswith('/'):prefix+='/'
        cfg={'id':jid,'source_directory':str(root),'connection_id':x.connection_id,'bucket':x.bucket,'target_prefix':prefix,'existing_policy':x.existing_policy}
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            if c.execute("SELECT 1 FROM restores WHERE status IN ('preparing','running')").fetchone():raise HTTPException(409,'已有恢复任务处理，请暂停或等待结束')
            c.execute('INSERT INTO restores VALUES(?,?,?,?,?,?,?)',(jid,json.dumps(cfg,ensure_ascii=False),'preparing','planning',None,now(),now()))
        launch(jid);return {'id':jid}

    @app.get('/api/restores')
    def jobs():
        with db() as c:rows=c.execute('SELECT id,config,status,phase,created FROM restores ORDER BY created DESC LIMIT 50').fetchall()
        return [{**dict(r),'config':json.loads(r['config'])} for r in rows]

    @app.get('/api/restores/{jid}')
    def detail(jid:str):
        job=job_row(jid)
        with db() as c:
            totals=c.execute("SELECT count(*) AS total,coalesce(sum(json_extract(payload,'$.size')),0) AS bytes,coalesce(sum(uploaded),0) AS uploaded,count(CASE WHEN status='done' THEN 1 END) AS done,count(CASE WHEN status IN ('skipped_exists','skipped_changed') THEN 1 END) AS skipped,count(CASE WHEN json_extract(payload,'$.action')='overwrite' THEN 1 END) AS overwrite_count,count(CASE WHEN status='failed' THEN 1 END) AS failed FROM restore_items WHERE job_id=?",(jid,)).fetchone()
            items=c.execute('SELECT payload,status,error FROM restore_items WHERE job_id=? ORDER BY key LIMIT 30',(jid,)).fetchall()
            cleanup=c.execute('SELECT count(*) FROM restore_items WHERE job_id=? AND upload_id IS NOT NULL',(jid,)).fetchone()[0]
        return {**job,'config':json.loads(job['config']),**dict(totals),'items':[{**{k:v for k,v in json.loads(r['payload']).items() if k in ['key','target_key','size','action']},'status':r['status'],'error':r['error']} for r in items],'worker_active':jid in workers,'incomplete_uploads':cleanup}

    @app.post('/api/restores/{jid}/execute')
    def execute(jid:str,x:ExecuteRequest):
        with db() as c:
            c.execute('BEGIN IMMEDIATE');r=c.execute('SELECT * FROM restores WHERE id=?',(jid,)).fetchone()
            if not r:raise HTTPException(404)
            cfg=json.loads(r['config'])
            if x.confirm_bucket!=cfg['bucket']:raise HTTPException(400,'请确认计划中指定的目标桶')
            if cfg.get('existing_policy','skip')=='overwrite' and (not x.confirm_overwrite or x.overwrite_bucket!=cfg['bucket']):
                raise HTTPException(400,'覆盖模式需要再次确认目标桶和覆盖操作')
            if r['phase']=='uploading' and r['status'] in ['running','completed','completed_with_errors']:return {'status':r['status']}
            if r['status']!='planned':raise HTTPException(409,'请等待本地校验完成并查看恢复计划')
            if c.execute("SELECT 1 FROM file_operations WHERE status='running'").fetchone():raise HTTPException(409,'文件写入操作正在运行，请等待完成')
            if c.execute("SELECT 1 FROM deletions WHERE status='running'").fetchone():raise HTTPException(409,'清理删除正在运行，请等待结束后恢复')
            if c.execute("SELECT 1 FROM restores WHERE id!=? AND status IN ('preparing','running')",(jid,)).fetchone():raise HTTPException(409,'另一个恢复任务正在处理')
            c.execute("UPDATE restores SET status='running',phase='uploading',updated=? WHERE id=?",(now(),jid))
        launch(jid);return {'status':'running'}

    @app.post('/api/restores/{jid}/{action}')
    def control(jid:str,action:str):
        if action not in ['pause','resume','cancel']:raise HTTPException(404)
        with db() as c:
            c.execute('BEGIN IMMEDIATE');r=c.execute('SELECT * FROM restores WHERE id=?',(jid,)).fetchone()
            if not r:raise HTTPException(404)
            allowed={'pause':['running','preparing'],'resume':['paused','failed','completed_with_errors'],'cancel':['running','preparing','planned','paused','failed','completed_with_errors']}
            if r['status'] not in allowed[action]:raise HTTPException(409,'当前状态不能执行此操作')
            status='paused' if action=='pause' else 'cancelled' if action=='cancel' else 'preparing' if r['phase']=='planning' else 'running'
            if action=='resume' and c.execute("SELECT 1 FROM file_operations WHERE status='running'").fetchone():raise HTTPException(409,'文件写入操作正在运行，请等待完成')
            if action=='resume' and c.execute("SELECT 1 FROM deletions WHERE status='running'").fetchone():raise HTTPException(409,'清理删除正在运行，请等待结束后恢复')
            if action=='resume' and c.execute("SELECT 1 FROM restores WHERE id!=? AND status IN ('preparing','running')",(jid,)).fetchone():raise HTTPException(409,'另一个恢复任务正在处理')
            c.execute('UPDATE restores SET status=?,error=NULL,updated=? WHERE id=?',(status,now(),jid))
        if action in ['resume','cancel']:launch(jid)
        return {'status':status}

    @app.get('/api/restores/{jid}/report')
    def report(jid:str):
        job_row(jid)
        def stream():
            with db() as c:
                for r in c.execute('SELECT payload,status,etag,error FROM restore_items WHERE job_id=? ORDER BY key',(jid,)):
                    yield json.dumps({**json.loads(r['payload']),'status':r['status'],'restored_etag':r['etag'],'error':r['error']},ensure_ascii=False)+'\n'
        return StreamingResponse(stream(),media_type='application/x-ndjson',headers={'Content-Disposition':'attachment; filename="restore-report.jsonl"'})
    return {'workers':workers}
