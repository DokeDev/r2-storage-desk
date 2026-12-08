"""Frozen, conditional file writes; copy-before-delete moves, local backups and audit."""
import base64
import hashlib
import json
import math
from pathlib import Path
import shutil
import threading
from typing import Literal
import uuid
from botocore.exceptions import ClientError
from fastapi import HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from .backups import BackupRequest, checked_path, digest_file
from .restores import METADATA_FIELDS

MAX_UPLOAD = 256 * 1024 * 1024
COPY_LIMIT = 5 * 1024**3


class Target(BaseModel):
    key: str
    target_key: str


class UploadFile(BaseModel):
    key: str
    size: int = Field(ge=0, le=MAX_UPLOAD)
    content_type: str = Field(default='application/octet-stream', max_length=200)


class Plan(BaseModel):
    kind: Literal['upload', 'folder', 'copy', 'move', 'rename']
    connection_id: str
    bucket: str
    policy: Literal['skip', 'overwrite'] = 'skip'
    scan_id: str = ''
    targets: list[Target] = Field(default_factory=list, max_length=100)
    files: list[UploadFile] = Field(default_factory=list, max_length=100)
    folder_key: str = ''
    destination: str = ''


class Confirm(BaseModel):
    confirm_bucket: str
    confirmed: bool = False
    confirm_overwrite: bool = False
    writers_paused: bool = False


class Stopped(Exception):
    pass


def valid_key(key):
    if not key or len(key.encode('utf-8')) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in key):
        raise HTTPException(400, '对象键不能为空，最多 1024 UTF-8 字节，不能包含控制字符')
    return key


def snapshot(head):
    return {'etag': head.get('ETag'), 'size': head.get('ContentLength'), 'modified': head['LastModified'].isoformat() if head.get('LastModified') else None}


def exists(s3, bucket, key):
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if str(exc.response.get('Error', {}).get('Code')) in ('404', 'NoSuchKey', 'NotFound'):
            return None
        raise


def conditional_copy(s3, source, target, item, condition):
    """Cloudflare destination conditions are extension headers, absent in botocore's model."""
    uid = 'r2-copy-' + uuid.uuid4().hex
    def headers(params, **kwargs):
        params['headers']['cf-copy-destination-if-match' if 'IfMatch' in condition else 'cf-copy-destination-if-none-match'] = condition.get('IfMatch', '*')
    s3.meta.events.register('before-call.s3.CopyObject', headers, unique_id=uid)
    try:
        return s3.copy_object(Bucket=target, Key=item['target_key'], CopySource={'Bucket': source, 'Key': item['key']}, CopySourceIfMatch=item['etag'], MetadataDirective='COPY')['CopyObjectResult']['ETag']
    finally:
        s3.meta.events.unregister('before-call.s3.CopyObject', unique_id=uid)


def install(app, db, connection, now, data, backups, restores, deletions):
    workers = set(); lock = threading.Lock()
    staging = data.resolve() / 'uploads'; staging.mkdir(mode=0o700, exist_ok=True)
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS file_operations(id TEXT PRIMARY KEY,config TEXT,status TEXT,backup_id TEXT,error TEXT,created TEXT,updated TEXT);
        CREATE TABLE IF NOT EXISTS file_operation_items(job_id TEXT,idx INTEGER,payload TEXT,status TEXT,error TEXT,etag TEXT,upload_id TEXT,PRIMARY KEY(job_id,idx));''')
        c.execute("UPDATE file_operation_items SET status='uncertain',error='程序中断，请核对云端，禁止自动重试' WHERE status IN ('writing','removing')")
        c.execute("UPDATE file_operations SET status='interrupted',error='程序中断，未自动继续写入或删除' WHERE status IN ('running','creating','cleaning')")
        c.execute("UPDATE file_operation_items SET status='awaiting_upload',error=NULL WHERE status='receiving'")

    def row(jid):
        with db() as c:r=c.execute('SELECT * FROM file_operations WHERE id=?',(jid,)).fetchone()
        if not r:raise HTTPException(404,'文件操作任务不存在')
        return {**dict(r),'config':json.loads(r['config'])}

    def protect(c,cid,bucket,key):
        return bool(c.execute("SELECT 1 FROM protections WHERE connection_id=? AND bucket=? AND (expires IS NULL OR expires>?) AND ((kind='key' AND value=?) OR (kind='prefix' AND substr(?,1,length(value))=value)) LIMIT 1",(cid,bucket,now(),key,key)).fetchone())

    def connect(cfg):
        d,s3=connection(cfg['connection_id'],no_retries=True)
        for b in [cfg['bucket'],cfg.get('source_bucket',cfg['bucket'])]:
            if not b or d['buckets'] and b not in d['buckets']:raise HTTPException(403,'桶不在连接授权范围内')
        if d['demo']!=cfg['demo']:raise HTTPException(409,'连接类型已变化')
        return d,s3

    def update(jid,idx,**values):
        with db() as c:
            c.execute('UPDATE file_operation_items SET '+','.join(k+'=?' for k in values)+' WHERE job_id=? AND idx=?',tuple(values.values())+(jid,idx))
            c.execute('UPDATE file_operations SET updated=? WHERE id=?',(now(),jid))

    def check(jid):
        if row(jid)['status']!='running':raise Stopped()

    def busy(c):
        return workers or restores['workers'] or deletions['workers'] or c.execute("SELECT 1 FROM restores WHERE status='running'").fetchone() or c.execute("SELECT 1 FROM deletions WHERE status='running'").fetchone() or c.execute("SELECT 1 FROM file_operations WHERE status='running'").fetchone()

    def backup_ready(j):
        if j['config']['kind'] not in ('move','rename'):return True
        if not j['backup_id']:return False
        b=backups['detail'](j['backup_id'])
        return b['status']=='completed' and not b['worker_active'] and b['listing_complete'] and not b['failed']

    @app.post('/api/file-operations')
    def create(x:Plan):
        d,s3=connection(x.connection_id)
        if not x.bucket or d['buckets'] and x.bucket not in d['buckets']:raise HTTPException(403,'目标桶不在连接授权范围内')
        cfg={'kind':x.kind,'connection_id':x.connection_id,'bucket':x.bucket,'source_bucket':x.bucket,'policy':x.policy,'demo':d['demo']}
        items=[];frozen=[];source_keys=set()
        if x.kind in ('copy','move','rename'):
            if not x.targets or x.kind=='rename' and len(x.targets)!=1:raise HTTPException(400,'复制/移动需选择文件；重命名每次仅一个文件')
            with db() as c:
                scan=c.execute('SELECT config FROM jobs WHERE id=?',(x.scan_id,)).fetchone()
                if not scan:raise HTTPException(404,'来源扫描不存在')
                sc=json.loads(scan[0])
                if sc['connection_id']!=x.connection_id:raise HTTPException(400,'仅支持同一连接内的桶；不能跨账户复制')
                cfg['source_bucket']=sc['bucket'];cfg['scan_id']=x.scan_id
                if d['buckets'] and sc['bucket'] not in d['buckets']:raise HTTPException(403,'来源桶不在授权范围内')
                for t in x.targets:
                    r=c.execute('SELECT payload FROM results WHERE job_id=? AND key=?',(x.scan_id,t.key)).fetchone()
                    if not r or t.key in source_keys:raise HTTPException(400,'来源不属于扫描或重复选择')
                    source_keys.add(t.key);o=json.loads(r[0]);valid_key(t.target_key)
                    if not o.get('etag') or o.get('placeholder'):raise HTTPException(400,'不支持目录占位或缺少 ETag 的来源')
                    if x.kind=='rename' and (x.bucket!=sc['bucket'] or t.key.rpartition('/')[0]!=t.target_key.rpartition('/')[0]):raise HTTPException(400,'重命名需保留原目录，跨目录请使用移动')
                    if sc['bucket']==x.bucket and t.key==t.target_key:raise HTTPException(400,'源路径与目标路径相同')
                    items.append({**o,'target_key':t.target_key})
            if cfg['source_bucket']==x.bucket and source_keys.intersection(o['target_key'] for o in items):raise HTTPException(400,'目标不能覆盖本批次的其他来源，请拆分操作')
        elif x.kind=='upload':
            if not x.files:raise HTTPException(400,'请选择要上传的文件')
            if sum(f.size for f in x.files)>1024**3:raise HTTPException(400,'每批暂存总容量最多 1 GiB')
            for f in x.files:
                valid_key(f.key)
                if f.key.endswith('/') or '\r' in f.content_type or '\n' in f.content_type:raise HTTPException(400,'上传目标必须是文件路径，类型不能含换行')
                items.append({'key':f.key,'target_key':f.key,'size':f.size,'content_type':f.content_type})
        else:
            key=valid_key(x.folder_key if x.folder_key.endswith('/') else x.folder_key+'/')
            if key=='/':raise HTTPException(400,'请输入目录名称')
            items=[{'key':key,'target_key':key,'size':0,'content_type':'application/x-directory'}]
            cfg['policy']='skip'
        if len({o['target_key'] for o in items})!=len(items):raise HTTPException(400,'多个来源映射到了同一个目标，请调整路径')
        # Freeze destination identities before staging/confirmation. Read failures are never treated as absence.
        try:
            for o in items:
                target=exists(s3,x.bucket,o['target_key']) if not d['demo'] else None
                o['expected_target']=snapshot(target) if target else None
        except Exception:raise HTTPException(400,'无法核对目标路径或读取权限，未创建写入任务') from None
        jid=uuid.uuid4().hex
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute('INSERT INTO file_operations VALUES(?,?,?,?,?,?,?)',(jid,json.dumps(cfg),'creating',None,None,now(),now()))
            for idx,o in enumerate(items):
                source_protected=x.kind in ('move','rename') and protect(c,x.connection_id,cfg['source_bucket'],o['key'])
                target_protected=protect(c,x.connection_id,x.bucket,o['target_key'])
                state='protected' if source_protected or target_protected else 'skipped_exists' if o['expected_target'] and cfg['policy']=='skip' else 'awaiting_upload' if x.kind=='upload' else 'pending'
                c.execute('INSERT INTO file_operation_items VALUES(?,?,?,?,?,?,?)',(jid,idx,json.dumps(o,ensure_ascii=False),state,None,None,None))
                if state=='pending' and x.kind in ('move','rename'):frozen.append({k:v for k,v in o.items() if k not in ('target_key','expected_target')})
        try:
            bid=None
            if frozen:
                b=backups['create_selected'](BackupRequest(connection_id=x.connection_id,bucket=cfg['source_bucket'],prefixes=[''],destination=x.destination),frozen);bid=b['id']
            with db() as c:c.execute('UPDATE file_operations SET status=?,backup_id=? WHERE id=?',('staging' if c.execute("SELECT 1 FROM file_operation_items WHERE job_id=? AND status='awaiting_upload'",(jid,)).fetchone() else 'planned',bid,jid))
        except Exception:
            with db() as c:c.execute("UPDATE file_operations SET status='failed',error='无法创建移动前本地备份，未执行云端操作' WHERE id=?",(jid,))
            raise HTTPException(409,'无法创建本地备份，请选择保存目录并检查备份任务') from None
        return detail(jid)

    @app.post('/api/file-operations/{jid}/uploads/{idx}')
    async def stage_file(jid:str,idx:int,request:Request):
        j=row(jid)
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            item=c.execute('SELECT * FROM file_operation_items WHERE job_id=? AND idx=?',(jid,idx)).fetchone()
            state=c.execute('SELECT status FROM file_operations WHERE id=?',(jid,)).fetchone()[0]
            if state!='staging' or not item or item['status']!='awaiting_upload':raise HTTPException(409,'该文件不需要上传或任务状态已变化')
            c.execute("UPDATE file_operation_items SET status='receiving' WHERE job_id=? AND idx=?",(jid,idx))
        o=json.loads(item['payload']);path=checked_path(staging,jid+'-'+str(idx)+'.bin');size=0;sha=hashlib.sha256();md5=hashlib.md5()
        try:
            with path.open('wb') as out:
                async for chunk in request.stream():
                    size+=len(chunk)
                    if size>o['size'] or size>MAX_UPLOAD:raise HTTPException(413,'上传数据超过文件声明大小或 256 MiB 限制')
                    if shutil.disk_usage(staging).free<len(chunk)+16*1024**2:raise HTTPException(400,'本地暂存空间不足')
                    out.write(chunk);sha.update(chunk);md5.update(chunk)
                out.flush()
                import os
                os.fsync(out.fileno())
            if size!=o['size']:raise HTTPException(400,'上传不完整，请重选文件')
            o.update(sha256=sha.hexdigest(),md5=base64.b64encode(md5.digest()).decode(),staged_path=path.name)
            with db() as c:
                c.execute('BEGIN IMMEDIATE')
                if c.execute('SELECT status FROM file_operations WHERE id=?',(jid,)).fetchone()[0]!='staging':raise HTTPException(409,'任务已取消')
                c.execute("UPDATE file_operation_items SET status='pending',payload=? WHERE job_id=? AND idx=?",(json.dumps(o),jid,idx))
                if not c.execute("SELECT 1 FROM file_operation_items WHERE job_id=? AND status IN ('awaiting_upload','receiving')",(jid,)).fetchone():c.execute("UPDATE file_operations SET status='planned' WHERE id=?",(jid,))
        except BaseException:
            path.unlink(missing_ok=True)
            with db() as c:c.execute("UPDATE file_operation_items SET status='awaiting_upload' WHERE job_id=? AND idx=? AND status='receiving'",(jid,idx))
            raise
        return {'received':size}

    @app.get('/api/file-operations')
    def history():
        with db() as c:return [{**dict(r),'config':json.loads(r['config'])} for r in c.execute('SELECT * FROM file_operations ORDER BY created DESC LIMIT 100')]

    @app.get('/api/file-operations/{jid}')
    def detail(jid:str):
        j=row(jid)
        with db() as c:items=[{**dict(r),'payload':json.loads(r['payload'])} for r in c.execute('SELECT * FROM file_operation_items WHERE job_id=? ORDER BY idx',(jid,))]
        return {**j,'items':items,'backup':backups['detail'](j['backup_id']) if j['backup_id'] else None,'ready':j['status']=='planned' and (not any(o['status']=='pending' for o in items) or backup_ready(j)),'worker_active':jid in workers,'overwrite_count':sum(o['status']=='pending' and o['payload']['expected_target'] is not None for o in items)}

    def copy(s3,cfg,o,jid,idx,condition,head):
        if o['size']<=COPY_LIMIT:return conditional_copy(s3,cfg['source_bucket'],cfg['bucket'],o,condition)
        meta={k:v for k,v in head.items() if k in METADATA_FIELDS}
        uid=s3.create_multipart_upload(Bucket=cfg['bucket'],Key=o['target_key'],**meta)['UploadId'];update(jid,idx,upload_id=uid)
        part_size=max(64*1024**2,math.ceil(o['size']/9999/1024**2)*1024**2);parts=[]
        for n,start in enumerate(range(0,o['size'],part_size),1):
            check(jid)
            response=s3.upload_part_copy(Bucket=cfg['bucket'],Key=o['target_key'],UploadId=uid,PartNumber=n,CopySource={'Bucket':cfg['source_bucket'],'Key':o['key']},CopySourceIfMatch=o['etag'],CopySourceRange=f"bytes={start}-{min(o['size'],start+part_size)-1}")
            parts.append({'PartNumber':n,'ETag':response['CopyPartResult']['ETag']})
        check(jid)
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            if c.execute('SELECT status FROM file_operations WHERE id=?',(jid,)).fetchone()[0]!='running':raise Stopped()
            if protect(c,cfg['connection_id'],cfg['bucket'],o['target_key']) or cfg['kind'] in ('move','rename') and protect(c,cfg['connection_id'],cfg['source_bucket'],o['key']):raise ValueError('new protection')
            result=s3.complete_multipart_upload(Bucket=cfg['bucket'],Key=o['target_key'],UploadId=uid,MultipartUpload={'Parts':parts},**condition)
        update(jid,idx,upload_id=None)
        return result['ETag']

    def run(jid):
        try:
            j=row(jid);cfg=j['config'];_,s3=connect(cfg)
            with db() as c:items=c.execute("SELECT * FROM file_operation_items WHERE job_id=? AND status='pending' ORDER BY idx",(jid,)).fetchall()
            for item in items:
                check(jid);o=json.loads(item['payload']);idx=item['idx'];head=None;copy_committed=False
                try:
                    # A DB write transaction serializes protection additions with each committing write.
                    with db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        if protect(c,cfg['connection_id'],cfg['bucket'],o['target_key']) or cfg['kind'] in ('move','rename') and protect(c,cfg['connection_id'],cfg['source_bucket'],o['key']):blocked=True
                        else:blocked=False
                    if blocked:update(jid,idx,status='protected');continue
                    if not cfg['demo']:
                        target=exists(s3,cfg['bucket'],o['target_key']);expected=o['expected_target']
                        if expected and (not target or snapshot(target)!=expected) or not expected and target:
                            update(jid,idx,status='skipped_changed',error='目标自计划生成后变化，未写入');continue
                        if cfg['kind'] in ('copy','move','rename'):
                            head=exists(s3,cfg['source_bucket'],o['key'])
                            if not head or snapshot(head)!={k:o[k] for k in ('etag','size','modified')}:
                                update(jid,idx,status='skipped_changed',error='源文件自扫描后变化，未复制');continue
                    if cfg['kind'] in ('move','rename'):
                        b=backups['detail'](j['backup_id']);root=backups['root_for'](b['config'])
                        with db() as c:saved=c.execute('SELECT * FROM backup_items WHERE job_id=? AND key=?',(j['backup_id'],o['key'])).fetchone()
                        path=checked_path(root,saved['local_path']) if saved else None
                        if not saved or saved['status']!='done' or json.loads(saved['payload'])!={k:v for k,v in o.items() if k not in ('target_key','expected_target')} or digest_file(path)!=saved['sha256']:raise ValueError('backup invalid')
                    if cfg['kind']=='upload':
                        path=checked_path(staging,o['staged_path'])
                        if path.stat().st_size!=o['size'] or digest_file(path)!=o['sha256']:raise ValueError('staging invalid')
                    condition={'IfMatch':o['expected_target']['etag']} if o['expected_target'] else {'IfNoneMatch':'*'}
                    check(jid);update(jid,idx,status='writing')
                    with db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        if c.execute('SELECT status FROM file_operations WHERE id=?',(jid,)).fetchone()[0]!='running':raise Stopped()
                        if protect(c,cfg['connection_id'],cfg['bucket'],o['target_key']) or cfg['kind'] in ('move','rename') and protect(c,cfg['connection_id'],cfg['source_bucket'],o['key']):
                            c.execute("UPDATE file_operation_items SET status='protected' WHERE job_id=? AND idx=?",(jid,idx));continue
                        # Network work happens after durable intent; this transaction holds the local protection lock.
                        if cfg['demo']:etag='simulated'
                        elif cfg['kind'] in ('copy','move','rename'):
                            # Multipart work persists upload ID separately, so it runs outside this transaction below.
                            etag=None
                            if o['size']<=COPY_LIMIT:etag=conditional_copy(s3,cfg['source_bucket'],cfg['bucket'],o,condition)
                        else:
                            if cfg['kind']=='upload':
                                with path.open('rb') as body:response=s3.put_object(Bucket=cfg['bucket'],Key=o['target_key'],Body=body,ContentLength=o['size'],ContentMD5=o['md5'],ContentType=o['content_type'],**condition)
                            else:response=s3.put_object(Bucket=cfg['bucket'],Key=o['target_key'],Body=b'',ContentLength=0,ContentType=o['content_type'],**condition)
                            etag=response['ETag']
                    if etag is None:etag=copy(s3,cfg,o,jid,idx,condition,head)
                    copy_committed=True;update(jid,idx,etag=etag,status='copied' if cfg['kind'] in ('move','rename') else 'written')
                    if not cfg['demo']:
                        target=exists(s3,cfg['bucket'],o['target_key'])
                        if not target or target.get('ETag')!=etag or target.get('ContentLength')!=o['size']:raise ValueError('target not verified')
                    if cfg['kind'] in ('move','rename'):
                        check(jid)
                        if not cfg['demo']:
                            source=exists(s3,cfg['source_bucket'],o['key'])
                            if not source or snapshot(source)!={k:o[k] for k in ('etag','size','modified')}:
                                update(jid,idx,status='copied_source_kept',error='目标已复制，源文件变化，未删除源文件');continue
                        update(jid,idx,status='removing')
                        with db() as c:
                            c.execute('BEGIN IMMEDIATE')
                            if c.execute('SELECT status FROM file_operations WHERE id=?',(jid,)).fetchone()[0]!='running':raise Stopped()
                            if protect(c,cfg['connection_id'],cfg['source_bucket'],o['key']) or protect(c,cfg['connection_id'],cfg['bucket'],o['target_key']):
                                c.execute("UPDATE file_operation_items SET status='copied_source_kept',error='新增人工保护，保留源文件' WHERE job_id=? AND idx=?",(jid,idx));continue
                            if not cfg['demo']:s3.delete_object(Bucket=cfg['source_bucket'],Key=o['key'])
                            c.execute('UPDATE file_operation_items SET status=? WHERE job_id=? AND idx=?',('simulated' if cfg['demo'] else 'done',jid,idx))
                    else:update(jid,idx,status='simulated' if cfg['demo'] else 'done')
                    if cfg['kind']=='upload':checked_path(staging,o['staged_path']).unlink(missing_ok=True)
                except Stopped:
                    update(jid,idx,status='copied_source_kept' if copy_committed else 'cancelled',error='已停止；已发出的请求不能撤销');raise
                except Exception as exc:
                    with db() as c:r=c.execute('SELECT status,upload_id FROM file_operation_items WHERE job_id=? AND idx=?',(jid,idx)).fetchone()
                    code=str(exc.response.get('Error',{}).get('Code')) if isinstance(exc,ClientError) else ''
                    state='skipped_changed' if code in ('PreconditionFailed','412') else 'uncertain' if r['status'] in ('writing','removing') else 'copied_source_kept' if copy_committed else 'failed'
                    update(jid,idx,status=state,error='请求结果未知，禁止自动重试，请核对云端' if state=='uncertain' else '校验、权限或条件检查失败；已复制的目标保留，未自动回滚')
                    if r['upload_id']:
                        try:
                            s3.abort_multipart_upload(Bucket=cfg['bucket'],Key=o['target_key'],UploadId=r['upload_id']);update(jid,idx,upload_id=None)
                        except Exception:pass
            with db() as c:
                bad=c.execute("SELECT 1 FROM file_operation_items WHERE job_id=? AND status NOT IN ('done','simulated','skipped_exists','protected') LIMIT 1",(jid,)).fetchone()
                c.execute("UPDATE file_operations SET status=?,updated=? WHERE id=? AND status='running'",('completed_with_errors' if bad else 'completed',now(),jid))
        except Stopped:pass
        except Exception:
            with db() as c:c.execute("UPDATE file_operations SET status='failed',error='操作中断，请核对明细，不自动重试',updated=? WHERE id=? AND status='running'",(now(),jid))
        finally:
            with lock:workers.discard(jid)

    @app.post('/api/file-operations/{jid}/execute')
    def execute(jid:str,x:Confirm):
        j=row(jid);cfg=j['config'];connect(cfg)
        info=detail(jid)
        if not x.confirmed or x.confirm_bucket!=cfg['bucket']:raise HTTPException(400,'请核对并确认目标桶')
        if info['overwrite_count'] and not x.confirm_overwrite:raise HTTPException(400,'覆盖已有文件需要再次确认')
        if cfg['kind'] in ('move','rename') and not cfg['demo'] and not x.writers_paused:raise HTTPException(400,'移动/重命名前请暂停相关项目写入并确认')
        if not info['ready']:raise HTTPException(409,'请等待文件暂存与本地备份完整完成')
        with lock:
            with db() as c:
                c.execute('BEGIN IMMEDIATE')
                state=c.execute('SELECT status FROM file_operations WHERE id=?',(jid,)).fetchone()[0]
                if state!='planned' or busy(c):raise HTTPException(409,'该任务已执行/取消，或另一个写入任务尚未结束')
                cfg.update(confirmed_at=now(),confirm_overwrite=x.confirm_overwrite,writers_paused=x.writers_paused)
                c.execute("UPDATE file_operations SET status='running',config=?,updated=? WHERE id=?",(json.dumps(cfg),now(),jid))
            workers.add(jid);threading.Thread(target=run,args=(jid,),daemon=True).start()
        return {'status':'running'}

    @app.post('/api/file-operations/{jid}/cancel')
    def cancel(jid:str):
        row(jid)
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute("UPDATE file_operations SET status='cancelled',updated=? WHERE id=? AND status IN ('planned','staging','running')",(now(),jid))
        return {'status':row(jid)['status']}

    @app.post('/api/file-operations/{jid}/cleanup')
    def cleanup(jid:str):
        j=row(jid)
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            state=c.execute('SELECT status FROM file_operations WHERE id=?',(jid,)).fetchone()[0]
            if jid in workers or state in ('running','creating','cleaning') or c.execute("SELECT 1 FROM file_operation_items WHERE job_id=? AND status='receiving'",(jid,)).fetchone():raise HTTPException(409,'任务仍在处理，暂不能清理')
            items=c.execute('SELECT * FROM file_operation_items WHERE job_id=?',(jid,)).fetchall()
            c.execute("UPDATE file_operations SET status='cleaning' WHERE id=?",(jid,))
        failures=0;removed=0
        try:
            s3=None
            for item in items:
                o=json.loads(item['payload'])
                if j['config']['kind']=='upload':
                    local=checked_path(staging,o.get('staged_path',jid+'-'+str(item['idx'])+'.bin'))
                    if local.exists():local.unlink();removed+=1
                if item['upload_id']:
                    try:
                        if s3 is None:_,s3=connect(j['config'])
                        s3.abort_multipart_upload(Bucket=j['config']['bucket'],Key=o['target_key'],UploadId=item['upload_id']);update(jid,item['idx'],upload_id=None)
                    except ClientError as exc:
                        if str(exc.response.get('Error',{}).get('Code'))=='NoSuchUpload':update(jid,item['idx'],upload_id=None)
                        else:failures+=1
                    except Exception:failures+=1
        finally:
            with db() as c:c.execute('UPDATE file_operations SET status=?,updated=? WHERE id=?',('cancelled' if state in ('staging','planned') else state,now(),jid))
        return {'removed_local':removed,'unfinished_multipart':failures}

    @app.get('/api/file-operations/{jid}/report')
    def report(jid:str):
        info=detail(jid)
        return StreamingResponse(iter([json.dumps(info,ensure_ascii=False)+'\n']),media_type='application/x-ndjson',headers={'Content-Disposition':'attachment; filename="file-operation.jsonl"'})

    return {'workers':workers,'run':run}
