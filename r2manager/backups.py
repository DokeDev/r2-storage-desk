"""Persistent, read-only R2 backup jobs. Object keys are never filesystem paths directly."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import threading
import uuid
from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

CHUNK = 1024 * 1024
RESERVE = 16 * CHUNK


class BackupRequest(BaseModel):
    connection_id: str
    bucket: str
    prefixes: list[str] = Field(min_length=1, max_length=100)
    destination: str = Field(min_length=1, max_length=2000)


class Interrupted(Exception):
    pass


def digest_file(path, check=None):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(CHUNK), b''):
            if check: check()
            h.update(chunk)
    return h.hexdigest()


def checked_path(root, relative):
    path = root / relative
    if path == root or not path.is_relative_to(root):
        raise ValueError('Invalid local path')
    current = root
    if root.is_symlink() or root.resolve()!=root:
        raise ValueError('Symlink backup root')
    for part in path.relative_to(root).parts:
        if part in ('', '.', '..'):
            raise ValueError('Invalid path segment')
        current = current / part
        if current.is_symlink() or getattr(current,'is_junction',lambda:False)():
            raise ValueError('Symlinks are not allowed in a backup')
    return path


def safe_key(key):
    # Leave ordinary paths readable; map ambiguous/unsafe keys to a separate namespace.
    if len(key.encode('utf-8')) > 160:
        return False
    for part in key.split('/'):
        if not part or part in ('.', '..') or part[-1:] in ('.', ' '):
            return False
        if re.search(r'[<>:"\\|?*\x00-\x1f\x7f]', part):
            return False
        if re.fullmatch(r'(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\..*)?', part, re.I):
            return False
    return True


def install(app, db, connection, page, normalized, now, data):
    from unicodedata import normalize
    workers = set()
    lock = threading.Lock()
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS backups(id TEXT PRIMARY KEY,config TEXT,status TEXT,cursor TEXT,listing_complete INTEGER DEFAULT 0,error TEXT,created TEXT,updated TEXT);
        CREATE TABLE IF NOT EXISTS backup_items(job_id TEXT,key TEXT,payload TEXT,local_path TEXT,status TEXT DEFAULT 'pending',offset INTEGER DEFAULT 0,partial_sha TEXT,sha256 TEXT,metadata TEXT,error TEXT,PRIMARY KEY(job_id,key));
        CREATE TABLE IF NOT EXISTS backup_paths(job_id TEXT,folded TEXT,original TEXT,kind TEXT,PRIMARY KEY(job_id,folded));
        ''')
        c.execute("UPDATE backups SET status='paused' WHERE status='running'")

    def job_row(jid):
        with db() as c:
            r = c.execute('SELECT * FROM backups WHERE id=?', (jid,)).fetchone()
        if not r:
            raise HTTPException(404, '备份任务不存在')
        return dict(r)

    def ensure_running(jid):
        if job_row(jid)['status'] != 'running':
            raise Interrupted()

    def target_path(c, jid, key):
        if safe_key(key):
            parts = key.split('/')
            paths = [('/'.join(parts[:i]), 'file' if i == len(parts) else 'dir') for i in range(1, len(parts) + 1)]
            compatible = True
            for original, kind in paths:
                folded = normalize('NFC', original).casefold()
                existing = c.execute('SELECT original,kind FROM backup_paths WHERE job_id=? AND folded=?', (jid, folded)).fetchone()
                if existing and (existing['original'] != original or existing['kind'] != kind):
                    compatible = False
                    break
            if compatible:
                for original, kind in paths:
                    c.execute('INSERT OR IGNORE INTO backup_paths VALUES(?,?,?,?)', (jid, normalize('NFC', original).casefold(), original, kind))
                return 'files/' + key
        return 'special/' + hashlib.sha256(key.encode('utf-8')).hexdigest() + '.bin'

    def root_for(cfg):
        root = Path(cfg['root'])
        checked_path(root, 'marker.json')
        if json.loads((root / 'marker.json').read_text(encoding='utf-8'))['id'] != cfg['id']:
            raise ValueError('Backup identity changed')
        return root

    def write_manifest(jid):
        job = job_row(jid)
        cfg = json.loads(job['config'])
        root = root_for(cfg)
        temp = checked_path(root, 'manifest-' + uuid.uuid4().hex + '.tmp')
        try:
            with temp.open('x', encoding='utf-8') as out, db() as c:
                for row in c.execute('SELECT * FROM backup_items WHERE job_id=? ORDER BY key', (jid,)):
                    o = json.loads(row['payload'])
                    record = {**o, 'connection_id': cfg['connection_id'], 'bucket': cfg['bucket'], 'local_path': row['local_path'], 'status': row['status'], 'sha256': row['sha256'], 'metadata': json.loads(row['metadata'] or '{}'), 'error': row['error'], 'demo': cfg['demo']}
                    out.write(json.dumps(record, ensure_ascii=False) + '\n')
                out.flush()
                os.fsync(out.fileno())
            os.replace(temp, checked_path(root, 'manifest.jsonl'))
            with db() as c:
                counts=c.execute("SELECT count(*) AS total_objects,coalesce(sum(json_extract(payload,'$.size')),0) AS source_bytes FROM backup_items WHERE job_id=?",(jid,)).fetchone()
            summary = checked_path(root, 'summary-' + uuid.uuid4().hex + '.tmp')
            with summary.open('x', encoding='utf-8') as out:
                json.dump({**dict(counts), 'id': jid, 'bucket': cfg['bucket'], 'prefixes': cfg['prefixes'], 'status': job['status'], 'listing_complete': bool(job['listing_complete']), 'created': job['created'], 'updated': job['updated'], 'demo': cfg['demo'], 'selection_mode': cfg.get('selection_mode','prefixes'), 'note': ('仅包含清理计划冻结选中的文件，并非整桶备份。' if cfg.get('selection_mode')=='frozen' else '')+'分页清单非时间点快照；SHA-256 用于本地完整性核对，ETag 不等于内容哈希。'}, out, ensure_ascii=False, indent=2)
            os.replace(summary, checked_path(root, 'summary.json'))
        finally:
            temp.unlink(missing_ok=True)

    def checkpoint(jid, key, offset, sha, metadata):
        with db() as c:
            c.execute("UPDATE backup_items SET status='downloading',offset=?,partial_sha=?,metadata=?,error=NULL WHERE job_id=? AND key=?", (offset, sha, json.dumps(metadata, ensure_ascii=False), jid, key))
            c.execute('UPDATE backups SET updated=? WHERE id=?', (now(), jid))

    def transfer(jid, cfg, d, s3, item):
        ensure_running(jid)
        o = json.loads(item['payload'])
        root = root_for(cfg)
        final = checked_path(root, item['local_path'])
        final.parent.mkdir(parents=True, exist_ok=True)
        partial = checked_path(root, 'partial/' + hashlib.sha256(o['key'].encode()).hexdigest() + '.part')
        partial.parent.mkdir(parents=True, exist_ok=True)
        if final.exists():
            expected = item['sha256'] or (item['partial_sha'] if item['offset'] == o['size'] else None)
            expected_size=json.loads(item['metadata'] or '{}').get('demo_placeholder_bytes',o['size']) if d['demo'] else o['size']
            if expected and final.stat().st_size == expected_size and digest_file(final,lambda:ensure_running(jid)) == expected:
                with db() as c:
                    c.execute("UPDATE backup_items SET status='done',sha256=?,offset=?,error=NULL WHERE job_id=? AND key=?", (expected, o['size'], jid, o['key']))
                return
            raise ValueError('local_conflict')
        offset = item['offset']
        if offset:
            if not partial.exists() or partial.stat().st_size < offset:
                offset = 0
            elif digest_prefix(partial, offset,lambda:ensure_running(jid)) != item['partial_sha']:
                raise ValueError('partial_corrupt')
        if shutil.disk_usage(root).free < (0 if d['demo'] else max(0, o['size'] - offset)) + RESERVE:
            raise OSError('disk_full')
        if d['demo']:
            # Demo objects carry realistic inventory sizes; write explicit small placeholder files instead.
            content = ('模拟备份占位说明，不是真实对象内容。\n' + o['key']).encode()
            with partial.open('wb') as out:
                out.write(content); out.flush(); os.fsync(out.fileno())
            sha = hashlib.sha256(content).hexdigest()
            os.replace(partial, final)
            with db() as c:
                c.execute("UPDATE backup_items SET status='done',offset=?,sha256=?,metadata=?,error=NULL WHERE job_id=? AND key=?", (o['size'], sha, json.dumps({'demo_placeholder_bytes': len(content)}), jid, o['key']))
            return
        # If a crash happened after the last checkpoint, finalize only after checking that frozen version.
        args = {'Bucket': cfg['bucket'], 'Key': o['key'], 'IfMatch': o['etag']}
        if offset and offset < o['size']:
            args['Range'] = f'bytes={offset}-'
        if offset == o['size'] and offset:
            head=s3.head_object(Bucket=cfg['bucket'], Key=o['key'], IfMatch=o['etag'])
            if head.get('ETag')!=o['etag'] or head.get('ContentLength')!=o['size']:
                raise ValueError('remote_changed')
            response = None
        else:
            response = s3.get_object(**args)
        metadata = json.loads(item['metadata'] or '{}')
        body = response['Body'] if response else None
        try:
            if response:
                if response.get('ETag') != o['etag']:
                    raise ValueError('remote_changed')
                if offset and (response.get('ContentRange') != f"bytes {offset}-{o['size']-1}/{o['size']}" or response.get('ContentLength') != o['size'] - offset):
                    raise ValueError('range_invalid')
                metadata = {k: (v.isoformat() if hasattr(v, 'isoformat') else v) for k, v in response.items() if k in ['ContentType','ContentEncoding','ContentDisposition','ContentLanguage','CacheControl','Expires','Metadata']}
            h = hashlib.sha256()
            if offset:
                with partial.open('rb') as old:
                    remaining = offset
                    while remaining:
                        ensure_running(jid)
                        chunk = old.read(min(CHUNK, remaining))
                        if not chunk: raise ValueError('partial_short')
                        h.update(chunk); remaining -= len(chunk)
            with partial.open('r+b' if partial.exists() else 'w+b') as out:
                out.truncate(offset); out.seek(offset)
                checkpoint(jid, o['key'], offset, h.hexdigest(), metadata)
                while body:
                    ensure_running(jid)
                    chunk = body.read(CHUNK)
                    if not chunk:
                        break
                    if offset + len(chunk) > o['size']:
                        raise ValueError('remote_changed')
                    if shutil.disk_usage(root).free < len(chunk) + RESERVE:
                        raise OSError('disk_full')
                    out.write(chunk); out.flush(); os.fsync(out.fileno())
                    h.update(chunk); offset += len(chunk)
                    checkpoint(jid, o['key'], offset, h.hexdigest(), metadata)
                if offset != o['size']:
                    raise ValueError('incomplete')
            ensure_running(jid)
            os.replace(partial, final)
            with db() as c:
                c.execute("UPDATE backup_items SET status='done',offset=?,sha256=?,metadata=?,error=NULL WHERE job_id=? AND key=?", (offset, h.hexdigest(), json.dumps(metadata, ensure_ascii=False), jid, o['key']))
        finally:
            if body:
                body.close()

    def digest_prefix(path, size, check=None):
        h = hashlib.sha256()
        with path.open('rb') as f:
            while size:
                if check: check()
                chunk = f.read(min(CHUNK, size))
                if not chunk:
                    raise ValueError('partial_short')
                h.update(chunk); size -= len(chunk)
        return h.hexdigest()

    def run(jid):
        try:
            job = job_row(jid); cfg = json.loads(job['config'])
            d, s3 = connection(cfg['connection_id'])
            if d['buckets'] and cfg['bucket'] not in d['buckets']:
                raise ValueError('bucket_scope')
            root_for(cfg)
            cursor = json.loads(job['cursor'])
            while not job['listing_complete'] and cursor['index'] < len(cfg['prefixes']):
                ensure_running(jid)
                items, token = page(d, s3, cfg['bucket'], cfg['prefixes'][cursor['index']], cursor['token'], True)
                ensure_running(jid)
                with db() as c:
                    c.execute('BEGIN IMMEDIATE')
                    if c.execute('SELECT status FROM backups WHERE id=?',(jid,)).fetchone()[0] != 'running':
                        raise Interrupted()
                    for item in items:
                        key = item['Key']
                        if not any(key.startswith(p) for p in cfg['prefixes']):
                            raise ValueError('unexpected_scope')
                        if c.execute('SELECT 1 FROM backup_items WHERE job_id=? AND key=?',(jid,key)).fetchone():
                            continue
                        placeholder = key.endswith('/') and item['Size'] == 0
                        path = target_path(c, jid, key)
                        if d['demo']:
                            path = 'demo/' + hashlib.sha256(key.encode('utf-8')).hexdigest() + '.demo.txt'
                        payload = {'key':key,'size':item['Size'],'etag':item.get('ETag',''),'modified':item['LastModified'].isoformat(),'placeholder':placeholder}
                        c.execute('INSERT INTO backup_items(job_id,key,payload,local_path,status) VALUES(?,?,?,?,?)',(jid,key,json.dumps(payload,ensure_ascii=False),path,'pending'))
                    if token:
                        cursor['token'] = token
                    else:
                        cursor['index'] += 1; cursor['token'] = None
                    complete = cursor['index'] == len(cfg['prefixes'])
                    c.execute('UPDATE backups SET cursor=?,listing_complete=?,updated=? WHERE id=?',(json.dumps(cursor),int(complete),now(),jid))
                job = job_row(jid)
            ensure_running(jid)
            # Iterate via key cursor, without keeping the inventory in RAM.
            last = None
            while True:
                ensure_running(jid)
                with db() as c:
                    item = c.execute("SELECT * FROM backup_items WHERE job_id=? AND status!='directory' AND (? IS NULL OR key>?) ORDER BY key LIMIT 1",(jid,last,last)).fetchone()
                if not item:
                    break
                last = item['key']
                try:
                    transfer(jid,cfg,d,s3,item)
                except Interrupted:
                    raise
                except Exception:
                    with db() as c:
                        c.execute("UPDATE backup_items SET status='failed',error=? WHERE job_id=? AND key=?",('读取或校验失败：请检查网络、对象是否变化、本地文件是否被修改、磁盘空间和写入权限。',jid,item['key']))
            with db() as c:
                failed = c.execute("SELECT count(*) FROM backup_items WHERE job_id=? AND status='failed'",(jid,)).fetchone()[0]
                c.execute("UPDATE backups SET status=?,updated=? WHERE id=? AND status='running'",('completed_with_errors' if failed else 'completed',now(),jid))
        except Interrupted:
            pass
        except Exception:
            with db() as c:
                c.execute("UPDATE backups SET status='failed',error=?,updated=? WHERE id=? AND status='running'",('备份任务失败，请检查连接、目标目录及权限，可恢复重试。',now(),jid))
        finally:
            try:
                write_manifest(jid)
            except Exception:
                with db() as c:
                    c.execute("UPDATE backups SET status='failed',error=? WHERE id=? AND status NOT IN ('cancelled','paused')",('无法写入备份清单；请检查目录与磁盘，不应将此任务视为完整备份。',jid))
            with lock:
                workers.discard(jid)
            if job_row(jid)['status'] == 'running':
                launch(jid)

    def launch(jid):
        with lock:
            if jid in workers:
                return
            workers.add(jid)
        threading.Thread(target=run,args=(jid,),daemon=True).start()

    @app.get('/api/backups/defaults')
    def defaults():
        return {'destination':str((data / 'backups').resolve())}

    def create_job(x:BackupRequest, frozen=None):
        d, _ = connection(x.connection_id)
        if not x.bucket or (d['buckets'] and x.bucket not in d['buckets']):
            raise HTTPException(403,'桶不在连接授权范围内')
        destination = Path(x.destination).expanduser()
        if not destination.is_absolute():
            raise HTTPException(400,'请输入本机绝对路径，Windows 示例 D:\\R2备份，Mac 示例 /Users/你的用户名/R2备份')
        jid = uuid.uuid4().hex
        cfg = {'id':jid,'connection_id':x.connection_id,'bucket':x.bucket,'prefixes':normalized(x.prefixes),'demo':d['demo'],'selection_mode':'frozen' if frozen is not None else 'prefixes'}
        with db() as c:
            if c.execute("SELECT 1 FROM backups WHERE status='running'").fetchone():
                raise HTTPException(409,'已有备份运行，请暂停或等待结束后再创建')
        try:
            destination.mkdir(parents=True,exist_ok=True)
            root = destination.resolve() / ('r2-backup-'+jid)
            root.mkdir(mode=0o700)
            cfg['root'] = str(root)
            (root/'marker.json').write_text(json.dumps({'id':jid,'demo':d['demo']}),encoding='utf-8')
            verifier=Path(__file__).resolve().parents[1]/'verify_backup.py'
            (root/'verify_backup.py').write_text(verifier.read_text(encoding='utf-8'),encoding='utf-8')
        except OSError:
            raise HTTPException(400,'无法创建备份目录，请检查路径、磁盘和写入权限') from None
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            if c.execute("SELECT 1 FROM backups WHERE status='running'").fetchone():
                (root/'marker.json').unlink(missing_ok=True)
                (root/'verify_backup.py').unlink(missing_ok=True)
                root.rmdir()
                raise HTTPException(409,'已有备份运行，请暂停或等待结束后再创建')
            c.execute('INSERT INTO backups VALUES(?,?,?,?,?,?,?,?)',(jid,json.dumps(cfg,ensure_ascii=False),'running',json.dumps({'index':0,'token':None}),int(frozen is not None),None,now(),now()))
            if frozen is not None:
                for o in frozen:
                    path=target_path(c,jid,o['key']) if not d['demo'] else 'demo/'+hashlib.sha256(o['key'].encode()).hexdigest()+'.demo.txt'
                    c.execute('INSERT INTO backup_items(job_id,key,payload,local_path) VALUES(?,?,?,?)',(jid,o['key'],json.dumps(o,ensure_ascii=False),path))
        launch(jid)
        return {'id':jid,'root':str(root),'demo':d['demo']}

    @app.post('/api/backups')
    def create(x:BackupRequest):
        return create_job(x)

    @app.get('/api/backups')
    def list_jobs():
        with db() as c:
            rows = c.execute('SELECT id,status,created,config FROM backups ORDER BY created DESC LIMIT 50').fetchall()
        return [{**dict(r),'config':json.loads(r['config'])} for r in rows]

    @app.get('/api/backups/{jid}')
    def detail(jid:str):
        job = job_row(jid)
        with db() as c:
            totals = c.execute("SELECT count(*) AS total,coalesce(sum(json_extract(payload,'$.size')),0) AS bytes,coalesce(sum(offset),0) AS downloaded,count(CASE WHEN status='done' AND json_extract(payload,'$.placeholder')=0 THEN 1 END) AS done,count(CASE WHEN status='failed' THEN 1 END) AS failed,count(CASE WHEN json_extract(payload,'$.placeholder')=1 THEN 1 END) AS directories FROM backup_items WHERE job_id=?",(jid,)).fetchone()
            failures = c.execute("SELECT key,error FROM backup_items WHERE job_id=? AND status='failed' LIMIT 30",(jid,)).fetchall()
        return {**job,'config':json.loads(job['config']),**dict(totals),'failures':[dict(r) for r in failures], 'worker_active':jid in workers}

    @app.post('/api/backups/{jid}/{action}')
    def control(jid:str,action:str):
        if action not in ['pause','resume','cancel']:
            raise HTTPException(404)
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT status FROM backups WHERE id=?',(jid,)).fetchone()
            if not row:
                raise HTTPException(404)
            allowed = {'pause':['running'],'resume':['paused','failed','completed_with_errors','completed'],'cancel':['running','paused','failed','completed_with_errors']}
            if row[0] not in allowed[action]:
                raise HTTPException(409,'当前状态不能执行此操作')
            if action == 'resume' and c.execute("SELECT 1 FROM backups WHERE status='running' AND id!=?",(jid,)).fetchone():
                raise HTTPException(409,'另一个备份正在运行')
            c.execute('UPDATE backups SET status=?,error=NULL,updated=? WHERE id=?',({'pause':'paused','resume':'running','cancel':'cancelled'}[action],now(),jid))
        if action == 'resume':
            launch(jid)
        return {'status':job_row(jid)['status']}

    @app.get('/api/backups/{jid}/manifest')
    def manifest(jid:str):
        job_row(jid)
        def stream():
            with db() as c:
                for row in c.execute('SELECT * FROM backup_items WHERE job_id=? ORDER BY key',(jid,)):
                    yield json.dumps({**json.loads(row['payload']),'local_path':row['local_path'],'status':row['status'],'sha256':row['sha256'],'metadata':json.loads(row['metadata'] or '{}'),'error':row['error']},ensure_ascii=False)+'\n'
        return StreamingResponse(stream(),media_type='application/x-ndjson',headers={'Content-Disposition':'attachment; filename="backup-manifest.jsonl"'})

    return {'workers':workers,'run':run,'create_selected':create_job,'detail':detail,'root_for':root_for}
