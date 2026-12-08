"""Frozen selections: verified local backup, explicit confirmation, then audited deletes.
R2 does not document conditional DeleteObject: callers must quiesce other writers.
Never retry ambiguous deletes, including after a process restart.
"""
import json
from pathlib import Path
import threading
import uuid
from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from .backups import BackupRequest, checked_path, digest_file


class Selection(BaseModel):
    scan_id: str
    keys: list[str] = Field(min_length=1, max_length=500)
    destination: str = Field(min_length=1, max_length=2000)


class Confirmation(BaseModel):
    confirm_bucket: str
    confirm_delete: bool = False
    writers_paused: bool = False


def install(app, db, connection, now, backups, restores):
    workers = set()
    lock = threading.Lock()
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS deletions(id TEXT PRIMARY KEY,config TEXT,backup_id TEXT,status TEXT,error TEXT,created TEXT,updated TEXT);
        CREATE TABLE IF NOT EXISTS deletion_items(job_id TEXT,key TEXT,payload TEXT,status TEXT,error TEXT,updated TEXT,PRIMARY KEY(job_id,key));
        ''')
        c.execute("UPDATE deletion_items SET status='uncertain',error='程序中断：请求结果未知，禁止自动重试' WHERE status='deleting'")
        c.execute("UPDATE deletions SET status='interrupted',error='程序中断；请查看逐项记录，剩余项需要重新建计划并确认' WHERE status='running'")
        c.execute("UPDATE deletions SET status='failed',error='创建备份时中断，请重新生成计划' WHERE status='creating'")

    def row(jid):
        with db() as c:
            r = c.execute('SELECT * FROM deletions WHERE id=?', (jid,)).fetchone()
        if not r:
            raise HTTPException(404, '清理计划不存在')
        return {**dict(r), 'config': json.loads(r['config'])}

    def protected(c, cfg, key):
        return c.execute('''SELECT 1 FROM protections WHERE connection_id=? AND bucket=?
          AND (expires IS NULL OR expires>?) AND ((kind='key' AND value=?) OR
          (kind='prefix' AND substr(?,1,length(value))=value)) LIMIT 1''',
          (cfg['connection_id'], cfg['bucket'], now(), key, key)).fetchone() is not None

    def allowed_connection(cfg, delete=False):
        d, s3 = connection(cfg['connection_id'], no_retries=True) if delete else connection(cfg['connection_id'])
        if d['demo'] != cfg['demo'] or (d['buckets'] and cfg['bucket'] not in d['buckets']):
            raise ValueError('scope changed')
        return d, s3

    def backup_ready(j):
        if not j['backup_id']:
            return False
        b = backups['detail'](j['backup_id'])
        return b['status'] == 'completed' and not b['worker_active'] and b['listing_complete'] and b['failed'] == 0

    def set_item(jid, key, status, error=None):
        with db() as c:
            c.execute('UPDATE deletion_items SET status=?,error=?,updated=? WHERE job_id=? AND key=?', (status, error, now(), jid, key))

    @app.post('/api/deletions')
    def create(x: Selection):
        with db() as c:
            scan = c.execute('SELECT config FROM jobs WHERE id=?', (x.scan_id,)).fetchone()
            if not scan:
                raise HTTPException(404, '扫描不存在')
            cfg = json.loads(scan[0])
            d, _ = connection(cfg['connection_id'])
            if d['buckets'] and cfg['bucket'] not in d['buckets']:
                raise HTTPException(403, '桶不在连接授权范围内')
            cfg = {'scan_id': x.scan_id, 'connection_id': cfg['connection_id'], 'bucket': cfg['bucket'], 'demo': d['demo']}
            objects = []
            for key in dict.fromkeys(x.keys):
                r = c.execute('SELECT payload FROM results WHERE job_id=? AND key=?', (x.scan_id, key)).fetchone()
                if not r:
                    raise HTTPException(400, '选择包含不属于此扫描的文件')
                o = json.loads(r[0])
                if o.get('placeholder') or not o.get('etag'):
                    raise HTTPException(400, '不支持删除目录占位或缺少 ETag 的对象')
                objects.append(o)
        jid = uuid.uuid4().hex
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            if c.execute("SELECT 1 FROM deletions WHERE status IN ('creating','running')").fetchone():
                raise HTTPException(409, '已有清理任务正在创建或删除，请等待结束')
            c.execute('INSERT INTO deletions VALUES(?,?,?,?,?,?,?)', (jid, json.dumps(cfg), None, 'creating', None, now(), now()))
            eligible = []
            for o in objects:
                state = 'protected' if protected(c, cfg, o['key']) else 'pending'
                c.execute('INSERT INTO deletion_items VALUES(?,?,?,?,?,?)', (jid, o['key'], json.dumps(o, ensure_ascii=False), state, None, now()))
                if state == 'pending':
                    eligible.append(o)
        if not eligible:
            with db() as c:
                c.execute("UPDATE deletions SET status='completed',error='所选文件均被人工保护，未备份或删除' WHERE id=?", (jid,))
            return detail(jid)
        try:
            b = backups['create_selected'](BackupRequest(connection_id=cfg['connection_id'], bucket=cfg['bucket'], prefixes=[''], destination=x.destination), eligible)
            with db() as c:
                c.execute("UPDATE deletions SET backup_id=?,status='backing_up',updated=? WHERE id=?", (b['id'], now(), jid))
        except Exception:
            with db() as c:
                c.execute("UPDATE deletions SET status='failed',error='无法创建选中文件的备份，请检查目录和备份任务状态' WHERE id=?", (jid,))
            raise HTTPException(409, '无法创建备份，未删除任何文件') from None
        return detail(jid)

    @app.get('/api/deletions')
    def history():
        with db() as c:
            return [{**dict(r), 'config': json.loads(r['config'])} for r in c.execute('SELECT * FROM deletions ORDER BY created DESC LIMIT 100')]

    @app.get('/api/deletions/{jid}')
    def detail(jid: str):
        j = row(jid)
        b = backups['detail'](j['backup_id']) if j['backup_id'] else None
        if j['status'] == 'backing_up' and backup_ready(j):
            j['status'] = 'awaiting_confirmation'
        with db() as c:
            items = [{**json.loads(r['payload']), 'status': r['status'], 'error': r['error'], 'updated': r['updated']} for r in c.execute('SELECT * FROM deletion_items WHERE job_id=? ORDER BY key', (jid,))]
        counts = {}
        for o in items:
            counts[o['status']] = counts.get(o['status'], 0) + 1
        return {**j, 'items': items, 'counts': counts, 'total': len(items), 'bytes': sum(o['size'] for o in items), 'backup': b, 'worker_active': jid in workers}

    def run(jid):
        try:
            j = row(jid); cfg = j['config']
            _, s3 = allowed_connection(cfg, True)
            if not backup_ready(j):
                raise ValueError('backup no longer ready')
            b = backups['detail'](j['backup_id']); root = backups['root_for'](b['config'])
            with db() as c:
                items = c.execute("SELECT * FROM deletion_items WHERE job_id=? AND status='pending' ORDER BY key", (jid,)).fetchall()
            for r in items:
                if row(jid)['status'] != 'running':
                    break
                o = json.loads(r['payload']); key = o['key']
                try:
                    with db() as c:
                        if protected(c, cfg, key):
                            set_status = 'protected'
                        else:
                            set_status = None
                        saved = c.execute('SELECT * FROM backup_items WHERE job_id=? AND key=?', (j['backup_id'], key)).fetchone()
                    if set_status:
                        set_item(jid, key, 'protected'); continue
                    if not saved or saved['status'] != 'done' or json.loads(saved['payload']) != o:
                        raise ValueError('backup mismatch')
                    path = checked_path(root, saved['local_path'])
                    expected_size = json.loads(saved['metadata'] or '{}').get('demo_placeholder_bytes', o['size']) if cfg['demo'] else o['size']
                    if path.stat().st_size != expected_size or digest_file(path) != saved['sha256']:
                        raise ValueError('backup corrupted')
                    if not cfg['demo']:
                        head = s3.head_object(Bucket=cfg['bucket'], Key=key)
                        modified = head.get('LastModified')
                        if head.get('ETag') != o['etag'] or head.get('ContentLength') != o['size'] or not modified or modified.isoformat() != o['modified']:
                            set_item(jid, key, 'changed', '云端对象已变化，未删除'); continue
                    # Durable intent before network. A crash or timeout never triggers an automatic retry.
                    with db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        if c.execute('SELECT status FROM deletions WHERE id=?', (jid,)).fetchone()[0] != 'running':
                            break
                        if protected(c, cfg, key):
                            c.execute("UPDATE deletion_items SET status='protected',updated=? WHERE job_id=? AND key=?", (now(), jid, key)); continue
                        c.execute("UPDATE deletion_items SET status='deleting',updated=? WHERE job_id=? AND key=?", (now(), jid, key))
                    # Serialize the last protection check and deletion against local protection writes.
                    with db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        if c.execute('SELECT status FROM deletions WHERE id=?', (jid,)).fetchone()[0] != 'running':
                            c.execute("UPDATE deletion_items SET status='pending' WHERE job_id=? AND key=?", (jid, key)); break
                        if protected(c, cfg, key):
                            c.execute("UPDATE deletion_items SET status='protected',updated=? WHERE job_id=? AND key=?", (now(), jid, key)); continue
                        if not cfg['demo']:
                            s3.delete_object(Bucket=cfg['bucket'], Key=key)
                        c.execute('UPDATE deletion_items SET status=?,error=NULL,updated=? WHERE job_id=? AND key=?', ('simulated' if cfg['demo'] else 'deleted', now(), jid, key))
                except Exception:
                    with db() as c:
                        state = c.execute('SELECT status FROM deletion_items WHERE job_id=? AND key=?', (jid, key)).fetchone()[0]
                    set_item(jid, key, 'uncertain' if state == 'deleting' else 'failed', '删除请求结果未知，禁止自动重试；请核对云端' if state == 'deleting' else '备份校验或云端检查失败，未发送删除请求')
            with db() as c:
                bad = c.execute("SELECT 1 FROM deletion_items WHERE job_id=? AND status IN ('failed','uncertain','changed','pending','deleting') LIMIT 1", (jid,)).fetchone()
                c.execute("UPDATE deletions SET status=?,updated=? WHERE id=? AND status='running'", ('completed_with_errors' if bad else 'completed', now(), jid))
        except Exception:
            with db() as c:
                c.execute("UPDATE deletions SET status='failed',error='无法执行删除，请检查备份、连接和权限；不自动重试',updated=? WHERE id=? AND status='running'", (now(), jid))
        finally:
            with lock:
                workers.discard(jid)

    @app.post('/api/deletions/{jid}/execute')
    def execute(jid: str, x: Confirmation):
        j = row(jid); cfg = j['config']
        if not x.confirm_delete or x.confirm_bucket != cfg['bucket'] or (not cfg['demo'] and not x.writers_paused):
            raise HTTPException(400, '请确认删除、输入目标桶名，并确认相关项目已暂停写入')
        allowed_connection(cfg, True)
        if not backup_ready(j):
            raise HTTPException(409, '备份尚未完整完成，不能删除')
        with lock:
            with db() as c:
                c.execute('BEGIN IMMEDIATE')
                state = c.execute('SELECT status FROM deletions WHERE id=?', (jid,)).fetchone()[0]
                if c.execute("SELECT 1 FROM file_operations WHERE status='running'").fetchone():
                    raise HTTPException(409, '文件写入操作正在运行，请等待完成')
                if restores['workers'] or c.execute("SELECT 1 FROM restores WHERE status='running'").fetchone():
                    raise HTTPException(409, '恢复任务仍在处理，请等待结束后再删除')
                if state != 'backing_up' or c.execute("SELECT 1 FROM deletions WHERE status='running'").fetchone():
                    raise HTTPException(409, '计划已执行、取消或另一个任务正在删除；不能重复执行')
                cfg={**cfg,'confirmed_at':now(),'writers_paused':x.writers_paused}
                c.execute("UPDATE deletions SET status='running',config=?,updated=? WHERE id=?", (json.dumps(cfg),now(), jid))
            workers.add(jid)
            threading.Thread(target=run, args=(jid,), daemon=True).start()
        return {'status': 'running'}

    @app.post('/api/deletions/{jid}/cancel')
    def cancel(jid: str):
        row(jid)
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute("UPDATE deletions SET status='cancelled',updated=? WHERE id=? AND status IN ('backing_up','running')", (now(), jid))
        return {'status': row(jid)['status'], 'note': '备份保留；不会撤销已发出的删除请求或恢复已删除文件'}

    @app.get('/api/deletions/{jid}/report')
    def report(jid: str):
        j = row(jid)
        def stream():
            yield json.dumps({'plan': j}, ensure_ascii=False) + '\n'
            with db() as c:
                for r in c.execute('SELECT * FROM deletion_items WHERE job_id=? ORDER BY key', (jid,)):
                    yield json.dumps({**dict(r), 'payload': json.loads(r['payload'])}, ensure_ascii=False) + '\n'
        return StreamingResponse(stream(), media_type='application/x-ndjson', headers={'Content-Disposition': 'attachment; filename="deletion-report.jsonl"'})

    return {'workers': workers, 'run': run}
