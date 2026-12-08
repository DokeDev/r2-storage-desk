import json
from pathlib import Path
import threading
import time
from botocore.exceptions import ClientError
from test_manager import env, conn, start, wait as scan_wait
from test_backups import setup_real, wait as backup_wait


def wait(c,jid):
    for _ in range(600):
        j=c.get('/api/deletions/'+jid).json()
        if j['status'] not in ('creating','backing_up','running') and not j['worker_active']:return j
        time.sleep(.01)
    raise AssertionError('delete timeout')


def setup(m,c,monkeypatch,files):
    store,cid=setup_real(m,c,monkeypatch,files)
    store.deleted=[];store.changed=set();store.ambiguous=set()
    def head(**kw):
        from datetime import datetime, timezone
        return {'ETag':'"v2"' if kw['Key'] in store.changed else '"v1"','ContentLength':len(store.files[kw['Key']]),'LastModified':datetime(2020,1,1,tzinfo=timezone.utc)}
    def delete(**kw):
        key=kw['Key'];store.deleted.append(key);del store.files[key]
        if key in store.ambiguous:raise TimeoutError('secret-not-returned')
        return {}
    store.head_object=head;store.delete_object=delete
    sid=start(c,cid,bucket='one');scan_wait(c,sid)
    return store,cid,sid


def plan(c,sid,keys,tmp_path):
    r=c.post('/api/deletions',json={'scan_id':sid,'keys':keys,'destination':str(tmp_path/'backups')})
    assert r.status_code==200,r.text
    j=r.json()
    if j['backup_id']:backup_wait(c,j['backup_id'])
    return c.get('/api/deletions/'+j['id']).json()


def execute(c,j,bucket='one',**kw):
    return c.post('/api/deletions/'+j['id']+'/execute',json={'confirm_bucket':bucket,'confirm_delete':True,'writers_paused':True,**kw})


def test_frozen_selection_backup_then_confirmation_delete_and_restore(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch,{'folder/a':b'first','folder/b':b'second','unselected':b'keep'})
    j=plan(c,sid,['folder/a','folder/a'],tmp_path)
    assert j['status']=='awaiting_confirmation' and j['total']==1 and store.deleted==[]
    root=Path(j['backup']['config']['root']);assert (root/'files/folder/a').read_bytes()==b'first'
    assert execute(c,j,confirm_delete=False).status_code==400
    assert execute(c,j,bucket='wrong').status_code==400
    assert execute(c,j,writers_paused=False).status_code==400
    assert execute(c,j).status_code==200
    result=wait(c,j['id']);assert result['status']=='completed' and result['counts']=={'deleted':1}
    assert store.deleted==['folder/a'] and store.files=={'folder/b':b'second','unselected':b'keep'}
    assert result['config']['confirmed_at'] and result['config']['writers_paused']
    assert execute(c,j).status_code==409
    report=c.get('/api/deletions/'+j['id']+'/report').text
    assert 'deleted' in report and 'never-export' not in report
    from verify_backup import verify
    assert verify(root)==1
    # The generated subset backup is accepted by the normal restoration planner.
    def missing(**kw):raise ClientError({'Error':{'Code':'404'}},'HeadObject')
    store.head_object=missing
    restore=c.post('/api/restores',json={'source_directory':str(root),'connection_id':cid,'bucket':'one'}).json()
    for _ in range(500):
        rr=c.get('/api/restores/'+restore['id']).json()
        if rr['status']!='preparing':break
        time.sleep(.01)
    assert rr['status']=='planned' and rr['total']==1


def test_protected_at_creation_and_added_after_backup_cannot_delete(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch,{'a':b'a','dir/b':b'b','directory/c':b'c'})
    c.post('/api/protections',json={'connection_id':cid,'bucket':'one','kind':'prefix','value':'dir/','reason':'shared'})
    j=plan(c,sid,['a','dir/b','directory/c'],tmp_path)
    assert j['counts']=={'pending':2,'protected':1} and j['backup']['total']==2
    c.post('/api/protections',json={'connection_id':cid,'bucket':'one','kind':'key','value':'a','reason':'new protection'})
    assert execute(c,j).status_code==200
    j=wait(c,j['id']);assert j['counts']=={'deleted':1,'protected':2} and store.deleted==['directory/c']
    j=plan(c,sid,['dir/b'],tmp_path)
    assert j['backup_id'] is None and execute(c,j).status_code==409


def test_changed_remote_corrupted_backup_and_ambiguous_delete_fail_closed(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch,{'a':b'a','b':b'b','c':b'c'})
    j=plan(c,sid,['a','b','c'],tmp_path)
    root=Path(j['backup']['config']['root']);(root/'files/b').write_bytes(b'corrupted')
    store.changed.add('a');store.ambiguous.add('c')
    assert execute(c,j).status_code==200
    result=wait(c,j['id']);assert result['counts']=={'changed':1,'failed':1,'uncertain':1}
    assert store.deleted==['c'] and execute(c,j).status_code==409
    assert 'secret-not-returned' not in json.dumps(result)


def test_backup_failure_incomplete_confirmation_cancel_and_scope(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch,{'a':b'a'})
    assert c.post('/api/deletions',json={'scan_id':sid,'keys':['not-in-scan'],'destination':str(tmp_path)}).status_code==400
    assert c.post('/api/deletions',headers={'x-csrf-token':'bad'},json={'scan_id':sid,'keys':['a'],'destination':str(tmp_path)}).status_code==403
    entered=threading.Event();release=threading.Event()
    def broken(**kw):entered.set();release.wait(3);raise RuntimeError('secret')
    store.get_object=broken
    r=c.post('/api/deletions',json={'scan_id':sid,'keys':['a'],'destination':str(tmp_path)}).json()
    assert entered.wait(2)
    assert execute(c,r).status_code==409 and store.deleted==[]
    release.set();backup_wait(c,r['backup_id'])
    assert execute(c,r).status_code==409
    assert c.post('/api/deletions/'+r['id']+'/cancel',json={}).status_code==200
    assert execute(c,r).status_code==409 and store.deleted==[]


def test_restart_marks_inflight_uncertain_never_retries_and_demo_safe(env,tmp_path):
    m,c=env;cid=conn(c);sid=start(c,cid,keyword='empty.txt');scan_wait(c,sid)
    j=plan(c,sid,['media/empty.txt'],tmp_path)
    assert execute(c,j,bucket='demo-bucket',writers_paused=False).status_code==200
    result=wait(c,j['id']);assert result['counts']=={'simulated':1}
    # Simulate a process that died after durable intent and before response persistence.
    with m.db() as db:
        db.execute("UPDATE deletions SET status='running' WHERE id=?",(j['id'],))
        db.execute("UPDATE deletion_items SET status='deleting' WHERE job_id=?",(j['id'],))
    from fastapi import FastAPI
    from r2manager.deletions import install
    install(FastAPI(),m.db,m.connection,m.now,m.BACKUPS,m.RESTORES)
    result=c.get('/api/deletions/'+j['id']).json()
    assert result['status']=='interrupted' and result['counts']=={'uncertain':1}
    assert execute(c,j,bucket='demo-bucket').status_code==409


def test_protection_added_during_remote_check_and_delete_client_no_retry(env,tmp_path,monkeypatch):
    m,c=env;transport=m.client
    store,cid,sid=setup(m,c,monkeypatch,{'a':b'a'})
    j=plan(c,sid,['a'],tmp_path)
    original=store.head_object
    def head(**kw):
        c.post('/api/protections',json={'connection_id':cid,'bucket':'one','kind':'key','value':'a','reason':'protect during check'})
        return original(**kw)
    store.head_object=head
    assert execute(c,j).status_code==200
    assert wait(c,j['id'])['counts']=={'protected':1} and store.deleted==[]
    configs=[]
    monkeypatch.setattr(m.boto3,'client',lambda *a,**kw:configs.append(kw['config']))
    transport({'endpoint':'https://example.invalid'},{'access_key':'test','secret_key':'test'},True)
    assert configs[0].retries['max_attempts']==0
