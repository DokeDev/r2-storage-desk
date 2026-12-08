import hashlib
import io
import json
from pathlib import Path
import threading
import time
from datetime import datetime,timezone
import pytest
from test_manager import env,conn


def wait(c,jid):
    for _ in range(800):
        r=c.get('/api/backups/'+jid).json()
        if r['status']!='running' and not r['worker_active']:
            return r
        time.sleep(.01)
    pytest.fail('backup timed out')


class Store:
    def __init__(self,files):
        self.files=files;self.reads=[];self.bodies=[];self.fail_once=False
    def list_objects_v2(self,**kw):
        keys=sorted(k for k in self.files if k.startswith(kw.get('Prefix','')))
        start=int(kw.get('ContinuationToken','0'));limit=min(2,kw.get('MaxKeys',500))
        result={'Contents':[{'Key':key,'Size':len(self.files[key]),'ETag':'"v1"','LastModified':datetime(2020,1,1,tzinfo=timezone.utc)} for key in keys[start:start+limit]]}
        if start+limit<len(keys):result['NextContinuationToken']=str(start+limit)
        return result
    def get_object(self,**kw):
        self.reads.append(kw)
        assert kw['Bucket']=='one' and kw['IfMatch']=='"v1"'
        data=self.files[kw['Key']];start=int(kw.get('Range','bytes=0-').split('=')[1].split('-')[0]);body=io.BytesIO(data[start:]);self.bodies.append(body)
        return {'Body':body,'ETag':'"v1"','ContentLength':len(data)-start,**({'ContentRange':f'bytes {start}-{len(data)-1}/{len(data)}'} if start else {}),'ContentType':'application/octet-stream','Metadata':{'description':'original'}}
    def head_object(self,**kw):return {'ETag':'"v1"','ContentLength':len(self.files[kw['Key']])}


def setup_real(m,c,monkeypatch,files):
    store=Store(files);monkeypatch.setattr(m,'client',lambda *a:store)
    r=c.post('/api/connections',json={'name':'test','account_id':'a'*32,'access_key':'never-export-access','secret_key':'never-export-secret','buckets':['one']})
    assert r.status_code==200,r.text
    return store,r.json()['id']


def create(c,cid,path,prefixes=['']):
    r=c.post('/api/backups',json={'connection_id':cid,'bucket':'one','prefixes':prefixes,'destination':str(path)})
    assert r.status_code==200,r.text
    return r.json()['id']


def test_entire_bucket_backup_content_metadata_and_recheck(env,tmp_path,monkeypatch):
    m,c=env
    files={'docs/first.txt':b'hello','docs/second.txt':b'world','root.bin':b'\x00\xff','empty':b'','docs/':b''}
    store,cid=setup_real(m,c,monkeypatch,files)
    jid=create(c,cid,tmp_path/'out');j=wait(c,jid)
    assert j['status']=='completed' and j['total']==5 and j['done']==4 and j['directories']==1
    root=Path(j['config']['root']);manifest=[json.loads(line) for line in (root/'manifest.jsonl').read_text().splitlines()]
    for o in manifest:
        if o['placeholder']:assert o['local_path'].startswith('special/')
        assert (root/o['local_path']).read_bytes()==files[o['key']]
        assert o['sha256']==hashlib.sha256(files[o['key']]).hexdigest()
        assert o['metadata']['Metadata']=={'description':'original'}
    assert all(body.closed for body in store.bodies)
    assert 'never-export' not in (root/'manifest.jsonl').read_text()
    assert c.get('/api/backups/'+jid+'/manifest').status_code==200
    from verify_backup import verify
    assert verify(root)==len(files)
    assert (root/'verify_backup.py').exists()
    count=len(store.reads);assert c.post('/api/backups/'+jid+'/resume',json={}).status_code==200
    assert wait(c,jid)['status']=='completed' and len(store.reads)==count
    # A modified local file must not be silently overwritten or reported as valid.
    (root/'files/docs/first.txt').write_bytes(b'local edit')
    c.post('/api/backups/'+jid+'/resume',json={})
    assert wait(c,jid)['status']=='completed_with_errors'
    assert (root/'files/docs/first.txt').read_bytes()==b'local edit'
    with pytest.raises(ValueError):verify(root)


def test_prefix_boundaries_and_portable_path_mapping(env,tmp_path,monkeypatch):
    m,c=env
    keys=['folder/a','folder/a/x','folder/A','folder/../escape','folder/CON.txt','folder/a%2Fb','folder//double','folder/slash\\name','folder/trailing.','folder-backup/no']
    files={key:key.encode() for key in keys};store,cid=setup_real(m,c,monkeypatch,files)
    jid=create(c,cid,tmp_path/'out',['folder/','folder/a/']);j=wait(c,jid)
    assert j['status']=='completed' and j['total']==len(keys)-1
    root=Path(j['config']['root']);manifest=[json.loads(line) for line in (root/'manifest.jsonl').read_text().splitlines()]
    assert all(o['key'].startswith('folder/') for o in manifest)
    assert len({o['local_path'].casefold() for o in manifest})==len(manifest)
    for o in manifest:
        p=root/o['local_path'];assert p.resolve().is_relative_to(root)
        assert p.read_bytes()==files[o['key']]
    assert any(o['local_path'].startswith('special/') for o in manifest)


def test_interrupted_object_resumes_range_at_fsynced_checkpoint(env,tmp_path,monkeypatch):
    m,c=env
    from r2manager.backups import CHUNK
    files={'big.bin':b'a'*CHUNK+b'b'*CHUNK+b'final'}
    store,cid=setup_real(m,c,monkeypatch,files)
    original=store.get_object;first=[True]
    def get(**kw):
        r=original(**kw)
        if first[0]:
            first[0]=False
            class Broken:
                calls=0
                def read(self,n):
                    self.calls+=1
                    if self.calls>1:raise OSError('secret-private-error')
                    return r['Body'].read(n)
                def close(self):r['Body'].close()
            return {**r,'Body':Broken()}
        return r
    monkeypatch.setattr(store,'get_object',get)
    jid=create(c,cid,tmp_path/'out');j=wait(c,jid)
    assert j['status']=='completed_with_errors' and j['downloaded']==CHUNK
    assert 'secret-private-error' not in json.dumps(j)
    assert c.post('/api/backups/'+jid+'/resume',json={}).status_code==200
    j=wait(c,jid);assert j['status']=='completed'
    assert store.reads[-1]['Range']==f'bytes={CHUNK}-'
    assert (Path(j['config']['root'])/'files/big.bin').read_bytes()==files['big.bin']


def test_pause_listing_and_restart_checkpoint(env,tmp_path,monkeypatch):
    m,c=env;store,cid=setup_real(m,c,monkeypatch,{'a':b'a','b':b'b','c':b'c'})
    entered=threading.Event();release=threading.Event();original=store.list_objects_v2
    def listing(**kw):
        if kw.get('ContinuationToken')=='2':entered.set();release.wait(5)
        return original(**kw)
    monkeypatch.setattr(store,'list_objects_v2',listing)
    jid=create(c,cid,tmp_path/'out');assert entered.wait(3)
    assert c.post('/api/backups/'+jid+'/pause',json={}).status_code==200
    release.set();j=wait(c,jid)
    assert j['status']=='paused' and j['total']==2 and not j['listing_complete']
    assert not store.reads
    # Reinstalling restores running jobs to paused; persisted cursor is still page 2.
    with m.db() as d:d.execute("UPDATE backups SET status='running' WHERE id=?",(jid,))
    from r2manager.backups import install
    from fastapi import FastAPI
    install(FastAPI(),m.db,m.connection,m.page,m.normalized,m.now,m.DATA)
    assert c.get('/api/backups/'+jid).json()['status']=='paused'
    c.post('/api/backups/'+jid+'/resume',json={});j=wait(c,jid)
    assert j['status']=='completed' and j['total']==3 and j['done']==3


def test_cancel_while_reading_and_scope_guards(env,tmp_path,monkeypatch):
    m,c=env;store,cid=setup_real(m,c,monkeypatch,{'file':b'hello'})
    entered=threading.Event();release=threading.Event();original=store.get_object
    def get(**kw):entered.set();release.wait(5);return original(**kw)
    monkeypatch.setattr(store,'get_object',get)
    assert c.post('/api/backups',json={'connection_id':cid,'bucket':'other','prefixes':[''],'destination':str(tmp_path)}).status_code==403
    assert c.post('/api/backups',json={'connection_id':cid,'bucket':'one','prefixes':[''],'destination':'relative'}).status_code==400
    jid=create(c,cid,tmp_path/'out');assert entered.wait(3)
    assert c.post('/api/backups/'+jid+'/cancel',json={}).status_code==200
    release.set();j=wait(c,jid)
    assert j['status']=='cancelled' and j['done']==0
    assert c.post('/api/backups/'+jid+'/resume',json={}).status_code==409
    assert c.post('/api/backups',headers={'x-csrf-token':'bad'},json={}).status_code==403


def test_symlink_target_and_partial_corruption_are_not_followed(env,tmp_path,monkeypatch):
    m,c=env;store,cid=setup_real(m,c,monkeypatch,{'file':b'hello'})
    jid=create(c,cid,tmp_path/'out');j=wait(c,jid)
    root=Path(j['config']['root']);outside=tmp_path/'outside';outside.write_text('outside')
    (root/'files/file').unlink();(root/'files/file').symlink_to(outside)
    c.post('/api/backups/'+jid+'/resume',json={});j=wait(c,jid)
    assert j['status']=='completed_with_errors' and outside.read_text()=='outside'

def test_failed_range_response_never_appends_full_object(env,tmp_path,monkeypatch):
    m,c=env
    from r2manager.backups import CHUNK
    files={'big.bin':b'a'*CHUNK+b'tail'};store,cid=setup_real(m,c,monkeypatch,files)
    original=store.get_object;first=[True]
    def get(**kw):
        r=original(**kw)
        if first[0]:
            first[0]=False
            class Broken:
                calls=0
                def read(self,n):
                    self.calls+=1
                    if self.calls>1:raise OSError()
                    return r['Body'].read(n)
                def close(self):r['Body'].close()
            return {**r,'Body':Broken()}
        r.pop('ContentRange',None)
        return r
    monkeypatch.setattr(store,'get_object',get)
    jid=create(c,cid,tmp_path/'out');assert wait(c,jid)['status']=='completed_with_errors'
    c.post('/api/backups/'+jid+'/resume',json={});j=wait(c,jid)
    assert j['status']=='completed_with_errors'
    root=Path(j['config']['root']);assert not (root/'files/big.bin').exists()
    part=next((root/'partial').glob('*.part'));assert part.stat().st_size==CHUNK
    # Tampering with a checkpoint is detected before a new request is made.
    part.write_bytes(b'X'*CHUNK);count=len(store.reads)
    c.post('/api/backups/'+jid+'/resume',json={});assert wait(c,jid)['status']=='completed_with_errors'
    assert len(store.reads)==count


def test_demo_backup_is_explicit_placeholder_and_can_reverify(env,tmp_path,monkeypatch):
    m,c=env;cid=conn(c)
    monkeypatch.setattr(m,'demo_objects',lambda:iter([{'Key':'sample.jpg','Size':50000000,'ETag':'demo','LastModified':datetime.now(timezone.utc)}]))
    r=c.post('/api/backups',json={'connection_id':cid,'bucket':'demo-bucket','prefixes':[''],'destination':str(tmp_path/'out')})
    assert r.status_code==200
    jid=r.json()['id'];j=wait(c,jid);assert j['status']=='completed' and j['config']['demo']
    root=Path(j['config']['root']);record=json.loads((root/'manifest.jsonl').read_text())
    assert record['local_path'].endswith('.demo.txt') and '模拟' in (root/record['local_path']).read_text()
    c.post('/api/backups/'+jid+'/resume',json={});assert wait(c,jid)['status']=='completed'


def test_disk_full_prevents_reads_and_single_active_job(env,tmp_path,monkeypatch):
    m,c=env;store,cid=setup_real(m,c,monkeypatch,{'a':b'a'})
    import r2manager.backups as b
    class Full:
        free=0
    monkeypatch.setattr(b.shutil,'disk_usage',lambda p:Full())
    jid=create(c,cid,tmp_path/'out');j=wait(c,jid)
    assert j['status']=='completed_with_errors' and not store.reads
    with m.db() as d:d.execute("UPDATE backups SET status='running' WHERE id=?",(jid,))
    before=set((tmp_path/'out').iterdir())
    r=c.post('/api/backups',json={'connection_id':cid,'bucket':'one','prefixes':[''],'destination':str(tmp_path/'out')})
    assert r.status_code==409 and set((tmp_path/'out').iterdir())==before
    c.post('/api/backups/'+jid+'/cancel',json={})


def test_pause_after_final_chunk_finalizes_checkpoint_without_redownload(env,tmp_path,monkeypatch):
    m,c=env;store,cid=setup_real(m,c,monkeypatch,{'file':b'hello'})
    entered=threading.Event();release=threading.Event();original=store.get_object
    def get(**kw):
        r=original(**kw)
        class BlockingEnd:
            calls=0
            def read(self,n):
                self.calls+=1
                if self.calls>1:entered.set();release.wait(5)
                return r['Body'].read(n)
            def close(self):r['Body'].close()
        return {**r,'Body':BlockingEnd()}
    monkeypatch.setattr(store,'get_object',get)
    jid=create(c,cid,tmp_path/'out');assert entered.wait(3)
    c.post('/api/backups/'+jid+'/pause',json={});release.set();j=wait(c,jid)
    assert j['status']=='paused' and j['downloaded']==5 and j['done']==0
    c.post('/api/backups/'+jid+'/resume',json={});j=wait(c,jid)
    assert j['status']=='completed' and j['done']==1 and len(store.reads)==1
    assert (Path(j['config']['root'])/'files/file').read_bytes()==b'hello'
