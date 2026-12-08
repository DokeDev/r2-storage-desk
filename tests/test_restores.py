import base64
import hashlib
import io
import json
from pathlib import Path
import threading
import time
from datetime import datetime,timezone
from botocore.exceptions import ClientError
import pytest
from test_manager import env
import r2manager.restores as restore_module


def error(code,operation='HeadObject'):
    return ClientError({'Error':{'Code':code,'Message':'private-message-not-for-response'}},operation)


class R2:
    def __init__(self):
        self.objects={};self.uploads={};self.calls=[];self.race=False;self.denied=False;self.write_denied=False;self.on_part=None
    def list_objects_v2(self,**kw):
        return {'Contents':[{'Key':k,'Size':len(v['data']),'ETag':'"source"','LastModified':datetime.now(timezone.utc)} for (b,k),v in self.objects.items() if b==kw['Bucket'] and k.startswith(kw.get('Prefix',''))]}
    def head_object(self,**kw):
        if self.denied:raise error('AccessDenied')
        o=self.objects.get((kw['Bucket'],kw['Key']))
        if o is None:raise error('404')
        return {'ContentLength':len(o['data']),'ETag':'"'+hashlib.md5(o['data']).hexdigest()+'"'}
    def get_object(self,**kw):
        o=self.objects[(kw['Bucket'],kw['Key'])]
        return {'Body':io.BytesIO(o['data']),'ETag':'"source"','ContentLength':len(o['data']),**o.get('metadata',{})}
    def put_object(self,**kw):
        assert kw.get('IfNoneMatch')=='*' or kw.get('IfMatch')
        if self.write_denied:raise error('AccessDenied','PutObject')
        identity=(kw['Bucket'],kw['Key'])
        if self.race:self.objects[identity]={'data':b'concurrent writer'};self.race=False
        if kw.get('IfNoneMatch')=='*' and identity in self.objects:raise error('PreconditionFailed','PutObject')
        if kw.get('IfMatch') and (identity not in self.objects or self.head_object(Bucket=kw['Bucket'],Key=kw['Key'])['ETag']!=kw['IfMatch']):raise error('PreconditionFailed','PutObject')
        data=kw['Body'].read();assert len(data)==kw['ContentLength'];assert base64.b64encode(hashlib.md5(data).digest()).decode()==kw['ContentMD5']
        self.calls.append(('put',kw['Key']))
        self.objects[identity]={'data':data,'metadata':{k:kw[k] for k in restore_module.METADATA_FIELDS if k in kw}}
        return {'ETag':'"restored"'}
    def create_multipart_upload(self,**kw):
        uid='upload-'+str(len(self.uploads)+1)
        self.uploads[uid]={'bucket':kw['Bucket'],'key':kw['Key'],'parts':{},'metadata':{k:kw[k] for k in restore_module.METADATA_FIELDS if k in kw}}
        self.calls.append(('create',uid));return {'UploadId':uid}
    def upload_part(self,**kw):
        data=kw['Body'].read();assert len(data)==kw['ContentLength'];assert base64.b64encode(hashlib.md5(data).digest()).decode()==kw['ContentMD5']
        self.uploads[kw['UploadId']]['parts'][kw['PartNumber']]=data;self.calls.append(('part',kw['PartNumber']))
        if self.on_part:self.on_part(kw['PartNumber'])
        return {'ETag':hashlib.md5(data).hexdigest()}
    def complete_multipart_upload(self,**kw):
        assert kw.get('IfNoneMatch')=='*' or kw.get('IfMatch');upload=self.uploads[kw['UploadId']];identity=(kw['Bucket'],kw['Key'])
        if kw.get('IfNoneMatch')=='*' and identity in self.objects:raise error('PreconditionFailed','CompleteMultipartUpload')
        if kw.get('IfMatch') and (identity not in self.objects or self.head_object(Bucket=kw['Bucket'],Key=kw['Key'])['ETag']!=kw['IfMatch']):raise error('PreconditionFailed','CompleteMultipartUpload')
        parts=kw['MultipartUpload']['Parts'];data=b''.join(upload['parts'][p['PartNumber']] for p in parts)
        self.objects[identity]={'data':data,'metadata':upload['metadata']};del self.uploads[kw['UploadId']]
        self.calls.append(('complete',kw['Key']));return {'ETag':'"multipart"'}
    def abort_multipart_upload(self,**kw):
        if kw['UploadId'] not in self.uploads:raise error('NoSuchUpload','AbortMultipartUpload')
        del self.uploads[kw['UploadId']];self.calls.append(('abort',kw['UploadId']))


def connect(m,c,monkeypatch):
    store=R2();monkeypatch.setattr(m,'client',lambda *a:store)
    r=c.post('/api/connections',json={'name':'restore target','account_id':'a'*32,'access_key':'secret-access','secret_key':'secret-value','buckets':['one','two']})
    assert r.status_code==200,r.text
    return store,r.json()['id']


def backup(root,files):
    root.mkdir();(root/'files').mkdir()
    rows=[]
    for i,(key,data) in enumerate(files.items()):
        local=f'files/{i}.bin';(root/local).write_bytes(data)
        rows.append({'key':key,'local_path':local,'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'status':'done','demo':False,'metadata':{'ContentType':'text/plain','Metadata':{'source':'custom'},'CacheControl':'public, max-age=60'}})
    (root/'summary.json').write_text(json.dumps({'status':'completed','listing_complete':True,'total_objects':len(rows),'demo':False}))
    (root/'manifest.jsonl').write_text(''.join(json.dumps(x)+'\n' for x in rows))
    return rows


def wait(c,jid):
    for _ in range(600):
        j=c.get('/api/restores/'+jid).json()
        if j['status'] not in ['preparing','running'] and not j['worker_active']:return j
        time.sleep(.01)
    pytest.fail('restore timeout')


def plan(c,cid,root,**kw):
    r=c.post('/api/restores',json={'connection_id':cid,'bucket':'two','source_directory':str(root),**kw})
    assert r.status_code==200,r.text
    jid=r.json()['id'];return jid,wait(c,jid)


def execute(c,jid):
    r=c.post('/api/restores/'+jid+'/execute',json={'confirm_bucket':'two'});assert r.status_code==200,r.text
    return wait(c,jid)


def test_plan_is_read_only_then_restore_exact_keys_metadata_and_idempotence(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup'
    files={'a%2Fb.txt':b'abc','a//b.txt':b'def','../original-key':b'ghi','directory/':b''};backup(root,files)
    store.objects[('two','a%2Fb.txt')]={'data':b'existing'}
    jid,j=plan(c,cid,root)
    assert j['status']=='planned' and j['skipped']==1 and not store.calls
    assert c.post('/api/restores/'+jid+'/execute',json={'confirm_bucket':'wrong'}).status_code==400
    assert not store.calls
    j=execute(c,jid);assert j['status']=='completed' and j['done']==3 and j['skipped']==1
    assert store.objects[('two','a%2Fb.txt')]['data']==b'existing'
    for key,data in files.items():
        if key=='a%2Fb.txt':continue
        o=store.objects[('two',key)];assert o['data']==data and o['metadata']['Metadata']=={'source':'custom'}
    count=len(store.calls);execute(c,jid);assert len(store.calls)==count
    assert 'secret-value' not in c.get('/api/restores/'+jid+'/report').text
    assert c.post('/api/restores',headers={'x-csrf-token':'wrong'},json={}).status_code==403


def test_frozen_plan_and_tampered_local_file(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';rows=backup(root,{'one':b'original'})
    jid,j=plan(c,cid,root,target_prefix='recovered');assert j['status']=='planned'
    # Changes to the manifest after approval do not expand the plan.
    rows[0]['key']='injected';(root/'manifest.jsonl').write_text(json.dumps(rows[0])+'\n')
    j=execute(c,jid);assert j['done']==1 and ('two','recovered/one') in store.objects and ('two','recovered/injected') not in store.objects
    root2=tmp_path/'backup2';backup(root2,{'changed':b'123'})
    jid,j=plan(c,cid,root2);(root2/'files/0.bin').write_bytes(b'456')
    assert execute(c,jid)['status']=='completed_with_errors' and ('two','changed') not in store.objects


def test_conditional_conflict_and_readonly_permissions(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';backup(root,{'key':b'local'})
    jid,j=plan(c,cid,root);store.race=True
    j=execute(c,jid);assert j['skipped']==1 and store.objects[('two','key')]['data']==b'concurrent writer'
    root2=tmp_path/'backup2';backup(root2,{'new':b'local'});jid,j=plan(c,cid,root2);store.write_denied=True
    j=execute(c,jid);assert j['failed']==1 and ('two','new') not in store.objects
    store.write_denied=False;c.post('/api/restores/'+jid+'/resume',json={});assert wait(c,jid)['done']==1
    store.denied=True;root3=tmp_path/'backup3';backup(root3,{'other':b'x'});jid,j=plan(c,cid,root3)
    assert j['status']=='failed' and 'private-message' not in json.dumps(j)


def test_invalid_demo_duplicate_and_escaping_backups_never_write(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch)
    for kind in ['demo','truncated','duplicate','escape','symlink','bad-hash']:
        root=tmp_path/kind;rows=backup(root,{'key':b'content'})
        if kind=='demo':
            summary=json.loads((root/'summary.json').read_text());summary['demo']=True;(root/'summary.json').write_text(json.dumps(summary))
        elif kind=='truncated':(root/'manifest.jsonl').write_text('')
        elif kind=='duplicate':(root/'manifest.jsonl').write_text(json.dumps(rows[0])+'\n'+json.dumps(rows[0])+'\n')
        elif kind=='escape':rows[0]['local_path']='../outside';(root/'manifest.jsonl').write_text(json.dumps(rows[0])+'\n')
        elif kind=='symlink':(root/'files/0.bin').unlink();(root/'files/0.bin').symlink_to(tmp_path/'other')
        elif kind=='bad-hash':(root/'files/0.bin').write_bytes(b'changed')
        r=c.post('/api/restores',json={'connection_id':cid,'bucket':'two','source_directory':str(root)})
        if r.status_code==200:
            jid=r.json()['id'];assert wait(c,jid)['status']=='failed'
            assert c.post('/api/restores/'+jid+'/execute',json={'confirm_bucket':'two'}).status_code==409
        else:assert r.status_code==400
        assert not store.calls
    assert c.post('/api/restores',json={'connection_id':cid,'bucket':'unauthorized','source_directory':str(root)}).status_code==403


def test_multipart_pause_resume_and_cancel_cleanup(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';backup(root,{'large':b'123456789'})
    monkeypatch.setattr(restore_module,'MULTIPART_THRESHOLD',4);monkeypatch.setattr(restore_module,'PART_SIZE',4);monkeypatch.setattr(restore_module,'CHUNK',1)
    entered=threading.Event();release=threading.Event();once=[True]
    def on_part(number):
        if once[0]:once[0]=False;entered.set();release.wait(4)
    store.on_part=on_part
    jid,j=plan(c,cid,root);c.post('/api/restores/'+jid+'/execute',json={'confirm_bucket':'two'});assert entered.wait(3)
    c.post('/api/restores/'+jid+'/pause',json={});release.set();j=wait(c,jid)
    assert j['status']=='paused' and j['uploaded']==4 and j['incomplete_uploads']==1 and not store.objects
    c.post('/api/restores/'+jid+'/resume',json={});j=wait(c,jid)
    assert j['status']=='completed' and store.objects[('two','large')]['data']==b'123456789'
    assert store.calls.count(('part',1))==1
    # Cancel a different job while its first part is in flight.
    root2=tmp_path/'backup2';backup(root2,{'cancelled':b'abcdefghi'});once[0]=True;entered.clear();release.clear()
    jid,j=plan(c,cid,root2);c.post('/api/restores/'+jid+'/execute',json={'confirm_bucket':'two'});assert entered.wait(3)
    c.post('/api/restores/'+jid+'/cancel',json={});release.set();j=wait(c,jid)
    assert j['status']=='cancelled' and ('two','cancelled') not in store.objects and not store.uploads


def test_real_backup_engine_roundtrip_restores_original_payloads(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch)
    source={'docs/first.txt':b'first','media/image.jpg':b'bytes','empty/':b''}
    for key,data in source.items():store.objects[('one',key)]={'data':data,'metadata':{'ContentType':'application/octet-stream','Metadata':{'origin':'backup'}}}
    from test_backups import wait as wait_backup
    r=c.post('/api/backups',json={'connection_id':cid,'bucket':'one','prefixes':[''],'destination':str(tmp_path/'output')})
    b=wait_backup(c,r.json()['id']);assert b['status']=='completed'
    jid,j=plan(c,cid,Path(b['config']['root']));assert j['status']=='planned'
    j=execute(c,jid);assert j['done']==len(source)
    for key,data in source.items():assert store.objects[('two',key)]['data']==data and store.objects[('two',key)]['metadata']['Metadata']=={'origin':'backup'}

def test_expired_multipart_can_retry_with_new_upload(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';backup(root,{'large':b'abcdefghij'})
    monkeypatch.setattr(restore_module,'MULTIPART_THRESHOLD',4);monkeypatch.setattr(restore_module,'PART_SIZE',4);monkeypatch.setattr(restore_module,'CHUNK',1)
    original=store.upload_part;once=[True]
    def expired(**kw):
        if once[0]:once[0]=False;store.uploads.pop(kw['UploadId']);raise error('NoSuchUpload','UploadPart')
        return original(**kw)
    monkeypatch.setattr(store,'upload_part',expired)
    jid,j=plan(c,cid,root);j=execute(c,jid);assert j['failed']==1 and j['incomplete_uploads']==0
    c.post('/api/restores/'+jid+'/resume',json={});j=wait(c,jid)
    assert j['status']=='completed' and store.objects[('two','large')]['data']==b'abcdefghij'


def test_restart_preserves_frozen_restore_plan_and_parts(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';backup(root,{'key':b'bytes'})
    jid,j=plan(c,cid,root);assert j['status']=='planned'
    with m.db() as d:d.execute("UPDATE restores SET status='running',phase='uploading' WHERE id=?",(jid,))
    from fastapi import FastAPI
    restore_module.install(FastAPI(),m.db,m.connection,m.now)
    assert c.get('/api/restores/'+jid).json()['status']=='paused'
    c.post('/api/restores/'+jid+'/resume',json={});assert wait(c,jid)['done']==1


def overwrite_execute(c,jid):
    r=c.post('/api/restores/'+jid+'/execute',json={'confirm_bucket':'two','confirm_overwrite':True,'overwrite_bucket':'two'})
    assert r.status_code==200,r.text
    return wait(c,jid)


def test_overwrite_policy_is_frozen_and_requires_second_confirmation(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';backup(root,{'same':b'new content','missing':b'new'})
    store.objects[('two','same')]={'data':b'old content','metadata':{'Metadata':{'old':'value'}}}
    jid,j=plan(c,cid,root,existing_policy='overwrite')
    assert j['status']=='planned' and j['overwrite_count']==1 and j['skipped']==0
    assert not store.calls and store.objects[('two','same')]['data']==b'old content'
    assert c.post('/api/restores/'+jid+'/execute',json={'confirm_bucket':'two'}).status_code==400
    assert c.post('/api/restores/'+jid+'/execute',json={'confirm_bucket':'two','confirm_overwrite':True,'overwrite_bucket':'other'}).status_code==400
    assert not store.calls
    j=overwrite_execute(c,jid);assert j['done']==2 and j['status']=='completed'
    assert store.objects[('two','same')]['data']==b'new content'
    assert store.objects[('two','same')]['metadata']['Metadata']=={'source':'custom'}
    count=len(store.calls);overwrite_execute(c,jid);assert len(store.calls)==count


def test_overwrite_plan_skips_changed_missing_and_new_targets(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';backup(root,{'changed':b'backup','deleted':b'backup','new':b'backup'})
    store.objects[('two','changed')]={'data':b'old-A'};store.objects[('two','deleted')]={'data':b'old'}
    jid,j=plan(c,cid,root,existing_policy='overwrite')
    store.objects[('two','changed')]={'data':b'old-B'};del store.objects[('two','deleted')];store.objects[('two','new')]={'data':b'new writer'}
    j=overwrite_execute(c,jid);assert j['skipped']==3 and j['done']==0 and not store.calls
    assert store.objects[('two','changed')]['data']==b'old-B' and ('two','deleted') not in store.objects
    assert store.objects[('two','new')]['data']==b'new writer'


def test_atomic_overwrite_conflict_preserves_concurrent_writer(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';backup(root,{'same':b'backup'})
    store.objects[('two','same')]={'data':b'old'}
    jid,j=plan(c,cid,root,existing_policy='overwrite');store.race=True
    j=overwrite_execute(c,jid);assert j['skipped']==1 and j['done']==0
    assert store.objects[('two','same')]['data']==b'concurrent writer'
    assert j['items'][0]['status']=='skipped_changed'


def test_multipart_overwrite_and_completion_conflict(env,tmp_path,monkeypatch):
    m,c=env;store,cid=connect(m,c,monkeypatch);root=tmp_path/'backup';backup(root,{'large':b'123456789'})
    monkeypatch.setattr(restore_module,'MULTIPART_THRESHOLD',4);monkeypatch.setattr(restore_module,'PART_SIZE',4);monkeypatch.setattr(restore_module,'CHUNK',1)
    store.objects[('two','large')]={'data':b'old data'}
    jid,j=plan(c,cid,root,existing_policy='overwrite');j=overwrite_execute(c,jid)
    assert j['done']==1 and store.objects[('two','large')]['data']==b'123456789'
    root2=tmp_path/'backup2';backup(root2,{'large':b'abcdefghi'})
    jid,j=plan(c,cid,root2,existing_policy='overwrite')
    def change(number):
        if number==2:store.objects[('two','large')]={'data':b'concurrent multipart writer'}
    store.on_part=change
    j=overwrite_execute(c,jid);assert j['skipped']==1 and j['incomplete_uploads']==0
    assert store.objects[('two','large')]['data']==b'concurrent multipart writer' and not store.uploads
