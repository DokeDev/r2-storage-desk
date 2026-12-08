import base64
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import threading
import time
from types import SimpleNamespace
import pytest
from botocore.exceptions import ClientError
from test_manager import env, conn, start, wait as scan_wait
from test_backups import wait as backup_wait

DATE=datetime(2020,1,1,tzinfo=timezone.utc)


def err(code):return ClientError({'Error':{'Code':code,'Message':'do-not-expose'}},'Operation')


class Events:
    def __init__(self):self.handlers={}
    def register(self,name,fn,unique_id):self.handlers[unique_id]=fn
    def unregister(self,name,unique_id):del self.handlers[unique_id]
    def headers(self):
        params={'headers':{}}
        for fn in self.handlers.values():fn(params)
        return params['headers']


class Store:
    def __init__(self):
        self.objects={};self.calls=[];self.meta=SimpleNamespace(events=Events());self.race=None;self.after_copy=None;self.on_part=None;self.uploads={};self.denied=False;self.delete_timeout=False
    def add(self,b,k,data,**meta):self.objects[b,k]={'data':data,'meta':meta,'modified':DATE}
    def head_object(self,**kw):
        if self.denied:raise err('AccessDenied')
        o=self.objects.get((kw['Bucket'],kw['Key']))
        if o is None:raise err('404')
        return {'ETag':'"'+hashlib.md5(o['data']).hexdigest()+'"','ContentLength':len(o['data']),'LastModified':o['modified'],**o['meta']}
    def list_objects_v2(self,**kw):
        return {'Contents':[{'Key':k,'Size':len(o['data']),'ETag':self.head_object(Bucket=b,Key=k)['ETag'],'LastModified':o['modified']} for (b,k),o in self.objects.items() if b==kw['Bucket'] and k.startswith(kw.get('Prefix',''))]}
    def get_object(self,**kw):
        head=self.head_object(**kw)
        if kw.get('IfMatch')!=head['ETag']:raise err('PreconditionFailed')
        data=self.objects[kw['Bucket'],kw['Key']]['data'];offset=int(kw.get('Range','bytes=0-').split('=')[1].split('-')[0])
        return {**head,'Body':io.BytesIO(data[offset:]),'ContentLength':len(data)-offset,**({'ContentRange':f'bytes {offset}-{len(data)-1}/{len(data)}'} if offset else {})}
    def condition(self,kw):
        if self.race:self.race();self.race=None
        old=self.objects.get((kw['Bucket'],kw['Key']))
        if kw.get('IfNoneMatch')=='*' and old:raise err('PreconditionFailed')
        if kw.get('IfMatch') and (not old or self.head_object(**kw)['ETag']!=kw['IfMatch']):raise err('PreconditionFailed')
    def put_object(self,**kw):
        self.condition(kw);data=kw['Body'] if isinstance(kw['Body'],bytes) else kw['Body'].read()
        assert len(data)==kw['ContentLength']
        if kw.get('ContentMD5'):assert base64.b64encode(hashlib.md5(data).digest()).decode()==kw['ContentMD5']
        self.add(kw['Bucket'],kw['Key'],data,ContentType=kw.get('ContentType'),Metadata=kw.get('Metadata',{}));self.calls.append(('put',kw['Key']))
        return {'ETag':self.head_object(**kw)['ETag']}
    def copy_object(self,**kw):
        headers=self.meta.events.headers();assert len(headers)==1
        assert 'cf-copy-destination-if-none-match' in headers or 'cf-copy-destination-if-match' in headers
        source=kw['CopySource'];o=self.objects[source['Bucket'],source['Key']]
        if self.head_object(Bucket=source['Bucket'],Key=source['Key'])['ETag']!=kw['CopySourceIfMatch']:raise err('PreconditionFailed')
        condition={'IfMatch':headers['cf-copy-destination-if-match']} if 'cf-copy-destination-if-match' in headers else {'IfNoneMatch':'*'}
        self.condition({**kw,**condition})
        self.add(kw['Bucket'],kw['Key'],o['data'],**o['meta']);self.calls.append(('copy',kw['Key']))
        result={'CopyObjectResult':{'ETag':self.head_object(**kw)['ETag']}}
        if self.after_copy:self.after_copy()
        return result
    def delete_object(self,**kw):
        self.calls.append(('delete',kw['Key']));del self.objects[kw['Bucket'],kw['Key']]
        if self.delete_timeout:raise TimeoutError('do-not-expose')
        return {}
    def create_multipart_upload(self,**kw):
        uid='mp-'+str(len(self.uploads));self.uploads[uid]={'parts':{},'meta':{k:kw[k] for k in ('ContentType','Metadata') if k in kw}};self.calls.append(('create',uid));return {'UploadId':uid}
    def upload_part_copy(self,**kw):
        src=kw['CopySource'];data=self.objects[src['Bucket'],src['Key']]['data'];a,b=map(int,kw['CopySourceRange'][6:].split('-'))
        if self.head_object(Bucket=src['Bucket'],Key=src['Key'])['ETag']!=kw['CopySourceIfMatch']:raise err('PreconditionFailed')
        self.uploads[kw['UploadId']]['parts'][kw['PartNumber']]=data[a:b+1]
        if self.on_part:self.on_part()
        return {'CopyPartResult':{'ETag':str(kw['PartNumber'])}}
    def complete_multipart_upload(self,**kw):
        assert kw.get('IfMatch') or kw.get('IfNoneMatch')=='*';self.condition(kw)
        upload=self.uploads[kw['UploadId']];data=b''.join(upload['parts'][p['PartNumber']] for p in kw['MultipartUpload']['Parts'])
        self.add(kw['Bucket'],kw['Key'],data,**upload['meta']);del self.uploads[kw['UploadId']];self.calls.append(('complete',kw['Key']));return {'ETag':self.head_object(**kw)['ETag']}
    def abort_multipart_upload(self,**kw):
        if kw['UploadId'] not in self.uploads:raise err('NoSuchUpload')
        del self.uploads[kw['UploadId']];self.calls.append(('abort',kw['UploadId']))


def setup(m,c,monkeypatch):
    store=Store();store.add('one','dir/a.txt',b'hello',ContentType='text/plain',Metadata={'source':'original'});store.add('one','root.bin',b'root')
    monkeypatch.setattr(m,'client',lambda *args:store)
    r=c.post('/api/connections',json={'name':'test','account_id':'a'*32,'access_key':'never-export','secret_key':'never-export','buckets':['one','two']})
    assert r.status_code==200,r.text
    cid=r.json()['id'];sid=start(c,cid,bucket='one');scan_wait(c,sid)
    return store,cid,sid


def plan(c,cid,kind,**kw):
    r=c.post('/api/file-operations',json={'kind':kind,'connection_id':cid,'bucket':'two',**kw})
    assert r.status_code==200,r.text
    j=r.json()
    if j['backup_id']:backup_wait(c,j['backup_id']);j=c.get('/api/file-operations/'+j['id']).json()
    return j


def execute(c,j,**kw):return c.post('/api/file-operations/'+j['id']+'/execute',json={'confirm_bucket':j['config']['bucket'],'confirmed':True,'writers_paused':True,**kw})


def wait(c,j):
    for _ in range(600):
        r=c.get('/api/file-operations/'+j['id']).json()
        if r['status']!='running' and not r['worker_active']:return r
        time.sleep(.01)
    pytest.fail('operation timeout')


def test_upload_stages_before_confirmation_integrity_and_folder(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch)
    j=plan(c,cid,'upload',files=[{'key':'你好/a.txt','size':5,'content_type':'text/plain'}])
    assert j['status']=='staging' and execute(c,j).status_code==409 and store.calls==[]
    url=f"/api/file-operations/{j['id']}/uploads/0"
    assert c.post(url,content=b'short-no').status_code==413
    assert c.post(url,content=b'hello').status_code==200
    assert ('two','你好/a.txt') not in store.objects
    assert execute(c,j,confirmed=False).status_code==400
    assert execute(c,j,confirm_bucket='other').status_code==400
    assert execute(c,j).status_code==200
    done=wait(c,j);assert done['items'][0]['status']=='done' and store.objects['two','你好/a.txt']['data']==b'hello'
    assert not list((m.DATA/'uploads').glob('*.bin')) and execute(c,j).status_code==409
    j=plan(c,cid,'folder',folder_key='新目录/sub')
    assert execute(c,j).status_code==200 and wait(c,j)['items'][0]['status']=='done'
    assert store.objects['two','新目录/sub/']['data']==b''
    assert 'never-export' not in c.get('/api/file-operations/'+j['id']+'/report').text


def test_skip_overwrite_reconfirm_and_target_races(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch);store.add('two','a',b'old')
    j=plan(c,cid,'copy',scan_id=sid,targets=[{'key':'dir/a.txt','target_key':'a'}])
    assert j['items'][0]['status']=='skipped_exists'
    assert execute(c,j).status_code==200 and wait(c,j)['status']=='completed' and store.objects['two','a']['data']==b'old'
    j=plan(c,cid,'copy',policy='overwrite',scan_id=sid,targets=[{'key':'dir/a.txt','target_key':'a'}])
    assert j['overwrite_count']==1 and execute(c,j).status_code==400
    assert execute(c,j,confirm_overwrite=True).status_code==200
    assert wait(c,j)['items'][0]['status']=='done' and store.objects['two','a']['data']==b'hello'
    j=plan(c,cid,'copy',scan_id=sid,targets=[{'key':'root.bin','target_key':'race'}])
    store.race=lambda:store.add('two','race',b'concurrent')
    assert execute(c,j).status_code==200
    assert wait(c,j)['items'][0]['status']=='skipped_changed' and store.objects['two','race']['data']==b'concurrent'
    assert store.meta.events.handlers=={}


def test_move_rename_backups_and_protected_source_target(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch)
    j=plan(c,cid,'move',scan_id=sid,targets=[{'key':'dir/a.txt','target_key':'moved/a.txt'}],destination=str(tmp_path/'backups'))
    assert j['ready'] and not store.calls
    assert execute(c,j,writers_paused=False).status_code==400
    assert execute(c,j).status_code==200
    done=wait(c,j);assert done['items'][0]['status']=='done' and ('one','dir/a.txt') not in store.objects
    assert store.objects['two','moved/a.txt']['meta']['Metadata']=={'source':'original'}
    assert [x[0] for x in store.calls]==['copy','delete']
    assert (Path(j['backup']['config']['root'])/'files/dir/a.txt').read_bytes()==b'hello'
    c.post('/api/protections',json={'connection_id':cid,'bucket':'one','kind':'key','value':'root.bin','reason':'keep'})
    j=plan(c,cid,'rename',bucket='one',scan_id=sid,targets=[{'key':'root.bin','target_key':'new.bin'}],destination=str(tmp_path))
    assert j['items'][0]['status']=='protected' and j['backup_id'] is None
    assert execute(c,j).status_code==200 and wait(c,j)['items'][0]['status']=='protected'
    # Protected files can still be copied to an unprotected destination.
    j=plan(c,cid,'copy',scan_id=sid,targets=[{'key':'root.bin','target_key':'copied.bin'}])
    assert execute(c,j).status_code==200 and wait(c,j)['items'][0]['status']=='done'
    c.post('/api/protections',json={'connection_id':cid,'bucket':'two','kind':'prefix','value':'locked/','reason':'keep'})
    j=plan(c,cid,'upload',files=[{'key':'locked/new','size':1}])
    assert j['items'][0]['status']=='protected'


def test_move_partial_keeps_source_when_changed_or_protected_and_corrupt_backup(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch)
    j=plan(c,cid,'move',scan_id=sid,targets=[{'key':'dir/a.txt','target_key':'out'}],destination=str(tmp_path))
    store.after_copy=lambda:store.add('one','dir/a.txt',b'new version')
    assert execute(c,j).status_code==200
    assert wait(c,j)['items'][0]['status']=='copied_source_kept' and store.objects['one','dir/a.txt']['data']==b'new version'
    store.after_copy=None
    j=plan(c,cid,'move',scan_id=sid,targets=[{'key':'root.bin','target_key':'out2'}],destination=str(tmp_path))
    (Path(j['backup']['config']['root'])/'files/root.bin').write_bytes(b'corrupt')
    assert execute(c,j).status_code==200
    assert wait(c,j)['items'][0]['status']=='failed' and ('two','out2') not in store.objects


def test_multipart_copy_conditions_and_new_protection_before_commit(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch)
    import r2manager.file_ops as module
    monkeypatch.setattr(module,'COPY_LIMIT',2)
    j=plan(c,cid,'copy',scan_id=sid,targets=[{'key':'dir/a.txt','target_key':'mp'}])
    assert execute(c,j).status_code==200
    assert wait(c,j)['items'][0]['status']=='done' and store.objects['two','mp']['data']==b'hello' and not store.uploads
    j=plan(c,cid,'copy',scan_id=sid,targets=[{'key':'dir/a.txt','target_key':'protected-mp'}])
    store.on_part=lambda:c.post('/api/protections',json={'connection_id':cid,'bucket':'two','kind':'key','value':'protected-mp','reason':'during copy'})
    assert execute(c,j).status_code==200
    assert wait(c,j)['status']=='completed_with_errors' and ('two','protected-mp') not in store.objects and not store.uploads


def test_validation_scope_cancel_cleanup_and_demo(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch)
    base={'kind':'copy','connection_id':cid,'bucket':'two','scan_id':sid}
    for targets in ([{'key':'absent','target_key':'x'}],[{'key':'root.bin','target_key':'x'},{'key':'dir/a.txt','target_key':'x'}]):
        assert c.post('/api/file-operations',json={**base,'targets':targets}).status_code==400
    assert c.post('/api/file-operations',json={**base,'bucket':'foreign','targets':[{'key':'root.bin','target_key':'x'}]}).status_code==403
    assert c.post('/api/file-operations',json={**base,'bucket':'one','targets':[{'key':'root.bin','target_key':'root.bin'}]}).status_code==400
    assert c.post('/api/file-operations',json={'kind':'rename','connection_id':cid,'bucket':'one','scan_id':sid,'targets':[{'key':'root.bin','target_key':'dir/new'}]}).status_code==400
    assert c.post('/api/file-operations',headers={'x-csrf-token':'bad'},json=base).status_code==403
    j=plan(c,cid,'upload',files=[{'key':'cancel','size':3}]);url=f"/api/file-operations/{j['id']}/uploads/0"
    assert c.post(url,content=b'abc').status_code==200
    assert c.post('/api/file-operations/'+j['id']+'/cancel',json={}).status_code==200
    assert execute(c,j).status_code==409
    assert c.post('/api/file-operations/'+j['id']+'/cleanup',json={}).json()['removed_local']==1
    demo=conn(c);j=plan(c,demo,'folder',bucket='demo-bucket',folder_key='demo/')
    assert execute(c,j).status_code==200 and wait(c,j)['items'][0]['status']=='simulated'


def test_real_botocore_signs_cloudflare_copy_destination_condition(env,monkeypatch):
    m,c=env
    from botocore.awsrequest import AWSResponse
    from r2manager.file_ops import conditional_copy
    requests=[]
    class Raw:
        def stream(self,amt=None,decode_content=False):
            yield b'<CopyObjectResult><ETag>"copied"</ETag><LastModified>2020-01-01T00:00:00Z</LastModified></CopyObjectResult>'
    s3=m.client({'endpoint':'https://example.invalid'},{'access_key':'test','secret_key':'test'},True)
    def send(request):
        requests.append(request)
        return AWSResponse(request.url,200,{'content-type':'application/xml'},Raw())
    monkeypatch.setattr(s3._endpoint.http_session,'send',send)
    result=conditional_copy(s3,'one','two',{'key':'中文/a%2Fb','target_key':'目标.bin','etag':'"source"'},{'IfNoneMatch':'*'})
    assert result=='"copied"'
    headers={k.lower():v for k,v in requests[0].headers.items()}
    assert headers['cf-copy-destination-if-none-match']==b'*'
    assert b'cf-copy-destination-if-none-match' in headers['authorization']
    assert b'%252F' in headers['x-amz-copy-source']


def test_move_new_protection_and_uncertain_delete_never_repeat(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch)
    j=plan(c,cid,'move',scan_id=sid,targets=[{'key':'dir/a.txt','target_key':'protected-after-copy'}],destination=str(tmp_path))
    copied=[False];original_head=store.head_object
    store.after_copy=lambda:copied.__setitem__(0,True)
    def head(**kw):
        if copied[0]:
            copied[0]=False
            c.post('/api/protections',json={'connection_id':cid,'bucket':'one','kind':'key','value':'dir/a.txt','reason':'new protection'})
        return original_head(**kw)
    store.head_object=head
    assert execute(c,j).status_code==200
    done=wait(c,j);assert done['items'][0]['status']=='copied_source_kept' and ('one','dir/a.txt') in store.objects
    store.after_copy=None;store.delete_timeout=True
    j=plan(c,cid,'rename',bucket='one',scan_id=sid,targets=[{'key':'root.bin','target_key':'renamed.bin'}],destination=str(tmp_path))
    assert execute(c,j).status_code==200
    done=wait(c,j);assert done['items'][0]['status']=='uncertain' and ('one','renamed.bin') in store.objects
    assert execute(c,j).status_code==409 and len([x for x in store.calls if x==('delete','root.bin')])==1
    assert 'do-not-expose' not in json.dumps(done)


def test_restart_interrupts_writes_and_cleanup_aborts_owned_multipart(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch)
    j=plan(c,cid,'copy',scan_id=sid,targets=[{'key':'root.bin','target_key':'interrupted'}])
    uid=store.create_multipart_upload(Bucket='two',Key='interrupted')['UploadId']
    with m.db() as db:
        db.execute("UPDATE file_operations SET status='running' WHERE id=?",(j['id'],))
        db.execute("UPDATE file_operation_items SET status='writing',upload_id=? WHERE job_id=?",(uid,j['id']))
    from fastapi import FastAPI
    from r2manager.file_ops import install
    install(FastAPI(),m.db,m.connection,m.now,m.DATA,m.BACKUPS,m.RESTORES,m.DELETIONS)
    r=c.get('/api/file-operations/'+j['id']).json()
    assert r['status']=='interrupted' and r['items'][0]['status']=='uncertain'
    assert execute(c,j).status_code==409 and ('two','interrupted') not in store.objects
    r=c.post('/api/file-operations/'+j['id']+'/cleanup',json={})
    assert r.status_code==200 and r.json()['unfinished_multipart']==0 and not store.uploads
    assert ('one','root.bin') in store.objects


def test_upload_integrity_target_permission_and_empty_folder_rejection(env,tmp_path,monkeypatch):
    m,c=env;store,cid,sid=setup(m,c,monkeypatch)
    assert c.post('/api/file-operations',json={'kind':'folder','connection_id':cid,'bucket':'two','folder_key':''}).status_code==400
    store.denied=True
    assert c.post('/api/file-operations',json={'kind':'upload','connection_id':cid,'bucket':'two','files':[{'key':'a','size':1}]}).status_code==400
    store.denied=False
    j=plan(c,cid,'upload',files=[{'key':'file','size':3}]);url=f"/api/file-operations/{j['id']}/uploads/0"
    assert c.post(url,content=b'a').status_code==400
    assert c.post(url,content=b'abc').status_code==200
    (m.DATA/'uploads'/f"{j['id']}-0.bin").write_bytes(b'xyz')
    assert execute(c,j).status_code==200
    assert wait(c,j)['items'][0]['status']=='failed' and not store.calls
