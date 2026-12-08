import importlib, json, threading, time
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient

@pytest.fixture
def env(tmp_path,monkeypatch):
    monkeypatch.setenv('R2_DATA_DIR',str(tmp_path))
    monkeypatch.delenv('R2_MASTER_KEY',raising=False)
    monkeypatch.delenv('R2_SOURCE_CONFIG',raising=False)
    import r2manager.app as module
    m=importlib.reload(module)
    client=TestClient(m.app)
    client.headers['x-csrf-token']=client.get('/api/session').json()['csrf_token']
    yield m,client
    deadline=time.time()+5
    while (m.WORKERS or m.BACKUPS['workers'] or m.RESTORES['workers'] or m.ACCESS_SYNC['workers'] or m.DELETIONS['workers'] or m.FILE_OPS['workers']) and time.time()<deadline: time.sleep(.01)

def conn(c):
    r=c.post('/api/connections',json={'name':'Demo','demo':True})
    assert r.status_code==200,r.text
    return r.json()['id']

def start(c,cid,**kw):
    r=c.post('/api/scans',json={'connection_id':cid,'bucket':'demo-bucket','prefixes':[''],**kw})
    assert r.status_code==200,r.text
    return r.json()['id']

def wait(c,jid):
    for _ in range(500):
        j=c.get('/api/scans/'+jid).json()
        if j['status'] not in ['running']: return j
        time.sleep(.01)
    pytest.fail('scan timed out')

def test_multi_page_unknown_and_exports(env):
    m,c=env;cid=conn(c);jid=start(c,cid)
    j=wait(c,jid)
    assert j['status']=='completed' and j['scanned']==1259 and j['matched']==1258
    rows=c.get(f'/api/scans/{jid}/objects?page_size=200').json()
    assert len(rows['items'])==200 and rows['total']==1258
    assert all(o['successful_reads'] is None and o['traffic_bytes'] is None for o in rows['items'])
    exported=c.get(f'/api/scans/{jid}/export?format=json').json()
    assert len(exported)==1258
    assert c.get(f'/api/scans/{jid}/export?format=csv').text.startswith('\ufeffkey,')
    assert len(c.get(f'/api/scans/{jid}/export?format=json&q=empty.txt').json())==1
    assert wait(c,start(c,cid,access_zero_days=90))['matched']==0

def test_prefix_boundary_types_and_zero(env):
    m,c=env;cid=conn(c)
    assert m.normalized(['media/','media/nested/','media/'])==['media/']
    assert m.normalized(['media/','media/nested/'],False)==['media/','media/nested/']
    assert wait(c,start(c,cid,prefixes=['media-backup/']))['matched']==0
    j=wait(c,start(c,cid,prefixes=['media/','media/nested/'],zero_only=True))
    assert j['matched']==1
    j=wait(c,start(c,cid,prefixes=['media/'],recursive=False))
    assert j['matched']==503
    jid=start(c,cid,extensions=['TAR.GZ']);j=wait(c,jid)
    assert j['matched']>0
    assert all(o['extension']=='tar.gz' for o in c.get(f'/api/scans/{jid}/objects').json()['items'])

def test_pause_resume_exact_checkpoint(env,monkeypatch):
    m,c=env;cid=conn(c);original=m.page;entered=threading.Event();release=threading.Event();calls=[]
    def page(*args,**kwargs):
        calls.append(1)
        if len(calls)==2:
            entered.set();release.wait(4)
        return original(*args,**kwargs)
    monkeypatch.setattr(m,'page',page)
    jid=start(c,cid);assert entered.wait(3)
    assert c.post(f'/api/scans/{jid}/pause',json={}).status_code==200
    assert c.get(f'/api/scans/{jid}').json()['scanned']==200
    # Resume while the previous request is still in flight must not strand the task.
    assert c.post(f'/api/scans/{jid}/resume',json={}).status_code==200
    release.set();j=wait(c,jid)
    assert j['status']=='completed' and j['scanned']==1259 and j['matched']==1258
    assert c.post(f'/api/scans/{jid}/resume',json={}).status_code==409

def test_cancel_and_resume_after_failure(env,monkeypatch):
    m,c=env;cid=conn(c);original=m.page
    def broken(*a,**kw):raise RuntimeError('secret-not-for-client')
    monkeypatch.setattr(m,'page',broken)
    jid=start(c,cid);j=wait(c,jid)
    assert j['status']=='failed' and 'secret-not-for-client' not in json.dumps(j)
    monkeypatch.setattr(m,'page',original)
    assert c.post(f'/api/scans/{jid}/resume',json={}).status_code==200
    assert wait(c,jid)['matched']==1258

def test_security_and_safe_preview(env):
    m,c=env
    assert c.post('/api/connections',headers={'x-csrf-token':'wrong'},json={'name':'a','demo':True}).status_code==403
    assert c.get('/api/session',headers={'host':'evil.test'}).status_code==403
    assert 'secret-value' not in c.post('/api/connections',json={'secret_key':'secret-value'}).text
    cid=conn(c);jid=start(c,cid);wait(c,jid)
    key='media/empty.txt'
    response=c.get(f'/api/scans/{jid}/preview',params={'key':key})
    assert response.status_code==200 and response.headers['content-type'].startswith('text/plain')
    assert c.get(f'/api/scans/{jid}/preview',params={'key':'not-in-scan'}).status_code==404
    assert c.get(f'/api/scans/{jid}/objects?sort=invalid').status_code==400
    assert c.get(f'/api/scans/{jid}/objects?page_size=10000').status_code==400

def test_scoped_credentials_and_endpoints(env,monkeypatch):
    m,c=env
    for region in ['default','eu','us','fedramp']:
        d=m.config_connection(m.Connection(name='test',account_id='a'*32,access_key='key',secret_key='secret',jurisdiction=region))
        assert d['endpoint'].endswith(('.'+region if region!='default' else '')+'.r2.cloudflarestorage.com')
    with pytest.raises(m.HTTPException):m.bucket_check({'buckets':['one']},'two')
    with pytest.raises(m.HTTPException):m.config_connection(m.Connection(name='test',account_id='http://localhost'))
    class Fake:
        def list_objects_v2(self,**kwargs): return {}
        def list_buckets(self): raise RuntimeError('not allowed')
    monkeypatch.setattr(m,'client',lambda *args:Fake())
    payload={'name':'scoped','account_id':'a'*32,'access_key':'private-access','secret_key':'private-secret','buckets':['one']}
    r=c.post('/api/connections',json=payload)
    assert r.status_code==200
    cid=r.json()['id']
    assert c.get(f'/api/connections/{cid}/buckets').json()==['one']
    assert c.post('/api/scans',json={'connection_id':cid,'bucket':'two','prefixes':['']}).status_code==403
    assert 'private-secret' not in c.get('/api/connections').text
    assert b'private-secret' not in (m.DATA/'manager.sqlite3').read_bytes()
    m.MEMORY.clear()
    with pytest.raises(m.HTTPException) as e:m.connection(cid)
    assert e.value.status_code==409

def test_first_seen_is_distinct_and_json_key_identity(env,monkeypatch):
    m,c=env;cid=conn(c);when=datetime(2020,1,1,tzinfo=timezone.utc)
    keys=['a%2Fb.txt','a/b.txt','a//b.txt','A/b.txt','a/../b.txt','=formula.txt']
    def page(*args,**kw):return [{'Key':k,'Size':1,'LastModified':when,'ETag':'same'} for k in keys],None
    monkeypatch.setattr(m,'page',page)
    jid=start(c,cid);assert wait(c,jid)['matched']==len(keys)
    rows=c.get(f'/api/scans/{jid}/export?format=json').json()
    assert {o['key'] for o in rows}==set(keys)
    assert all(o['modified']!=o['first_seen'] for o in rows)
    assert "'=formula.txt" in c.get(f'/api/scans/{jid}/export?format=csv').text

def test_encrypted_credentials_and_plaintext_preview(env,monkeypatch):
    m,c=env
    from cryptography.fernet import Fernet
    m.CIPHER=Fernet(Fernet.generate_key())
    class Body:
        closed=False
        def read(self,n):assert n==65536;return b'<script>alert(1)</script>'
        def close(self):self.closed=True
    class Fake:
        def list_objects_v2(self,**kw):return {'Contents':[{'Key':'evil.html','Size':25,'LastModified':datetime.now(timezone.utc),'ETag':'v1'}]}
        def get_object(self,**kw):
            assert kw['Range']=='bytes=0-65535'
            self.body=Body();return {'Body':self.body}
    f=Fake();monkeypatch.setattr(m,'client',lambda *a:f)
    payload={'name':'encrypted','account_id':'a'*32,'access_key':'access-only','secret_key':'should-be-encrypted','buckets':['one']}
    cid=c.post('/api/connections',json=payload).json()['id'];m.MEMORY.clear()
    assert m.connection(cid)[1] is f
    with m.db() as d:
        row=d.execute('SELECT credential FROM connections WHERE id=?',(cid,)).fetchone()[0]
        assert 'should-be-encrypted' not in row
        assert json.loads(m.CIPHER.decrypt(row.encode()))['secret_key']=='should-be-encrypted'
    jid=start(c,cid,bucket='one');assert wait(c,jid)['matched']==1
    r=c.get(f'/api/scans/{jid}/preview?key=evil.html')
    assert r.text=='<script>alert(1)</script>' and r.headers['content-type'].startswith('text/plain')
    assert f.body.closed

def test_cancel_discards_inflight_page(env,monkeypatch):
    m,c=env;cid=conn(c);entered=threading.Event();release=threading.Event();original=m.page
    def delayed(*a,**kw):entered.set();release.wait(3);return original(*a,**kw)
    monkeypatch.setattr(m,'page',delayed);jid=start(c,cid);assert entered.wait(2)
    assert c.post(f'/api/scans/{jid}/cancel',json={}).json()['status']=='cancelled'
    release.set()
    for _ in range(100):
        if jid not in m.WORKERS:break
        time.sleep(.01)
    j=c.get(f'/api/scans/{jid}').json()
    assert j['status']=='cancelled' and j['scanned']==0 and j['matched']==0
    assert c.post(f'/api/scans/{jid}/resume',json={}).status_code==409

def test_local_source_reuse_without_copying_secrets(env,tmp_path,monkeypatch):
    m,c=env
    cfg={'endpoint':'https://'+'a'*32+'.eu.r2.cloudflarestorage.com','access_key_id':'local-access','secret_access_key':'original-file-only','bucket':'source-bucket'}
    source=tmp_path/'source.json';source.write_text(json.dumps(cfg))
    monkeypatch.setenv('R2_SOURCE_CONFIG',str(source));m.load_local_source()
    rows=c.get('/api/connections').json();assert len(rows)==1
    cid=rows[0]['id'];assert rows[0]['buckets']==['source-bucket'] and rows[0]['jurisdiction']=='eu'
    assert 'original-file-only' not in json.dumps(rows)
    with m.db() as d: assert d.execute('SELECT credential FROM connections WHERE id=?',(cid,)).fetchone()[0] is None
    assert m.MEMORY[cid]['secret_key']=='original-file-only'
    m.MEMORY.clear();m.load_local_source();assert m.MEMORY[cid]['secret_key']=='original-file-only'
    assert source.read_text()==json.dumps(cfg)

def test_image_only_scan_matches_exact_suffixes(env,monkeypatch):
    m,c=env;cid=conn(c)
    images=['photo.'+ext for ext in ['JPG','jpeg','png','webp','gif','avif','svg','heic']]
    others=['movie.mp4','photo.jpg.txt','data.json','no-extension','photo.bmp','photo.tiff']
    def page(*a,**kw):
        return [{'Key':key,'Size':1,'LastModified':datetime.now(timezone.utc),'ETag':key} for key in images+others],None
    monkeypatch.setattr(m,'page',page)
    jid=start(c,cid,file_types=['image'])
    assert wait(c,jid)['matched']==len(images)
    rows=c.get(f'/api/scans/{jid}/export?format=json').json()
    assert {o['key'] for o in rows}==set(images)
    assert all(o['type']=='image' for o in rows)

def test_folder_browse_selection_and_export_share_scope(env):
    m,c=env;cid=conn(c);jid=start(c,cid);wait(c,jid)
    assert c.get(f'/api/scans/{jid}/folders').json()['prefixes']==['docs/','media/']
    assert c.get(f'/api/scans/{jid}/folders?prefix=media/').json()['prefixes']==['media/nested/']
    scope={'prefix':'media/','recursive':'false','q':'sample-'}
    rows=c.get(f'/api/scans/{jid}/objects',params={**scope,'page_size':200}).json()
    all_selected=c.get(f'/api/scans/{jid}/selection',params=scope).json()
    report=c.get(f'/api/scans/{jid}/export',params={**scope,'format':'json'}).json()
    assert rows['total']==all_selected['total']==len(report)==502
    assert all(o['key'].startswith('media/') and '/' not in o['key'][6:] for o in report)
    assert {o['key'] for o in report}=={o['key'] for o in all_selected['items']}
    assert all_selected['bytes']==sum(o['size'] for o in report)
    assert c.get(f'/api/scans/{jid}/objects?prefix=media-backup/').json()['total']==0


def test_batch_download_is_frozen_scoped_and_safe(env,monkeypatch,tmp_path):
    import io,zipfile
    m,c=env
    cfg={'name':'test','account_id':'a'*32,'access_key':'key','secret_key':'secret','buckets':['one']}
    content=b'content'
    class Fake:
        def __init__(self):self.reads=[];self.bodies=[]
        def list_objects_v2(self,**kw):return {'Contents':[{'Key':key,'Size':len(content),'LastModified':datetime.now(timezone.utc),'ETag':'v1'} for key in ['../../bad.txt','a/same.txt','b/same.txt']]}
        def get_object(self,**kw):
            assert kw['IfMatch']=='v1' and kw['Bucket']=='one'
            self.reads.append(kw['Key']);b=io.BytesIO(content);self.bodies.append(b);return {'Body':b}
    fake=Fake();monkeypatch.setattr(m,'client',lambda *a:fake)
    cid=c.post('/api/connections',json=cfg).json()['id'];jid=start(c,cid,bucket='one');wait(c,jid)
    assert c.post('/api/batch-downloads',json={'scan_id':jid,'keys':['unknown']}).status_code==403
    assert not fake.reads
    keys=['../../bad.txt','a/same.txt','b/same.txt']
    r=c.post('/api/batch-downloads',json={'scan_id':jid,'keys':keys+keys[:1]})
    assert r.status_code==200,r.text
    archive=zipfile.ZipFile(io.BytesIO(r.content));manifest=json.loads(archive.read('manifest.json'))
    assert len(manifest)==3 and {o['key'] for o in manifest}==set(keys)
    assert len(set(o['entry'] for o in manifest))==3
    assert all('/' not in o['entry'] and '\\' not in o['entry'] for o in manifest)
    assert all(archive.read(o['entry'])==content for o in manifest)
    assert all(b.closed for b in fake.bodies)
    assert fake.reads==keys
    # An object growing after the scan must abort the entire download.
    content=b'content-expanded'
    failed=c.post('/api/batch-downloads',json={'scan_id':jid,'keys':keys[:1]})
    assert failed.status_code==400 and 'application/zip' not in failed.headers.get('content-type','')
    assert all(b.closed for b in fake.bodies)


def test_batch_download_size_limit_and_changed_object(env,monkeypatch):
    import io
    m,c=env;cid=conn(c);jid=start(c,cid);wait(c,jid)
    assert c.post('/api/batch-downloads',json={'scan_id':jid,'keys':['docs/sample-1256.mp4']}).status_code==400
    with m.db() as d:
        row=d.execute('SELECT key,payload FROM results WHERE job_id=? LIMIT 1',(jid,)).fetchone()
        o=json.loads(row['payload']);o['size']=300*1024*1024
        d.execute('UPDATE results SET payload=? WHERE job_id=? AND key=?',(json.dumps(o),jid,row['key']))
    assert c.post('/api/batch-downloads',json={'scan_id':jid,'keys':[row['key']]}).status_code==400
    assert c.post('/api/batch-downloads',json={'scan_id':jid,'keys':['x']*101}).status_code==422
