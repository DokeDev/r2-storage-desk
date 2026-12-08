import gzip
import io
import json
import time
from datetime import datetime,timezone,timedelta
from fastapi import FastAPI
from fastapi.testclient import TestClient
from cryptography.fernet import Fernet
from test_manager import env,conn,start,wait
from test_access import source
import r2manager.access_sync as sync_module


def wait_sync(c,sid):
    for _ in range(600):
        r=c.get('/api/access/sources/'+sid+'/sync').json()
        if not r.get('worker_active'):return r
        time.sleep(.01)
    raise AssertionError('sync timeout')


def test_r2_api_pagination_dedupe_no_token_exposure_and_no_false_zero(env,monkeypatch):
    m,c=env;cid=conn(c);s=source(c,cid,source_type='r2');stamp=int((datetime.now(timezone.utc)-timedelta(minutes=20)).timestamp()*1000)
    def event(i):return {'dataset':'r2','$metadata':{'id':'r2-'+str(i),'service':'demo-bucket'},'timestamp':stamp,'source':{'bucket':'demo-bucket','resource':{'key':'media/empty.txt'},'action':'GetObject','interface':'Public','response':{'status':200,'bytes':12,'errorCode':None}}}
    calls=[]
    def query(account,token,payload):
        assert account=='a'*32 and token=='private-log-token';assert payload['parameters']['datasets']==['r2'];calls.append(payload)
        return {'events':{'events':[event(1),event(2)] if not payload.get('offset') else [event(3)],'count':3}}
    monkeypatch.setattr(sync_module,'cloudflare_query',query)
    path='/api/access/sources/'+s['id']
    r=c.put(path+'/sync',json={'mode':'r2_api','account_id':'a'*32,'api_token':'private-log-token','enabled':False});assert r.status_code==200,r.text
    assert 'private-log-token' not in r.text and not r.json()['persistent_token']
    assert c.post(path+'/sync-now',json={}).status_code==200
    assert wait_sync(c,s['id'])['status']=='idle' and len(calls)==2
    with m.db() as d:
        assert d.execute('SELECT count(*) FROM access_events WHERE source_id=?',(s['id'],)).fetchone()[0]==3
        assert 'private-log-token' not in str([tuple(r) for r in d.execute('SELECT * FROM access_sync')])
    c.post(path+'/sync-now',json={});assert wait_sync(c,s['id'])['status']=='idle'
    with m.db() as d:assert d.execute('SELECT count(*) FROM access_events WHERE source_id=?',(s['id'],)).fetchone()[0]==3
    jid=start(c,cid);wait(c,jid);end=datetime.now(timezone.utc)-timedelta(minutes=11)
    result=c.get('/api/access/analysis',params={'scan_id':jid,'source_id':s['id'],'start':(end-timedelta(hours=1)).isoformat(),'end':end.isoformat(),'reads_max':0}).json()
    assert result['total']==0 and not result['coverage']['sufficient']


def test_automatic_log_bucket_reads_gzip_once_and_keeps_source_scope(env,monkeypatch):
    m,c=env;cid=conn(c);s=source(c,cid)
    stamp=(datetime.now(timezone.utc)-timedelta(minutes=20)).isoformat()
    record={'key':'media/empty.txt','timestamp':stamp,'method':'GET','status':200,'bytes':100,'event_id':'cdn-1'}
    content=gzip.compress((json.dumps(record)+'\n').encode())
    class Logs:
        reads=0
        def list_objects_v2(self,**kw):return {'Contents':[{'Key':'logs/data.json.gz','ETag':'v1','Size':len(content)}]}
        def get_object(self,**kw):assert kw['IfMatch']=='v1';self.reads+=1;return {'Body':io.BytesIO(content)}
    logs=Logs();monkeypatch.setattr(m,'client',lambda *a:logs)
    r=c.post('/api/connections',json={'name':'logs','account_id':'a'*32,'access_key':'key','secret_key':'secret','buckets':['log-bucket']});assert r.status_code==200
    log_cid=r.json()['id'];path='/api/access/sources/'+s['id']
    assert c.put(path+'/sync',json={'mode':'log_bucket','log_connection_id':log_cid,'log_bucket':'log-bucket','log_prefix':'logs/','confirm_complete_delivery':True}).status_code==200
    c.post(path+'/sync-now',json={});assert wait_sync(c,s['id'])['status']=='idle'
    c.post(path+'/sync-now',json={});assert wait_sync(c,s['id'])['status']=='idle' and logs.reads==1
    with m.db() as d:assert d.execute('SELECT count(*) FROM access_events WHERE source_id=?',(s['id'],)).fetchone()[0]==1
    jid=start(c,cid);wait(c,jid);end=datetime.now(timezone.utc)-timedelta(minutes=11)
    r=c.get('/api/access/analysis',params={'scan_id':jid,'source_id':s['id'],'start':(end-timedelta(hours=1)).isoformat(),'end':end.isoformat()}).json()
    assert r['coverage']['sufficient'] and r['summary']['active']==1


def test_sync_failure_never_creates_complete_coverage(env,monkeypatch):
    m,c=env;cid=conn(c);s=source(c,cid,source_type='r2');path='/api/access/sources/'+s['id']
    def failed(*a):raise RuntimeError('do-not-expose-token-or-private-response')
    monkeypatch.setattr(sync_module,'cloudflare_query',failed)
    c.put(path+'/sync',json={'mode':'r2_api','account_id':'a'*32,'api_token':'private-token'})
    c.post(path+'/sync-now',json={});r=wait_sync(c,s['id'])
    assert r['status']=='failed' and 'private-token' not in json.dumps(r) and 'private-response' not in json.dumps(r)
    with m.db() as d:assert d.execute('SELECT count(*) FROM access_imports WHERE source_id=?',(s['id'],)).fetchone()[0]==0


def test_sync_config_permissions_and_encrypted_token(env):
    m,c=env;cid=conn(c);cdn=source(c,cid);r2=source(c,cid,source_type='r2')
    assert c.put('/api/access/sources/'+cdn['id']+'/sync',json={'mode':'r2_api','account_id':'a'*32,'api_token':'token'}).status_code==400
    assert c.put('/api/access/sources/'+r2['id']+'/sync',json={'mode':'r2_api','account_id':'a'*32}).status_code==400
    assert c.put('/api/access/sources/'+r2['id']+'/sync',json={'mode':'r2_api','account_id':'a'*32,'api_token':'token'},headers={'x-csrf-token':'bad'}).status_code==403
    isolated=FastAPI();cipher=Fernet(Fernet.generate_key());sync_module.install(isolated,m.db,m.connection,m.now,m.ACCESS,cipher);client=TestClient(isolated)
    response=client.put('/api/access/sources/'+r2['id']+'/sync',json={'mode':'r2_api','account_id':'a'*32,'api_token':'encrypted-token-only'})
    assert response.status_code==200 and response.json()['persistent_token'] and 'encrypted-token-only' not in response.text
    with m.db() as d:secret=d.execute('SELECT secret FROM access_sync WHERE source_id=?',(r2['id'],)).fetchone()[0]
    assert cipher.decrypt(secret.encode()).decode()=='encrypted-token-only'
