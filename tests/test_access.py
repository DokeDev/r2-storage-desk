import gzip
import json
from datetime import datetime,timezone
from test_manager import env,conn,start,wait
from fastapi import HTTPException
from r2manager.access import normalized_record,instant

START='2026-12-01T00:00:00+00:00';END='2026-12-08T00:00:00+00:00'


def source(c,cid,**extra):
    payload={'connection_id':cid,'bucket':'demo-bucket','name':'generic log','source_type':'cdn','covers_all_routes':True,**extra}
    r=c.post('/api/access/sources',json=payload);assert r.status_code==200,r.text
    return r.json()


def ingest(c,sid,records,start=START,end=END,**extra):
    raw=''.join(json.dumps(row)+'\n' for row in records).encode()
    return c.post('/api/access/sources/'+sid+'/imports',params={'start':start,'end':end,'complete':True,**extra},content=raw)


def analyze(c,jid,sid='',**extra):
    r=c.get('/api/access/analysis',params={'scan_id':jid,'source_id':sid,'start':START,'end':END,**extra});assert r.status_code==200,r.text
    return r.json()


def sample(key='media/empty.txt',**extra):return {'key':key,'timestamp':'2026-12-03T03:00:00Z','method':'GET','status':200,'bytes':123,'event_id':'id-1',**extra}


def test_unknown_coverage_and_complete_zero_access(env):
    m,c=env;cid=conn(c);jid=start(c,cid);wait(c,jid)
    assert analyze(c,jid)['summary']['unknown']==1258
    assert analyze(c,jid,reads_max=0)['total']==0
    s=source(c,cid)
    assert ingest(c,s['id'],[],start='2026-12-07T00:00:00Z').status_code==200
    assert analyze(c,jid,s['id'],status='no_access_observed')['total']==0
    # A second contiguous declared range covers the requested window.
    assert ingest(c,s['id'],[sample()],end='2026-12-07T00:00:00Z').status_code==200
    r=analyze(c,jid,s['id']);assert r['coverage']['sufficient'] and r['summary']['active']==1 and r['summary']['no_access_observed']==1257
    assert analyze(c,jid,s['id'],status='no_access_observed')['total']==1257
    assert analyze(c,jid,s['id'],reads_max=0)['total']==1257


def test_head_304_missing_bytes_internal_and_errors(env):
    m,c=env;cid=conn(c);jid=start(c,cid);wait(c,jid);s=source(c,cid)
    key='media/empty.txt'
    records=[sample(event_id='get304',status=304,bytes=None),sample(event_id='head',method='HEAD',bytes=0),sample(event_id='internal',internal=True,bytes=500),sample('docs/nested/sample-0000.jpg',event_id='failed-request',status=403)]
    assert ingest(c,s['id'],records).status_code==200
    r=analyze(c,jid,s['id'],q=key)['items'][0]
    assert r['access_status']=='active' and r['successful_reads']==1 and r['head_count']==1 and r['not_modified_count']==1
    assert r['traffic_bytes'] is None and r['observed_requests']==2
    failed=analyze(c,jid,s['id'],q='docs/nested/sample-0000.jpg')['items'][0]
    assert failed['access_status']=='active' and failed['observed_errors']==1
    assert analyze(c,jid,s['id'],q=key,bytes_max=1)['total']==0


def test_idempotent_overlap_conflicting_ids_and_sampling(env):
    m,c=env;cid=conn(c);jid=start(c,cid);wait(c,jid);s=source(c,cid)
    rows=[sample()]
    a=ingest(c,s['id'],rows).json();assert a['inserted']==1
    assert ingest(c,s['id'],rows).json()['already_imported']
    assert ingest(c,s['id'],rows,end='2026-12-07T00:00:00Z').status_code==409
    overlap=ingest(c,s['id'],rows+[sample(event_id='id-2')]).json();assert overlap['inserted']==1 and overlap['duplicates']==1
    assert analyze(c,jid,s['id'],q='media/empty.txt')['items'][0]['successful_reads']==2
    bad=ingest(c,s['id'],[sample(event_id='id-3'),sample(bytes=999)])
    assert bad.status_code==400
    assert analyze(c,jid,s['id'],q='media/empty.txt')['items'][0]['successful_reads']==2
    sampled=source(c,cid,name='sampled')
    assert ingest(c,sampled['id'],[sample(SampleInterval=10)]).status_code==200
    assert not analyze(c,jid,sampled['id'])['coverage']['sufficient']
    noid=source(c,cid,name='no ids')
    r=sample();r.pop('event_id');assert ingest(c,noid['id'],[r]).json()['missing_ids']==1
    assert analyze(c,jid,noid['id'],reads_max=0)['total']==0


def test_r2_raw_fields_public_sdk_and_zero_bytes_are_unknown(env):
    m,c=env;cid=conn(c);jid=start(c,cid);wait(c,jid);s=source(c,cid,source_type='r2')
    public={'$metadata':{'timestamp':1796266800000,'id':'public-1'},'bucket':'demo-bucket','resource':{'key':'media/empty.txt'},'interface':'Public','action':'GetObject','response':{'bytes':0,'status':304,'errorCode':'NotModified'}}
    sdk={**public,'$metadata':{'timestamp':1796266800000,'id':'sdk-1'},'interface':'S3'}
    assert ingest(c,s['id'],[public,sdk]).status_code==200
    r=analyze(c,jid,s['id'],q='media/empty.txt')['items'][0]
    assert r['observed_reads']==1 and r['traffic_bytes'] is None and r['successful_reads'] is None
    assert r['access_status']=='active' and not r['coverage_sufficient']
    assert analyze(c,jid,s['id'],reads_max=0)['total']==0
    assert analyze(c,jid,s['id'],q='media/empty.txt',external_only=False)['items'][0]['observed_reads']==2


def test_url_mapping_preserves_exact_identity_and_drops_signatures(env):
    m,c=env;cid=conn(c)
    cfg=source(c,cid,hosts=['any.user-domain.test'],url_path_prefix='/assets/',object_key_prefix='media/')
    raw={'ClientRequestURI':'https://any.user-domain.test/assets/a%252Fb%20x.jpg?secret=must-not-store','ClientRequestHost':'any.user-domain.test','EdgeStartTimestamp':1796266800000000000,'ClientRequestMethod':'GET','EdgeResponseStatus':200,'EdgeResponseBytes':1,'RayID':'ray-1','ClientIP':'private-ip'}
    o,*_=normalized_record(raw,cfg)
    assert o['key']=='media/a%2Fb x.jpg'
    assert ingest(c,cfg['id'],[raw]).status_code==200
    with m.db() as d:
        events=[dict(r) for r in d.execute('SELECT * FROM access_events')]
    assert 'must-not-store' not in json.dumps(events) and 'private-ip' not in json.dumps(events)
    exact=normalized_record(sample(key='a%2Fb//Case.jpg'),cfg)[0]
    assert exact['key']=='a%2Fb//Case.jpg'
    double=normalized_record({**raw,'ClientRequestURI':'/assets//double.jpg'},cfg)[0]
    assert double['key']=='media//double.jpg'


def test_mapping_gaps_protection_boundaries_export_and_expiry(env):
    m,c=env;cid=conn(c);jid=start(c,cid);wait(c,jid);s=source(c,cid,hosts=['one.test'])
    bad={**sample(),'key':None,'url':'unmapped-relative-path'}
    assert ingest(c,s['id'],[bad]).json()['unmapped']==1
    assert analyze(c,jid,s['id'],reads_max=0)['total']==0
    p=c.post('/api/protections',json={'connection_id':cid,'bucket':'demo-bucket','kind':'prefix','value':'media/nested','reason':'keep project files'})
    assert p.status_code==200
    r=analyze(c,jid,s['id'],status='protected');assert r['total']>0 and all(o['key'].startswith('media/nested/') for o in r['items'])
    r=c.get(f'/api/scans/{jid}/objects',params={'q':'media/nested/sample-0005.jpg'}).json()['items'][0]
    assert r['protected'] and r['protection_reasons']==['keep project files']
    exported=c.get('/api/access/export',params={'scan_id':jid,'source_id':s['id'],'start':START,'end':END,'status':'protected'})
    assert len(exported.text.splitlines())>0
    assert c.post('/api/protections',json={'connection_id':cid,'bucket':'demo-bucket','kind':'prefix','value':'','reason':'all'}).status_code==400
    assert c.post('/api/protections',json={'connection_id':cid,'bucket':'demo-bucket','kind':'key','value':'x','reason':'past','expires_at':'2000-01-01T00:00:00Z'}).status_code==400
    assert c.delete('/api/protections/'+p.json()['id']).status_code==200
    assert not analyze(c,jid,s['id'],q='media/nested/sample-0005.jpg')['items'][0]['protected']


def test_csv_gzip_import_permissions_and_atomic_bad_file(env):
    m,c=env;cid=conn(c);s=source(c,cid)
    csv='timestamp,key,method,status,bytes,event_id\n2026-12-03T00:00:00Z,media/empty.txt,GET,200,12,csv-1\n'
    response=c.post('/api/access/sources/'+s['id']+'/imports',params={'start':START,'end':END,'complete':True,'compressed':True,'format':'csv'},content=gzip.compress(csv.encode()))
    assert response.status_code==200,response.text
    assert c.post('/api/access/sources/'+s['id']+'/imports',params={'start':START,'end':END},content=b'{bad-json-secret}').status_code==400
    assert c.post('/api/access/sources',json={'connection_id':cid,'bucket':'demo-bucket','name':'a','source_type':'cdn'},headers={'x-csrf-token':'wrong'}).status_code==403
    other=conn(c);jid=start(c,other);wait(c,jid)
    assert c.get('/api/access/analysis',params={'scan_id':jid,'source_id':s['id'],'start':START,'end':END}).status_code==400


def test_last_observed_age_sort_and_scope_are_not_last_modified(env):
    m,c=env;cid=conn(c);jid=start(c,cid);wait(c,jid);s=source(c,cid)
    # Access before the selected window remains available as the last observation.
    assert ingest(c,s['id'],[sample(timestamp='2026-11-01T00:00:00Z')],start='2026-11-01T00:00:00Z',end='2026-11-02T00:00:00Z').status_code==200
    assert ingest(c,s['id'],[],start='2026-11-02T00:00:00Z',end=END).status_code==200
    r=analyze(c,jid,s['id'],last_before_days=30)
    assert r['total']==0 # Seven-day window cannot judge a 30-day inactivity condition.
    r=c.get('/api/access/analysis',params={'scan_id':jid,'source_id':s['id'],'start':'2026-11-01T00:00:00Z','end':END,'last_before_days':30,'sort':'last_access'}).json()
    assert r['total']==1 and r['items'][0]['key']=='media/empty.txt'
    assert r['items'][0]['last_observed_access'].startswith('2026-11-01')
    scoped=source(c,cid,prefix='media/')
    assert ingest(c,scoped['id'],[sample('docs/not-in-scope.txt')]).json()['unmapped']==0
    r=analyze(c,jid,scoped['id'],status='no_access_observed')
    assert r['total']>0 and all(o['key'].startswith('media/') for o in r['items'])
