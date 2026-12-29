import json
import sqlite3
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from dashboard.api.src.main import create_app
from dashboard.api.src.services.auth import hash_password
from dashboard.api.src.services.store import Store, Conflict
from dashboard.api.src.services.jobs import Worker
from dashboard.api.src.services.data import DataService, parse_query

PASSWORD='correct-test-password-42'
HASH=hash_password(PASSWORD)

@pytest.fixture
def app(tmp_path,monkeypatch):
    monkeypatch.setenv('CLOUDSHIELD_SECURE_COOKIES','false')
    app=create_app(tmp_path/'state.db',mode='demo',worker_enabled=False)
    with app.state.store.connect() as db:
        for name,tenant,role in [('admin','one','admin'),('analyst','one','analyst'),('viewer','one','viewer'),('other','two','admin')]:
            db.execute('INSERT INTO users VALUES (?,?,?,?,1)',(name,tenant,role,HASH))
    return app

@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


def signin(c,name='admin'):
    r=c.post('/api/auth/login',json={'username':name,'password':PASSWORD})
    assert r.status_code==200,r.text
    c.headers['X-CSRF-Token']=r.json()['csrf']
    return r.json()


def environment(c):
    r=c.post('/api/environments',json={'name':'Test AWS','account_id':'123456789012','region':'us-east-1'})
    assert r.status_code==201,r.text
    return r.json()


def action(c,target='i-0a1b2c3d4e5f0001',kind='host_isolation',key=None):
    return c.post('/api/actions',json={'action_type':kind,'target':target,'reason':'Investigate approved test scenario','idempotency_key':key or uuid.uuid4().hex})


def test_anonymous_reads_and_writes_blocked(client):
    for path in ['/api/health','/api/overview','/api/alerts','/api/logs/search','/api/topology','/api/environments','/api/actions','/api/openapi.json']:
        assert client.get(path).status_code==401
    assert client.post('/api/alerts',json={'rule_name':'test'}).status_code==401
    assert client.get('/api/ready').json()=={'status':'ready'}


def test_login_logout_csrf_and_origin(client):
    r=client.post('/api/auth/login',json={'username':'admin','password':'wrong'})
    assert r.status_code==401
    signin(client)
    assert 'HttpOnly' in client.cookies.jar._cookies['testserver.local']['/api']['cloudshield_session']._rest
    client.headers.pop('X-CSRF-Token')
    assert client.post('/api/alerts',json={'rule_name':'test'}).status_code==403
    signin(client)
    assert client.post('/api/alerts',headers={'Origin':'https://evil.example'},json={'rule_name':'test'}).status_code==403
    assert client.post('/api/auth/logout').status_code==200
    assert client.get('/api/alerts').status_code==401


def test_login_rate_limit(client):
    for _ in range(10): assert client.post('/api/auth/login',json={'username':'admin','password':'wrong'}).status_code==401
    assert client.post('/api/auth/login',json={'username':'admin','password':PASSWORD}).status_code==429


def test_viewer_cannot_mutate(client):
    signin(client,'viewer')
    assert client.get('/api/alerts').status_code==200
    assert client.post('/api/alerts',json={'rule_name':'test'}).status_code==403
    assert client.post('/api/environments',json={'name':'x','account_id':'123456789012','region':'us-east-1'}).status_code==403
    assert action(client).status_code==403
    assert client.get('/api/openapi.json').status_code==403


def test_tenant_isolation(client,app):
    signin(client)
    row=client.post('/api/alerts',json={'rule_name':'private tenant case'}).json()['alert']
    env=environment(client)
    act=action(client).json()
    signin(client,'other')
    assert client.get('/api/alerts/'+row['id']).status_code==404
    assert client.get('/api/actions/'+act['id']).status_code==404
    assert client.delete('/api/environments/'+env['id'],params={'revision':1}).status_code==404
    assert all(r['rule_name']!='private tenant case' for r in client.get('/api/alerts').json()['items'])


def test_counts_zero_values_and_stats(client):
    signin(client)
    d=client.get('/api/overview').json()
    assert d['active_alerts']==4 and d['contained_threats']==1 and d['total_alerts']==5
    assert d['total_logs_ingested']==12
    assert sum(d['log_stats']['by_dataset'].values())==d['total_logs_ingested']
    assert d['false_positive_rate'] is None
    a=client.post('/api/alerts',json={'rule_name':'zero risk','risk_score':0}).json()['alert']
    assert a['risk_score']==0
    d=client.get('/api/overview',params={'start_time':'2099-01-01T00:00:00Z'}).json()
    assert d['total_logs_ingested']==0


def test_alert_pagination_and_order(client):
    signin(client)
    for i in range(3): client.post('/api/alerts',json={'rule_name':f'manual {i}'})
    first=client.get('/api/alerts',params={'limit':2}).json()
    second=client.get('/api/alerts',params={'limit':2,'offset':2}).json()
    assert first['total']==8 and len(first['items'])==2
    assert not {x['id'] for x in first['items']} & {x['id'] for x in second['items']}
    assert client.get('/api/alerts',params={'q':'manual'}).json()['total']==3


def test_validated_fields(client):
    signin(client)
    for body in [{'rule_name':' '},{'rule_name':'t','risk_score':101},{'rule_name':'t','source_ip':'999.1.2.3'},
                 {'rule_name':'t','severity':'SUPER'},{'rule_name':'t','status':'CONTAINED'},{'rule_name':'t','mitre_technique':'evil'}]:
        assert client.post('/api/alerts',json=body).status_code==422
    assert client.post('/api/environments',json={'name':'t','account_id':'abcdefghijkl','region':'us-east-1'}).status_code==422


def test_case_transitions_notes_and_conflicts(client):
    signin(client,'analyst')
    a=client.post('/api/alerts',json={'rule_name':'case'}).json()['alert']
    p='/api/alerts/'+a['id']
    assert client.patch(p,json={'revision':1,'status':'RESOLVED','note':'done'}).status_code==409
    assert client.patch(p,json={'revision':1,'status':'INVESTIGATING','note':'Started review','evidence':'log-001'}).status_code==200
    assert client.patch(p,json={'revision':1,'owner':'analyst'}).status_code==409
    assert client.patch(p,json={'revision':2,'status':'RESOLVED','note':'Reviewed'}).status_code==422
    r=client.patch(p,json={'revision':2,'status':'RESOLVED','note':'Verified benign','disposition':'false_positive'})
    assert r.status_code==200 and len(r.json()['notes'])==2
    assert client.get('/api/overview').json()['false_positive_rate']==100
    timeline=client.get(p).json()['timeline']
    assert len(timeline)==3 and not any('containment' in t['event'] for t in timeline)


def test_timeline_does_not_fabricate_side_effects(client):
    signin(client)
    d=client.get('/api/alerts/ALT-2026-001').json()
    assert [x['event'] for x in d['timeline']]==['demo_record_loaded']
    assert d['resolved_asset_id'] is None
    assert client.get('/api/alerts/ALT-2026-004').json()['resolved_asset_id']=='i-0a1b2c3d4e5f0001'


def test_search_filters_ranges_and_pagination(client):
    signin(client)
    d=client.get('/api/logs/search',params={'q':'outcome:failure'}).json()
    assert d['total']==4 and all(r['outcome']=='failure' for r in d['items'])
    d=client.get('/api/logs/search',params={'q':'outcome:failure AND source_ip:198.51.100.25'}).json()
    assert d['total']==1
    d=client.get('/api/logs/search',params={'dataset':'windows_events'}).json()
    assert d['total']==5
    d=client.get('/api/logs/search',params={'start_time':'2026-01-01T00:00:00Z'}).json()
    assert d['total']==12
    assert client.get('/api/logs/search',params={'q':'outcome:failure OR user:root'}).status_code==422
    assert client.get('/api/logs/search',params={'q':'admin:*'}).status_code==422
    assert client.get('/api/logs/search',params={'start_time':'2026-01-01'}).status_code==422
    assert client.get('/api/logs/search',params={'start_time':'2026-02-01T00:00:00Z','end_time':'2026-01-01T00:00:00Z'}).status_code==422
    a=client.get('/api/logs/search',params={'size':5}).json()
    b=client.get('/api/logs/search',params={'size':5,'offset':a['next_cursor']}).json()
    assert not {r['id'] for r in a['items']} & {r['id'] for r in b['items']}


def test_saved_searches_are_private(client):
    signin(client)
    assert client.post('/api/searches',json={'name':'Failures','query':'outcome:failure'}).status_code==201
    assert len(client.get('/api/searches').json())==1
    signin(client,'analyst')
    assert client.get('/api/searches').json()==[]


def test_topology_and_blast_contract(client):
    signin(client)
    topo=client.get('/api/topology').json()
    assert topo['nodes'] and all(n.get('type')!='customAssetNode' for n in topo['nodes'])
    paths=client.get('/api/attack-paths').json()
    assert all(isinstance(p['hop_count'],int) and p['hop_count']==len(p['hops']) for p in paths['attack_paths'])
    d=client.get('/api/blast-radius',params={'asset_id':'i-0a1b2c3d4e5f0001'}).json()
    assert d['simulation'] is True and d['narrative_provider']=='deterministic'
    assert d['analysis']['recommended_soar_playbooks'][0]['description']
    assert all(x['distance']<=3 for x in d['analysis']['threatened_assets'])
    assert 'active security compromise was detected' not in d['ai_narrative']
    assert client.get('/api/blast-radius',params={'asset_id':'missing'}).status_code==404
    assert client.get('/api/blast-radius/i-0a1b2c3d4e5f0001/graph').status_code==200


def test_registration_and_scan_have_truthful_states(client,app):
    signin(client)
    env=environment(client)
    assert env['status']=='registered' and env['verification']=='unverified'
    r=action(client,env['id'],'environment_verify')
    assert r.status_code==202 and r.json()['status']=='queued'
    assert client.delete('/api/environments/'+env['id'],params={'revision':1}).status_code==409
    assert Worker(app.state.store,'demo').once()
    result=client.get('/api/actions/'+r.json()['id']).json()
    assert result['action']['status']=='simulated'
    env=client.get('/api/environments').json()[0]
    assert env['status']=='demo' and env['collector_status']=='unverified'
    assert client.delete('/api/environments/'+env['id'],params={'revision':env['revision']}).status_code==200
    assert client.get('/api/environments').json()==[]


def test_idempotency_approval_and_execution(client,app):
    signin(client)
    key=uuid.uuid4().hex
    a=action(client,key=key).json()
    assert action(client,key=key).json()['id']==a['id']
    assert action(client,target='i-0a1b2c3d4e5f0002',key=key).status_code==409
    assert Worker(app.state.store,'demo').once() is False
    p='/api/actions/'+a['id']+'/approve'
    assert client.post(p,json={'revision':a['revision'],'approve':True,'reason':'Approved simulation'}).status_code==200
    assert Worker(app.state.store,'demo').once()
    d=client.get('/api/actions/'+a['id']).json()
    assert d['action']['status']=='simulated'
    assert [e['event'] for e in d['events']]==['requested','approved','started','simulated']
    assert client.post('/api/actions/'+a['id']+'/retry',json={'revision':4,'approve':True,'reason':'retry'}).status_code==409


def test_audit_is_append_only_and_persistent(client,app):
    signin(client)
    a=client.post('/api/alerts',json={'rule_name':'persistent case'}).json()['alert']
    second=Store(app.state.store.path)
    assert second.get('one','alert',a['id'])['rule_name']=='persistent case'
    with pytest.raises(sqlite3.IntegrityError):
        with second.connect() as db: db.execute('DELETE FROM events')
    with pytest.raises(sqlite3.IntegrityError):
        with second.connect() as db: db.execute("UPDATE events SET actor='attacker'")


def test_recovery_does_not_repeat_ambiguous_job(client,app):
    signin(client)
    a=action(client).json(); a.update(status='running')
    app.state.store.save('one','action',a,event='test_setup')
    app.state.store.recover_jobs()
    d=app.state.store.get('one','action',a['id'])
    assert d['status']=='needs_review'
    assert Worker(app.state.store,'demo').once() is False


def test_compare_and_swap_prevents_lost_update(app):
    s=app.state.store
    row=s.save('one','alert',{'id':'conflict','status':'NEW'})
    def change(value):
        try: s.save('one','alert',{'id':'conflict','status':value},expected=1);return 'ok'
        except Conflict:return 'conflict'
    with ThreadPoolExecutor(max_workers=2) as pool: results=list(pool.map(change,['A','B']))
    assert sorted(results)==['conflict','ok']


def test_live_queries_are_tenant_scoped_and_do_not_fallback(app,monkeypatch):
    monkeypatch.setenv('ELASTICSEARCH_API_KEY','test-key')
    d=DataService(app.state.store,'live')
    class ES:
        def search(self,**kwargs):
            assert {'term':{'tenant_id':'one'}} in kwargs['body']['query']['bool']['filter']
            raise RuntimeError('backend unavailable')
    d.client=ES()
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc: d.logs('one','*')
    assert exc.value.status_code==503


def test_all_read_routes(client):
    signin(client)
    for path in ['/api/auth/me','/api/users','/api/openapi.json','/api/health','/api/overview','/api/alerts',
                 '/api/logs/search','/api/logs/stats','/api/topology','/api/attack-paths','/api/mitre/coverage',
                 '/api/environments','/api/actions','/api/scan/status','/api/searches']:
        r=client.get(path)
        assert r.status_code==200,(path,r.text)
    assert client.get('/api/unknown').status_code==404


def test_export_frontend_fixtures(client):
    signin(client)
    fixtures={}
    for key,path in [('overview','/overview'),('alerts','/alerts'),('detail','/alerts/ALT-2026-004'),('logs','/logs/search'),('topology','/topology'),('paths','/attack-paths'),('coverage','/mitre/coverage'),('blast','/blast-radius?asset_id=i-0a1b2c3d4e5f0001'),('health','/health')]:
        fixtures[key]=client.get('/api'+path).json()
    output=Path(__file__).parents[1]/'dashboard/frontend/src/test-fixtures.json'
    output.write_text(json.dumps(fixtures))


def test_demo_database_cannot_be_reused_for_live(app,monkeypatch):
    monkeypatch.setenv('ELASTICSEARCH_API_KEY','test-key')
    with pytest.raises(RuntimeError,match='separate database'):
        create_app(app.state.store.path,mode='live',worker_enabled=False)


def test_live_approval_requires_second_admin(tmp_path,monkeypatch):
    import networkx as nx
    monkeypatch.setenv('ELASTICSEARCH_API_KEY','test-key')
    monkeypatch.setenv('CLOUDSHIELD_SECURE_COOKIES','true')
    monkeypatch.setenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS','true')
    app=create_app(tmp_path/'live.db',mode='live',worker_enabled=False)
    store=app.state.store
    with store.connect() as db:
        for name in ['admin','reviewer']: db.execute('INSERT INTO users VALUES (?,?,?,?,1)',(name,'one','admin',HASH))
    store.save('one','environment',{'id':'env-live','status':'verified','account_id':'123456789012','quarantine_security_group':'sg-123'})
    g=nx.DiGraph();g.add_node('env-live:i-123',type='compute',raw_asset_id='i-123',environment_id='env-live')
    store.save('one','snapshot',{'id':'env-live','graph':nx.node_link_data(g,edges='links'),'snapshot_at':'2026-01-01T00:00:00Z'})
    with TestClient(app,base_url='https://testserver') as c:
        signin(c)
        a=action(c,target='env-live:i-123').json()
        p='/api/actions/'+a['id']+'/approve'
        body={'revision':a['revision'],'approve':True,'reason':'Reviewed quarantine plan'}
        assert c.post(p,json=body).status_code==403
        signin(c,'reviewer')
        assert c.post(p,json=body).status_code==200
        with patch('dashboard.api.src.services.jobs.aws.isolate_host',side_effect=TimeoutError('ambiguous provider timeout')):
            assert Worker(store,'live').once()
        assert store.get('one','action',a['id'])['status']=='needs_review'


def test_scan_failure_never_becomes_demo_success(client,app):
    signin(client)
    env=environment(client)
    r=action(client,env['id'],'environment_scan').json()
    with patch('dashboard.api.src.services.jobs.aws.inventory',side_effect=RuntimeError('AccessDenied')):
        assert Worker(app.state.store,'live').once()
    assert app.state.store.get('one','action',r['id'])['status']=='failed'
    assert app.state.store.get('one','environment',env['id'])['status']=='verification_failed'
    assert app.state.store.list('one','snapshot')==[]


def test_quarantine_adapter_records_original_groups_before_change(monkeypatch):
    from unittest.mock import MagicMock
    from dashboard.api.src.services.aws import isolate_host
    monkeypatch.setenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS','true')
    client=MagicMock()
    client.describe_security_groups.return_value={'SecurityGroups':[{'VpcId':'vpc-1','IpPermissions':[],'IpPermissionsEgress':[]}]}
    client.describe_instances.side_effect=[{'Reservations':[{'Instances':[{'VpcId':'vpc-1','SecurityGroups':[{'GroupId':'sg-old'}]}]}]},
        {'Reservations':[{'Instances':[{'VpcId':'vpc-1','SecurityGroups':[{'GroupId':'sg-new'}]}]}]}]
    client.modify_instance_attribute.return_value={'ResponseMetadata':{'RequestId':'req-test'}}
    planned=[]
    def record(value):
        assert not client.modify_instance_attribute.called
        planned.append(value)
    with patch('dashboard.api.src.services.aws.session_for') as session:
        session.return_value.client.return_value=client
        result=isolate_host({'quarantine_security_group':'sg-new'},'i-test',record)
    assert planned[0]['previous_security_groups']==['sg-old']
    assert result['provider_reference']=='req-test'


def test_quarantine_group_with_open_rules_is_rejected(monkeypatch):
    from unittest.mock import MagicMock
    from dashboard.api.src.services.aws import isolate_host
    monkeypatch.setenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS','true')
    client=MagicMock()
    client.describe_security_groups.return_value={'SecurityGroups':[{'VpcId':'vpc-1','IpPermissions':[],'IpPermissionsEgress':[{'IpProtocol':'-1'}]}]}
    client.describe_instances.return_value={'Reservations':[{'Instances':[{'VpcId':'vpc-1'}]}]}
    with patch('dashboard.api.src.services.aws.session_for') as session:
        session.return_value.client.return_value=client
        with pytest.raises(ValueError,match='no ingress/egress'): isolate_host({'quarantine_security_group':'sg-new'},'i-test')
    assert not client.modify_instance_attribute.called


def test_resolved_case_retains_disposition_and_valid_owner(client):
    signin(client)
    a=client.post('/api/alerts',json={'rule_name':'Disposition regression','status':'INVESTIGATING'}).json()['alert']
    path='/api/alerts/'+a['id']
    assert client.patch(path,json={'revision':1,'owner':'viewer'}).status_code==422
    response=client.patch(path,json={'revision':1,'status':'RESOLVED','disposition':'benign','note':'Evidence reviewed'})
    assert response.status_code==200
    assert client.patch(path,json={'revision':2,'disposition':None}).status_code==422
    assert client.get(path).json()['alert']['disposition']=='benign'


def test_paused_environment_is_not_reactivated_by_queued_scan(client,app):
    signin(client)
    env=environment(client)
    job=action(client,env['id'],'environment_scan').json()
    path='/api/environments/'+env['id']
    assert client.patch(path,json={'revision':1,'status':'inactive'}).status_code==200
    assert Worker(app.state.store,'demo').once()
    assert app.state.store.get('one','environment',env['id'])['status']=='inactive'
    assert client.get('/api/actions/'+job['id']).json()['action']['status']=='failed'


def test_live_text_search_avoids_wildcard_on_ip_mapping(app,monkeypatch):
    monkeypatch.setenv('ELASTICSEARCH_API_KEY','test-key')
    d=DataService(app.state.store,'live')
    calls=[]
    class ES:
        def search(self,**kwargs):
            calls.append(kwargs['body'])
            return {'hits':{'total':{'value':12000},'hits':[]}}
    d.client=ES()
    d.logs('one','root')
    clauses=calls[-1]['query']['bool']['must'][0]['bool']['should']
    assert all('source.ip' not in x.get('wildcard',{}) for x in clauses)
    d.logs('one','198.51.100.25',size=50,offset=9950)
    assert {'term':{'source.ip':'198.51.100.25'}} in calls[-1]['query']['bool']['must'][0]['bool']['should']
    assert d.logs('one','*',size=50,offset=9950)['next_cursor'] is None
