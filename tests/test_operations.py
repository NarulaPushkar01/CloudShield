import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone,timedelta
from unittest.mock import Mock
import pytest
from fastapi.testclient import TestClient
from dashboard.api.src.main import create_app
from dashboard.api.src.services.operations import Operations, validate_rule
from dashboard.api.src.services.store import Store
from test_api import app, client, signin, environment


def enroll(client,dataset='cloudtrail'):
    signin(client)
    env=environment(client)
    r=client.post('/api/sources',json={'name':'Collector','environment_id':env['id'],'dataset':dataset})
    assert r.status_code==201,r.text
    return r.json(),env


def events(n=5,start=None,prefix='ev'):
    start=start or datetime.now(timezone.utc)-timedelta(seconds=55)
    return [{'id':f'{prefix}-{i}','timestamp':(start+timedelta(seconds=i*5)).isoformat(),
             'event':{'dataset':'cloudtrail','action':'ConsoleLogin','outcome':'failure'},
             'source':{'ip':'198.51.100.25'},'user':{'name':'alice'},'asset_id':'i-0a1b2c3d4e5f0001'} for i in range(n)]


def ingest(client,token,rows):
    return client.post('/api/ingest/events',headers={'Authorization':'Bearer '+token},json={'events':rows})


def test_durable_receipt_replay_evidence_and_risk(client,app):
    source,_=enroll(client); rows=events(6)
    r=ingest(client,source['token'],rows); assert r.status_code==200,r.text
    result=r.json(); assert result['accepted']==6 and len(result['alert_ids'])==1
    rid=result['alert_ids'][0]
    alert=client.get('/api/alerts/'+rid).json()['alert']
    assert alert['risk_source']=='context-v1' and len(alert['risk_factors'])==5
    assert alert['risk_score']==min(100,sum(f['points'] for f in alert['risk_factors']))
    evidence=client.get('/api/alerts/'+rid+'/evidence').json()
    assert evidence['total']==6 and len(evidence['items'])==6
    assert json.loads(evidence['items'][0]['raw_event_json'])==rows[0]
    replay=ingest(client,source['token'],rows).json()
    assert replay['duplicates']==6 and replay['accepted']==0 and not replay['alert_ids']
    health=client.get('/api/sources').json()['items'][0]
    assert health['accepted']==6 and health['duplicates']==6 and 'token_hash' not in health
    assert len(client.get('/api/correlations').json()['items'])==1


def test_threshold_survives_service_restart(client,app):
    source,_=enroll(client); rows=events()
    assert not ingest(client,source['token'],rows[:3]).json()['alert_ids']
    new=Operations(app.state.store,'demo',app.state.data)
    assert len(new.ingest(new.authenticate(source['token']),rows[3:])['alert_ids'])==1


def test_event_identity_conflict_does_not_replace_evidence(client):
    source,_=enroll(client); rows=events(1)
    ingest(client,source['token'],rows)
    rows[0]['user']['name']='changed'
    r=ingest(client,source['token'],rows).json()
    assert r['rejected']==1 and r['accepted']==0


def test_mixed_bad_events_and_spoofed_scope(client):
    source,env=enroll(client)
    rows=events(1); rows[0].update(tenant_id='two',environment_id='some-other-environment',simulation=False)
    rows += [{'id':'bad'}, {'id':'invalid-time','timestamp':'yesterday','event':{'action':'ConsoleLogin'}}]
    r=ingest(client,source['token'],rows).json()
    assert r['accepted']==1 and r['rejected']==2
    found=client.get('/api/logs/search',params={'q':'user:alice'}).json()['items'][0]
    assert found['tenant_id']=='one' and found['environment_id']==env['id'] and found['simulation'] is True


def test_source_revoke_and_rotate(client):
    source,_=enroll(client)
    r=client.patch('/api/sources/'+source['id'],json={'revision':1,'rotate':True})
    assert r.status_code==200
    assert ingest(client,source['token'],events()).status_code==401
    assert ingest(client,r.json()['token'],events()).status_code==200
    assert client.patch('/api/sources/'+source['id'],json={'revision':1,'enabled':False}).status_code==409
    assert client.patch('/api/sources/'+source['id'],json={'revision':2,'enabled':False}).status_code==200
    assert ingest(client,r.json()['token'],[]).status_code==401


def test_tenant_and_role_boundaries(client):
    source,_=enroll(client); rid=ingest(client,source['token'],events()).json()['alert_ids'][0]
    event=client.get('/api/alerts/'+rid+'/evidence').json()['items'][0]
    signin(client,'other')
    assert client.get('/api/sources').json()['items']==[]
    assert client.get('/api/alerts/'+rid+'/evidence').status_code==404
    assert client.get('/api/events/'+event['id']).status_code==404
    assert client.patch('/api/sources/'+source['id'],json={'revision':1,'enabled':False}).status_code==404
    signin(client,'viewer')
    assert client.post('/api/sources',json={'name':'bad','environment_id':'bad','dataset':'syslog'}).status_code==403
    assert client.post('/api/rules',json={'rule':{}}).status_code==403
    assert client.get('/api/audit').status_code==403
    assert ingest(client,'invalid',events()).status_code==401


def test_rule_test_has_no_side_effects_and_versions_conflict(client):
    signin(client)
    rule=client.get('/api/rules').json()['items'][0]
    raw={k:v for k,v in rule.items() if k not in ('revision','version','updated_at','updated_by')}
    before=client.get('/api/alerts').json()['total']
    tested=client.post('/api/rules/test',json={'rule':raw,'events':events()})
    assert tested.status_code==200,tested.text
    assert len(tested.json()['detections'])==1
    assert client.get('/api/alerts').json()['total']==before
    raw['enabled']=False
    assert client.post('/api/rules',json={'rule':raw,'revision':rule['revision']}).status_code==201
    assert client.post('/api/rules',json={'rule':raw,'revision':rule['revision']}).status_code==409
    history=client.get('/api/rules/'+raw['id']+'/versions').json()['items']
    assert [r['version'] for r in history]==[2,1]


def test_disabled_rules_do_not_fire(client):
    source,_=enroll(client)
    rule=client.get('/api/rules').json()['items'][0]
    raw={k:v for k,v in rule.items() if k not in ('revision','version','updated_at','updated_by')};raw['enabled']=False
    client.post('/api/rules',json={'rule':raw,'revision':rule['revision']})
    assert ingest(client,source['token'],events()).json()['alert_ids']==[]


def test_exception_expires_and_records_suppression(client,app):
    source,env=enroll(client); client.get('/api/rules')
    p={'rule_id':'RULE-AWS-001','environment_id':env['id'],'field':'source.ip','value':'198.51.100.25','reason':'Approved maintenance test source','expires_at':(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()}
    r=client.post('/api/exceptions',json=p);assert r.status_code==201,r.text
    assert not ingest(client,source['token'],events()).json()['alert_ids']
    row=r.json();client.patch('/api/exceptions/'+row['id'],json={'revision':row['revision'],'enabled':False})
    assert len(ingest(client,source['token'],events(prefix='new')).json()['alert_ids'])==1
    assert any(x['event']=='detection_excepted' for x in client.get('/api/audit').json()['items'])


def test_merging_preserves_analyst_notes_and_disposition(client):
    source,_=enroll(client); rows=events(6)
    rid=ingest(client,source['token'],rows[:5]).json()['alert_ids'][0]
    alert=client.get('/api/alerts/'+rid).json()['alert']
    r=client.patch('/api/alerts/'+rid,json={'revision':alert['revision'],'status':'INVESTIGATING','note':'Analyst verified maintenance','disposition':'benign'})
    assert r.status_code==200,r.text
    assert ingest(client,source['token'],rows[5:]).json()['alert_ids']==[rid]
    alert=client.get('/api/alerts/'+rid).json()['alert']
    assert alert['status']=='INVESTIGATING' and alert['disposition']=='benign'
    assert alert['notes'][0]['text']=='Analyst verified maintenance'


def test_late_events_retained_not_counted_in_current_window(client):
    source,_=enroll(client)
    ingest(client,source['token'],events(1))
    late=events(5,start=datetime.now(timezone.utc)-timedelta(hours=1),prefix='late')
    r=ingest(client,source['token'],late).json()
    assert r['accepted']==5 and r['late_rule_matches']==5 and not r['alert_ids']


def test_source_health_stale_alert_and_recovery(client,app):
    source,_=enroll(client)
    with app.state.store.connect() as db: db.execute('UPDATE ingest_sources SET heartbeat=? WHERE id=?',(time.time()-900,source['id']))
    app.state.operations.maintain()
    r=client.get('/api/sources').json(); assert r['items'][0]['status']=='stale' and r['warnings'][0]['status']=='disconnected'
    assert ingest(client,source['token'],[]).status_code==200
    app.state.operations.maintain()
    r=client.get('/api/sources').json(); assert r['items'][0]['status']=='active' and r['warnings'][0]['status']=='healthy'
    assert r['items'][0]['accepted']==0


def test_elasticsearch_outbox_retries_without_redetection(client,app):
    source,_=enroll(client)
    data=Mock();data.client.index.side_effect=RuntimeError('offline')
    live=Operations(app.state.store,'live',data)
    result=live.ingest(live.authenticate(source['token']),events())
    assert result['accepted']==5 and not result['indexed']
    live.maintain()
    assert live.health('one')['pending_index']==5
    assert live.health('one')['max_index_attempts']==1
    data.client.index.side_effect=None
    with app.state.store.connect() as db: db.execute('UPDATE telemetry_outbox SET next_try=0')
    live.maintain();assert live.health('one')['pending_index']==0
    assert len(result['alert_ids'])==1
    assert data.client.index.call_args.kwargs['document']['tenant_id']=='one'
    rid=result['alert_ids'][0]
    assert client.get('/api/alerts/'+rid+'/evidence').json()['total']==5


def test_concurrent_replay_exactly_once(client,app):
    source,_=enroll(client); ops=app.state.operations;s=ops.authenticate(source['token']);rows=events()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda _:ops.ingest(s,rows),range(2)))
    assert sum(r['accepted'] for r in results)==5
    assert sum(r['duplicates'] for r in results)==5
    assert sum(len(r['alert_ids']) for r in results)==1


def test_rule_invalid_operator_fails_closed(client):
    signin(client);rule=client.get('/api/rules').json()['items'][0]
    raw={k:v for k,v in rule.items() if k not in ('revision','version','updated_at','updated_by')}
    raw['condition']['source.ip']={'regex':'.*'}
    assert client.post('/api/rules',json={'rule':raw,'revision':rule['revision']}).status_code==422


def test_payload_limits_and_dataset_guard(client):
    source,_=enroll(client)
    assert ingest(client,source['token'],events(101)).status_code==422
    row=events(1)[0];row['event']['dataset']='syslog'
    assert ingest(client,source['token'],[row]).json()['rejected']==1
    row=events(1)[0];row['timestamp']=(datetime.now(timezone.utc)+timedelta(days=1)).isoformat()
    assert ingest(client,source['token'],[row]).json()['rejected']==1
    row=events(1)[0];row['message']='x'*66000
    assert ingest(client,source['token'],[row]).json()['rejected']==1


def test_local_environment_needs_no_aws_credentials(client):
    signin(client)
    r=client.post('/api/source-environments',json={'name':'Linux lab'});assert r.status_code==201,r.text
    env=r.json(); assert env['provider']=='onprem'
    source=client.post('/api/sources',json={'name':'Journal','dataset':'syslog','environment_id':env['id']})
    assert source.status_code==201
    assert client.post('/api/actions',json={'action_type':'environment_scan','target':env['id'],'reason':'Should not call AWS','idempotency_key':'test-not-aws-scan-1234'}).status_code==422


def test_incident_response_link_is_scoped_and_visible(client):
    source,_=enroll(client);rid=ingest(client,source['token'],events()).json()['alert_ids'][0]
    payload={'action_type':'host_isolation','target':'i-0a1b2c3d4e5f0001','reason':'Review suspected compromise','idempotency_key':'incident-linked-action-1234','incident_id':rid}
    r=client.post('/api/actions',json=payload);assert r.status_code==202,r.text
    assert r.json()['incident_id']==rid
    assert client.get('/api/alerts/'+rid+'/evidence').json()['linked_actions'][0]['id']==r.json()['id']
    signin(client,'other');payload['idempotency_key']='other-incident-linked-1234'
    assert client.post('/api/actions',json=payload).status_code==422


def test_source_token_ingests_without_browser_session_but_cannot_read(app,client):
    source,_=enroll(client)
    with TestClient(app) as machine:
        machine.headers['Authorization']='Bearer '+source['token']
        assert machine.post('/api/ingest/events',json={'events':events()}).status_code==200
        assert machine.get('/api/alerts').status_code==401
        assert machine.get('/api/sources').status_code==401


def test_schema_marks_ingest_as_bearer_without_csrf(client):
    signin(client);schema=client.get('/api/openapi.json').json()
    endpoint=schema['paths']['/api/ingest/events']['post']
    assert endpoint['security']==[{'SourceBearer':[]}]
    assert not any(p['name']=='X-CSRF-Token' for p in endpoint.get('parameters',[]))
