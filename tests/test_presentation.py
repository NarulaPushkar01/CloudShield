"""Regression coverage for the audited failures and complete presentation scenario."""
import json
import threading
from unittest.mock import MagicMock, patch
from pathlib import Path
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient
from dashboard.api.src.main import create_app
from dashboard.api.src.services.auth import hash_password
from dashboard.api.src.services.jobs import Worker
from dashboard.api.src.services.demo import events
from dashboard.api.src.services.topology import resolve_asset, analyze
from detection.src.engine.rule_parser import RuleParser
from detection.src.engine.rule_evaluator import RuleEvaluator
from scripts.normalize_for_dashboard import normalize

ROOT=Path(__file__).parents[1]


def test_rules_reject_benign_controls_and_keep_correlated_evidence():
    logs=events('tenant-a')
    rules=RuleParser.load_all_rules(str(ROOT/'detection/rules'))
    evaluator=RuleEvaluator()
    alerts=[a for row in logs for a in evaluator.process_log(row,rules)]
    assert len(alerts)==6
    assert len(alerts[0]['evidence']['log_ids'])==5
    assert not evaluator.process_log(logs[-1],rules)  # port 443 control
    assert not evaluator.process_log(logs[-2],rules)  # ReadOnlyAccess control
    assert not evaluator.process_log(logs[4],rules)   # duplicate event replay
    low=evaluator._create_alert(logs[0],{'severity':'LOW','id':'low'})
    assert low['risk_score']==25


def test_threshold_scope_late_events_and_cooldown():
    rule={'id':'threshold','threshold':{'field':'source.ip','count':5,'time_window_seconds':60}}
    rows=events('one')[:5]; evaluator=RuleEvaluator()
    for row in rows[:4]: assert not evaluator.check_threshold(row,rule)
    other={**rows[4],'tenant_id':'two'}
    assert not evaluator.check_threshold(other,rule)
    assert evaluator.check_threshold(rows[4],rule)
    assert not evaluator.check_threshold({**rows[4],'id':'six','event':{**rows[4]['event'],'id':'six'}},rule)
    old={**rows[0],'@timestamp':'2000-01-01T00:00:00Z'}
    assert not evaluator.check_threshold(old,rule)


def test_canonical_normalization_stable_ids_and_trusted_scope():
    raw={'timestamp':'2026-11-11T10:00:00Z','event.action':'ConsoleLogin','event.dataset':'cloudtrail','source.ip':'192.0.2.1','tenant_id':'untrusted'}
    first=normalize(raw,'trusted','env-one');second=normalize(raw,'trusted','env-one')
    assert first['event']['id']==second['event']['id']
    assert first['source']['ip']=='192.0.2.1' and first['tenant_id']=='trusted'
    assert first['@timestamp'].endswith('+00:00') and 'event.action' not in first
    with pytest.raises(ValueError):normalize({'timestamp':'2026-11-11T10:00:00'},'one','env')


def test_es_partial_replay_retains_failed_records(tmp_path):
    from collector.src.es_writer import ElasticsearchWriter
    writer=ElasticsearchWriter.__new__(ElasticsearchWriter)
    writer.offline_buffer_path=str(tmp_path/'spool.jsonl');writer._buffer_lock=threading.RLock()
    writer.is_connected=True;writer.client=MagicMock()
    writer.client.index.side_effect=[{},RuntimeError('temporary failure'),{}]
    for i in range(3):writer._buffer_offline({'event':{'id':str(i)}},'siem-logs')
    assert writer.flush_offline_buffer()==2
    remaining=[json.loads(line) for line in Path(writer.offline_buffer_path).read_text().splitlines()]
    assert len(remaining)==1 and remaining[0]['_id']=='1'
    writer.client.index.side_effect=None
    assert writer.flush_offline_buffer()==1
    assert Path(writer.offline_buffer_path).read_text()==''


def test_kafka_disconnected_is_not_success():
    from collector.src.kafka_forwarder import KafkaForwarder
    with patch.object(KafkaForwarder,'_connect'):
        forwarder=KafkaForwarder()
    assert forwarder.send_raw_log({}) is False
    assert forwarder.send_normalized_log({}) is False
    assert forwarder.send_batch_normalized([{},{}])==0
    assert forwarder.stats['sent_count']==0


def test_walkthrough_persistence_evidence_and_response(tmp_path,monkeypatch):
    monkeypatch.setenv('CLOUDSHIELD_SECURE_COOKIES','false')
    app=create_app(tmp_path/'demo.db',mode='demo',worker_enabled=False)
    password='presentation-test-password'
    hashed=hash_password(password)
    with app.state.store.connect() as db:
        for name,tenant,role in [('admin','one','admin'),('viewer','one','viewer'),('other','two','admin')]:
            db.execute('INSERT INTO users VALUES (?,?,?,?,1)',(name,tenant,role,hashed))
    with TestClient(app) as c:
        def login(name):
            r=c.post('/api/auth/login',json={'username':name,'password':password});assert r.status_code==200
            c.headers['X-CSRF-Token']=r.json()['csrf']
        login('viewer');assert c.post('/api/demo/scenario',json={}).status_code==403
        login('admin')
        run=c.post('/api/demo/scenario',json={});assert run.status_code==201,run.text
        run=run.json(); assert run['events_processed']==12 and run['detections_created']==6
        assert c.get('/api/logs/search',params={'q':'user:demo.operator'}).json()['total']==12
        first=run['alert_ids'][0]
        detail=c.get('/api/alerts/'+first).json()
        assert len(detail['related_logs'])==5 and detail['resolved_asset_id']==run['asset_id']
        assert c.patch('/api/alerts/'+first,json={'revision':1,'status':'INVESTIGATING','note':'Reviewed source evidence'}).status_code==200
        assert c.post('/api/demo/scenario',json={}).json()['alert_ids']==run['alert_ids']
        assert c.get('/api/alerts/'+first).json()['alert']['revision']==2
        env=c.get('/api/environments').json()[0];assert env['collector_status']=='simulated'
        action=c.post('/api/actions',json={'action_type':'host_isolation','target':run['asset_id'],'reason':'Presentation containment exercise','idempotency_key':'presentation-flow-0001'}).json()
        assert action['status']=='pending_approval'
        assert c.post('/api/actions/'+action['id']+'/approve',json={'revision':1,'approve':True,'reason':'Approved sample containment'}).status_code==200
        assert Worker(app.state.store,'demo').once()
        assert c.get('/api/actions/'+action['id']).json()['action']['status']=='simulated'
        s3=c.get('/api/alerts/ALT-2026-005').json();assert s3['resolved_asset_id']=='production-customer-pii-vault'
        login('other')
        assert c.get('/api/demo/scenario').json()['run'] is None
        assert c.get('/api/alerts/'+first).status_code==404


def test_ambiguous_aliases_and_zero_reachability():
    import networkx as nx
    g=nx.DiGraph()
    g.add_node('one:bucket',raw_asset_id='bucket',type='storage')
    assert resolve_asset(g,'s3://bucket/key')=='one:bucket'
    assert analyze(g,'one:bucket',{},'demo')['analysis']['blast_radius_metrics']['severity']=='LOW'
    g.add_node('two:bucket',raw_asset_id='bucket')
    assert resolve_asset(g,'s3://bucket') is None


def test_demo_upgrade_preserves_investigation_and_refreshes_samples(tmp_path):
    from dashboard.api.src.services.store import Store
    from dashboard.api.src.services.data import DataService
    store=Store(tmp_path/'upgrade.db');data=DataService(store,'demo');data.seed('one')
    row=store.get('one','alert','ALT-2026-004');row.update(status='RESOLVED',owner='admin',notes=[{'text':'Keep this note'}],timestamp='2024-01-01T00:00:00Z')
    store.save('one','alert',row)
    with store.connect() as db:db.execute("DELETE FROM records WHERE tenant='one' AND kind='setting' AND id='presentation-fixtures-v5'")
    data.seed('one')
    after=store.get('one','alert',row['id'])
    assert after['status']=='RESOLVED' and after['owner']=='admin' and after['notes'][0]['text']=='Keep this note'
    assert datetime.fromisoformat(after['timestamp']) > datetime.now(timezone.utc)-timedelta(days=1)
    revision=after['revision'];data.seed('one')
    assert store.get('one','alert',row['id'])['revision']==revision


def test_reviewed_relationship_import_requires_evidence_and_scope(tmp_path):
    import networkx as nx
    from dashboard.api.src.services.store import Store
    from dashboard.api.src.services.topology import graph_for
    from scripts.import_relationships import import_relationships
    store=Store(tmp_path/'relationships.db');store.save('one','environment',{'id':'env','status':'verified'})
    g=nx.DiGraph();g.add_node('env:web',type='compute');g.add_node('env:db',type='database')
    store.save('one','snapshot',{'id':'env','graph':nx.node_link_data(g,edges='links'),'snapshot_at':'2026-11-11T10:00:00Z'})
    row={'source':'env:web','target':'env:db','relation':'queries_db','evidence':'reviewed firewall ticket 123','observed_at':'2026-11-11T10:00:00Z'}
    with pytest.raises(ValueError):import_relationships(store,'one',[row,{**row,'target':'other:db'}])
    assert store.list('one','relationship')==[]
    assert import_relationships(store,'one',[row])==1
    graph,_=graph_for(store,'live','one');assert graph.has_edge('env:web','env:db')
    assert graph.edges['env:web','env:db']['evidence']==row['evidence']
    with pytest.raises(ValueError):import_relationships(store,'two',[row])
