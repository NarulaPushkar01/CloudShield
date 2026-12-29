from datetime import datetime,timezone
from unittest.mock import Mock

from test_api import app,client,signin
from dashboard.api.src.services.pipeline import consume,dispatch
from dashboard.api.src.services.sequences import Sequences


def enrolled(client,name,system):
    response=client.post('/api/endpoints',json={'name':name,'hostname':name,'os':system})
    assert response.status_code==201,response.text
    return response.json()


def event(i,action='ssh_login',outcome='failure',dataset='syslog'):
    return {'id':str(i),'timestamp':datetime.now(timezone.utc).isoformat(),
            'event':{'dataset':dataset,'action':action,'outcome':outcome},
            'user':{'name':'lab'},'host':{'id':'untrusted'},'source':{'ip':'198.51.100.5'}}


def send(client,e,events):
    response=client.post('/api/ingest/events',headers={'Authorization':'Bearer '+e['token']},json={'events':events})
    assert response.status_code==200,response.text
    return response.json()


def test_three_vm_separation(client):
    signin(client)
    for name,system in [('linux1','linux'),('linux2','linux'),('win1','windows')]:
        e=enrolled(client,name,system)
        rows=[event(i,'windows_logon' if system=='windows' else 'ssh_login',dataset='windows_events' if system=='windows' else 'syslog') for i in range(5)]
        assert send(client,e,rows)['accepted']==5
        assert send(client,e,rows)['duplicates']==5
        base='/api/endpoints/'+e['id']
        assert client.get(base).json()['status']=='online'
        logs=client.get(base+'/logs').json()
        assert logs['total']==5 and {r['host']['id'] for r in logs['items']}=={e['id']}
        assert len(client.get(base+'/alerts').json()['items'])==1
    assert len(client.get('/api/endpoints').json()['items'])==3
    signin(client,'other')
    assert client.get(base+'/logs').status_code==404


def test_ordered_chain_and_replay(client,app,monkeypatch):
    import fakeredis
    signin(client)
    e=enrolled(client,'linux1','linux')
    monkeypatch.setenv('CLOUDSHIELD_PIPELINE','kafka')
    rows=[event(1),event(2,outcome='success'),event(3,'sudo_command','success')]
    assert send(client,e,rows)['accepted']==3
    assert send(client,e,rows)['duplicates']==3
    producer=Mock()
    assert dispatch(app.state.store,producer)==3
    envelopes=[call.kwargs['value'] for call in producer.send.call_args_list]
    sequences=Sequences(app.state.store,fakeredis.FakeRedis())
    for envelope in envelopes*2:
        consume(app.state.operations,envelope,sequences,producer)
    chains=client.get('/api/attack-chains').json()['detections']
    assert len(chains)==1
    assert client.get('/api/alerts/'+chains[0]['id']+'/evidence').json()['total']==3


def test_validation_matches_stored_evidence(client):
    from datetime import timedelta
    signin(client)
    e = enrolled(client, 'linux1', 'linux')
    start = (datetime.now(timezone.utc)-timedelta(minutes=1)).isoformat()
    send(client, e, [event(i) for i in range(5)])
    payload = {'endpoint_id': e['id'], 'tool': 'Atomic Red Team', 'technique': 'T1110.001',
               'rule_id': 'RULE-VM-LINUX', 'start': start,
               'end': datetime.now(timezone.utc).isoformat(), 'output': 'Synthetic test fixture'}
    response = client.post('/api/validation', json=payload)
    assert response.status_code == 201, response.text
    assert response.json()['result'] == 'detection_observed'
    assert 'output' not in response.json()
    payload['rule_id'] = 'missing'
    assert client.post('/api/validation',json=payload).json()['result'] == 'not_observed'
