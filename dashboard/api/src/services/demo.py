"""Repeatable, tenant-scoped demonstration using the real local rule evaluator."""
import hashlib
import json
from datetime import datetime, timezone, timedelta
from detection.src.engine.rule_parser import RuleParser
from detection.src.engine.rule_evaluator import RuleEvaluator
from .data import ROOT
from .store import now

ENV_ID = 'env-demo-lab'
RUN_ID = 'demo-attack-chain-v1'
WEB = 'i-0a1b2c3d4e5f0001'


def events(tenant, anchor=None):
    anchor = anchor or datetime.now(timezone.utc) - timedelta(minutes=6)
    specs = [('cloudtrail','ConsoleLogin','failure',WEB,{}) for _ in range(5)]
    specs += [
        ('cloudtrail','AttachUserPolicy','success','role-org-admin',{'aws':{'policy_arn':'arn:aws:iam::aws:policy/AdministratorAccess'}}),
        ('vpc_flow','network_reject','failure',WEB,{'destination':{'port':4444,'ip':'10.0.1.15'}}),
        ('windows_events','user_account_created','success',WEB,{'host':{'name':'Prod-Web-Server-01'}}),
        ('windows_events','explicit_credential_logon','unknown',WEB,{'host':{'name':'Prod-Web-Server-01'}}),
        ('s3_access','s3_rest_get_object','success','production-customer-pii-vault',{'aws':{'s3':{'bucket':'cloudshield-customer-pii-vault','sensitive':True}},'network':{'bytes':15728640}}),
        ('cloudtrail','AttachUserPolicy','success','role-org-admin',{'aws':{'policy_arn':'arn:aws:iam::aws:policy/ReadOnlyAccess'}}),
        ('vpc_flow','network_reject','failure',WEB,{'destination':{'port':443,'ip':'10.0.1.15'}}),
    ]
    result=[]
    for i,(dataset,action,outcome,asset,extra) in enumerate(specs):
        eid=f'demo-chain-log-{i+1:02}'
        stamp=(anchor+timedelta(seconds=i*12)).isoformat()
        result.append({'id':eid,'@timestamp':stamp,'timestamp':stamp,'tenant_id':tenant,'environment_id':ENV_ID,
            'event':{'id':eid,'dataset':dataset,'action':action,'outcome':outcome,'ingested':now()},
            'source':{'ip':'198.51.100.25'},'user':{'name':'demo.operator'},'asset_id':asset,
            'data_source':'demo replay','simulation':True,**extra})
    return result


def replay(store, tenant, actor):
    existing=store.get(tenant,'setting',RUN_ID)
    if existing:
        return existing
    evaluator=RuleEvaluator()
    rules=RuleParser.load_all_rules(str(ROOT/'detection/rules'))
    # Use stable IDs and insert-only writes: repeated or interrupted replay cannot reset cases/notes.
    logs=events(tenant)
    alert_ids=[]
    detections=[]
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute("SELECT body FROM records WHERE tenant=? AND kind='setting' AND id=?",(tenant,RUN_ID)).fetchone()
        if row:
            return json.loads(row['body'])
        def insert(kind, body, event):
            cursor=db.execute('INSERT OR IGNORE INTO records VALUES (?,?,?,?,1)',(tenant,kind,body['id'],json.dumps(body)))
            if cursor.rowcount:
                store.event(db,tenant,body['id'],event,actor,{'kind':kind,'simulation':True})
        insert('environment',{'id':ENV_ID,'name':'Presentation Lab · AWS','account_id':'123456789012','region':'us-east-1',
            'status':'demo','verification':'simulated','collector_status':'simulated','created_at':now(),
            'last_scan_at':now(),'demo_managed':True},'demo_environment_loaded')
        for log in logs:
            insert('log',log,'demo_event_replayed')
            for alert in evaluator.process_log(log,rules):
                rid='DEMO-'+hashlib.sha256(alert['rule_id'].encode()).hexdigest()[:10].upper()
                alert.update(id=rid,alert_id=rid,kind='detection',owner=None,disposition=None,
                    data_source='demo replay',simulation=True,created_by=actor)
                insert('alert',alert,'demo_detection_evaluated')
                alert_ids.append(rid)
                detections.append({'id':rid,'title':alert['rule_name'],'severity':alert['severity'],'technique':alert['mitre_technique']})
        result={'id':RUN_ID,'title':'Cloud intrusion investigation','created_at':now(),'simulation':True,
            'detections':detections,'log_ids':[r['id'] for r in logs],'alert_ids':alert_ids,'events_processed':len(logs),'detections_created':len(alert_ids),
            'benign_controls':2,'environment_id':ENV_ID,'asset_id':WEB,
            'message':'Sample events evaluated locally. No cloud service was contacted.'}
        insert('setting',result,'demo_walkthrough_prepared')
    return result
