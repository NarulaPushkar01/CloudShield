"""Ordered event-time chains. Redis holds bounded state; completion survives replay."""
import hashlib,json
from datetime import datetime
import yaml
from .data import ROOT
from .operations import put,get
from detection.src.engine.rule_evaluator import RuleEvaluator

def catalog():
    rules=[]
    for p in sorted((ROOT/'detection/sequences').glob('*.yml')):rules+=yaml.safe_load(p.read_text())
    return rules

def transition(state,rule,doc):
    state=state or {'events':[],'completed':{}}
    if doc['id'] in state['completed']:return state,state['completed'][doc['id']]
    if doc['id'] in state.get('seen',{}):return state,None
    epoch=datetime.fromisoformat(doc['timestamp']).timestamp();watermark=max(epoch,state.get('watermark',epoch));state['watermark']=watermark
    state['events']=[e for e in state['events'] if e['time']>=watermark-rule['window_seconds']]
    if epoch<watermark-rule['window_seconds']:return state,None
    evaluator=RuleEvaluator()
    matched=[i for i,step in enumerate(rule['steps']) if evaluator.evaluate_condition(doc,step)]
    if not matched:return state,None
    state['seen']={k:t for k,t in state.get('seen',{}).items() if t>=watermark-rule['window_seconds']}
    state['seen'][doc['id']]=epoch
    state['seen']=dict(list(state['seen'].items())[-2000:])
    state['events'].append({'id':doc['id'],'time':epoch,'steps':matched})
    state['events']=sorted(state['events'],key=lambda e:(e['time'],e['id']))[-1000:]
    evidence=[];index=0
    for e in state['events']:
        if index in e['steps']:
            evidence.append(e['id']);index+=1
            if index==len(rule['steps']):break
    if index<len(rule['steps']):return state,None
    result={'ids':evidence,'rule_id':rule['id']}
    state['completed'][doc['id']]=result
    state['completed']=dict(list(state['completed'].items())[-100:])
    used=set(evidence);state['events']=[e for e in state['events'] if e['id'] not in used]
    return state,result

class Sequences:
    def __init__(self,store,redis):self.store,self.redis=store,redis
    def process(self,doc):
        from redis.exceptions import WatchError
        alerts=[]
        for rule in catalog():
            entity=RuleEvaluator.field(doc,rule['group_by'])
            if not entity or entity=='unknown':continue
            scope=[doc['tenant_id'],doc['environment_id'],rule['id'],entity]
            key='cloudshield:chain:'+hashlib.sha256(json.dumps(scope).encode()).hexdigest()
            result=None
            for attempt in range(8):
                with self.redis.pipeline() as pipe:
                    try:
                        pipe.watch(key);raw=pipe.get(key);state=json.loads(raw) if raw else None
                        state,result=transition(state,rule,doc)
                        pipe.multi();pipe.set(key,json.dumps(state),ex=max(86400,rule['window_seconds']*4));pipe.execute();break
                    except WatchError:
                        if attempt==7:raise
            if result:
                rid='CHAIN-'+hashlib.sha256(json.dumps([scope,result['ids']]).encode()).hexdigest()[:20]
                with self.store.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    if not get(db,doc['tenant_id'],'alert',rid):
                        body={'id':rid,'alert_id':rid,'rule_id':rule['id'],'rule_name':rule['name'],'severity':rule['severity'],'mitre_tactic':rule['mitre_tactic'],'mitre_technique':rule['mitre_technique'],'timestamp':doc['timestamp'],'status':'NEW','kind':'detection','owner':None,'notes':[],'environment_id':doc['environment_id'],'source_id':doc['source_id'],'asset_id':doc.get('asset_id'),'source_ip':doc.get('source',{}).get('ip'),'target_user':entity,'simulation':doc['simulation'],'data_source':'Redis ordered correlation','risk_score':90 if rule['severity']=='CRITICAL' else 75,'risk_source':'rule severity','evidence':{'log_ids':result['ids'],'matched_event_count':len(result['ids']),'ordered_steps':rule['steps']}}
                        put(db,self.store,doc['tenant_id'],'alert',body,event='attack_chain_detected')
                        for eid in result['ids']:db.execute('INSERT OR IGNORE INTO alert_evidence VALUES (?,?,?)',(doc['tenant_id'],rid,eid))
                alerts.append(rid)
        return alerts
