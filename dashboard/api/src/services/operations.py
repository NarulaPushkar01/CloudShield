"""Durable ingestion, versioned rules and explainable correlation.

SQLite is the authoritative receipt/evidence store. A transactional outbox indexes
live logs in Elasticsearch. Retries never re-run detection or reset analyst work.
"""
import hashlib
import json
import math
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
import yaml
from fastapi import HTTPException
from detection.src.engine.rule_evaluator import RuleEvaluator
from .data import ROOT, stamp
from .store import now, Conflict

DATASETS = {'cloudtrail', 'windows_events', 'vpc_flow', 'syslog', 's3_access'}
TACTICS = [
    'Reconnaissance',
    'Resource Development',
    'Initial Access',
    'Execution',
    'Persistence',
    'Privilege Escalation',
    'Defense Evasion',
    'Credential Access',
    'Discovery',
    'Lateral Movement',
    'Collection',
    'Command and Control',
    'Exfiltration',
    'Impact'
]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def put(db, store, tenant, kind, body, actor='detector', event='updated'):
    body = dict(body)
    body.pop('revision', None)
    db.execute('INSERT INTO records VALUES (?,?,?,?,1) ON CONFLICT(tenant,kind,id) DO UPDATE SET body=excluded.body, revision=records.revision+1',
               (tenant, kind, body['id'], json.dumps(body, allow_nan=False)))
    store.event(db, tenant, body['id'], event, actor, {'kind': kind})


def get(db, tenant, kind, rid):
    row = db.execute('SELECT body,revision FROM records WHERE tenant=? AND kind=? AND id=?', (tenant, kind, rid)).fetchone()
    return dict(json.loads(row['body']), revision=row['revision']) if row else None


def validate_rule(raw):
    allowed = {'id','name','description','severity','mitre_tactic','mitre_technique','condition','threshold','enabled','suppression_seconds'}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise ValueError('Rule must be an object containing only documented rule fields.')
    r = dict(raw)
    if not re.fullmatch(r'[A-Za-z0-9_-]{3,80}', str(r.get('id',''))):
        raise ValueError('Rule ID must contain 3–80 letters, digits, underscores or hyphens.')
    if not isinstance(r.get('name'), str) or not 1 <= len(r['name'].strip()) <= 240:
        raise ValueError('Provide a rule name of 1–240 characters.')
    if r.get('severity') not in ('LOW','MEDIUM','HIGH','CRITICAL'):
        raise ValueError('Choose a valid severity.')
    if r.get('mitre_tactic') not in TACTICS+['Defense Evasion'] or not re.fullmatch(r'T\d{4}(\.\d{3})?', str(r.get('mitre_technique',''))):
        raise ValueError('Provide a listed tactic and a technique ID such as T1110.001.')
    if not isinstance(r.get('description',''), str) or len(r.get('description','')) > 10000:
        raise ValueError('Description is too long.')
    condition = r.get('condition')
    if not isinstance(condition, dict) or not condition or len(condition) > 30 or condition.get('dataset') not in DATASETS:
        raise ValueError('Condition requires a supported dataset and at most 30 predicates.')
    for key, value in condition.items():
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]{0,100}', key):
            raise ValueError('Invalid field path.')
        if isinstance(value, dict):
            if not value or set(value) - {'in','gte'}:
                raise ValueError('Supported predicate operators: in, gte.')
            if 'in' in value and (not isinstance(value['in'],list) or not 1 <= len(value['in']) <= 100 or any(not isinstance(v,(str,int,float,bool)) for v in value['in'])):
                raise ValueError('in requires 1–100 scalar values.')
            if 'gte' in value and (type(value['gte']) not in (int,float) or not math.isfinite(value['gte'])):
                raise ValueError('gte requires a finite number.')
        elif not isinstance(value, (str,int,float,bool)):
            raise ValueError('Predicates require scalar values or operator objects.')
    threshold = r.get('threshold', {'field':'source.ip','count':1,'time_window_seconds':60})
    if not isinstance(threshold,dict) or set(threshold) - {'field','count','time_window_seconds'}:
        raise ValueError('Invalid threshold fields.')
    threshold = {'field':'source.ip','count':1,'time_window_seconds':60, **threshold}
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]{0,100}', str(threshold['field'])):
        raise ValueError('Invalid threshold grouping field.')
    for field, low, high in [('count',1,10000),('time_window_seconds',1,86400)]:
        if type(threshold[field]) is not int or not low <= threshold[field] <= high:
            raise ValueError(f'{field} must be {low}–{high}.')
    r['threshold'] = threshold
    r.setdefault('enabled', True)
    r.setdefault('suppression_seconds', threshold['time_window_seconds'])
    if type(r['enabled']) is not bool or type(r['suppression_seconds']) is not int or not 1 <= r['suppression_seconds'] <= 86400:
        raise ValueError('enabled must be boolean; suppression_seconds must be 1–86400.')
    digest(r)  # reject NaN/Infinity anywhere
    return r


def risk(rule, asset, count, distinct_rules):
    factors = [
        {'factor':'Rule severity', 'points':{'LOW':15,'MEDIUM':30,'HIGH':50,'CRITICAL':65}[rule['severity']], 'evidence':rule['severity']},
        {'factor':'Asset criticality', 'points':{'CRITICAL':15,'HIGH':10,'MEDIUM':5}.get((asset or {}).get('criticality'),0), 'evidence':(asset or {}).get('criticality','UNKNOWN')},
        {'factor':'Public exposure', 'points':5 if (asset or {}).get('is_internet_facing') else 0, 'evidence':'inventory public exposure' if (asset or {}).get('is_internet_facing') else 'not established'},
        {'factor':'Matching event volume', 'points':min(10,max(0,count-1)*2), 'evidence':f'{count} matching events'},
        {'factor':'Corroborating rules', 'points':min(15,max(0,distinct_rules-1)*5), 'evidence':f'{distinct_rules} distinct rules in correlation group'},
    ]
    return {'score':min(100,sum(f['points'] for f in factors)), 'model':'context-v1', 'factors':factors,
            'explanation':'Capped sum of documented factors; not an attack probability. Unknown inventory adds no points.'}


class Operations:
    def __init__(self, store, mode, data=None):
        self.store, self.mode, self.data = store, mode, data
        with store.connect() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS ingest_sources (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, environment TEXT NOT NULL,
                name TEXT NOT NULL, dataset TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1,
                stale_seconds INTEGER NOT NULL DEFAULT 300, created TEXT NOT NULL, heartbeat REAL, last_event REAL,
                accepted INTEGER DEFAULT 0, duplicates INTEGER DEFAULT 0, rejected INTEGER DEFAULT 0, late INTEGER DEFAULT 0,
                dropped INTEGER DEFAULT 0, lag REAL, revision INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS event_tombstones (tenant TEXT NOT NULL,id TEXT NOT NULL,fingerprint TEXT NOT NULL,PRIMARY KEY(tenant,id));
            CREATE TABLE IF NOT EXISTS ingest_events (tenant TEXT NOT NULL, id TEXT NOT NULL, source TEXT NOT NULL,
                received REAL NOT NULL, event_time REAL NOT NULL, fingerprint TEXT NOT NULL, body TEXT NOT NULL,
                PRIMARY KEY(tenant,id));
            CREATE INDEX IF NOT EXISTS ingest_source_time ON ingest_events(source,received);
            CREATE TABLE IF NOT EXISTS detection_matches (tenant TEXT NOT NULL, scope TEXT NOT NULL, event_id TEXT NOT NULL,
                event_time REAL NOT NULL, PRIMARY KEY(tenant,scope,event_id));
            CREATE INDEX IF NOT EXISTS detection_match_time ON detection_matches(tenant,scope,event_time);
            CREATE TABLE IF NOT EXISTS detection_state (tenant TEXT NOT NULL, scope TEXT NOT NULL, watermark REAL NOT NULL,
                fired_at REAL, alert_id TEXT, PRIMARY KEY(tenant,scope));
            CREATE TABLE IF NOT EXISTS rule_versions (tenant TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL,
                body TEXT NOT NULL, actor TEXT NOT NULL, created TEXT NOT NULL, PRIMARY KEY(tenant,id,version));
            CREATE TABLE IF NOT EXISTS alert_evidence (tenant TEXT NOT NULL, alert_id TEXT NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY(tenant,alert_id,event_id));
            CREATE TABLE IF NOT EXISTS telemetry_outbox (tenant TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, next_try REAL NOT NULL DEFAULT 0, error TEXT,
                PRIMARY KEY(tenant,id));
            ''')

    def catalog(self, tenant):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for path in sorted((ROOT/'detection/rules').glob('*.yml')):
                try:
                    raw=validate_rule(yaml.safe_load(path.read_text()))
                    existing=get(db,tenant,'rule',raw['id'])
                    if not existing:
                        raw.update(version=1,updated_at=now(),updated_by='rule catalog')
                        put(db,self.store,tenant,'rule',raw,event='rule_initialized')
                        db.execute('INSERT OR IGNORE INTO rule_versions VALUES (?,?,?,?,?,?)',(tenant,raw['id'],1,json.dumps(raw),'system',now()))
                    elif (raw.get('name')!=existing.get('name') or 
                          raw.get('threshold')!=existing.get('threshold') or 
                          raw.get('condition')!=existing.get('condition') or 
                          raw.get('severity')!=existing.get('severity') or
                          raw.get('mitre_technique')!=existing.get('mitre_technique')):
                        ver=existing.get('version',1)+1
                        raw.update(version=ver,updated_at=now(),updated_by='rule catalog sync')
                        put(db,self.store,tenant,'rule',raw,event='rule_updated')
                        db.execute('INSERT INTO rule_versions VALUES (?,?,?,?,?,?)',(tenant,raw['id'],ver,json.dumps(raw),'system',now()))
                except Exception:
                    pass
            return [dict(json.loads(r['body']),revision=r['revision']) for r in db.execute("SELECT body,revision FROM records WHERE tenant=? AND kind='rule' ORDER BY id",(tenant,))]

    def save_rule(self, tenant, raw, actor, revision=None):
        rule = validate_rule(raw)
        self.catalog(tenant)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            old = get(db,tenant,'rule',rule['id'])
            if (old and revision != old['revision']) or (not old and revision is not None):
                raise Conflict('Rule changed or already exists. Reload the catalog.')
            rule.update(version=old['version']+1 if old else 1,updated_at=now(),updated_by=actor)
            put(db,self.store,tenant,'rule',rule,actor,'rule_version_published')
            db.execute('INSERT INTO rule_versions VALUES (?,?,?,?,?,?)',(tenant,rule['id'],rule['version'],json.dumps(rule),actor,now()))
        return self.store.get(tenant,'rule',rule['id'])

    def source(self, tenant, name, environment, dataset, stale_seconds, actor):
        env = self.store.get(tenant,'environment',environment)
        if not env or env['status'] in ('archived','inactive'):
            raise ValueError('Select an available environment first.')
        sid, token = 'src-'+secrets.token_hex(8), secrets.token_urlsafe(40)
        with self.store.connect() as db:
            db.execute('INSERT INTO ingest_sources(id,tenant,environment,name,dataset,token_hash,stale_seconds,created) VALUES (?,?,?,?,?,?,?,?)',
                       (sid,tenant,environment,name,dataset,hashlib.sha256(token.encode()).hexdigest(),stale_seconds,now()))
            self.store.event(db,tenant,sid,'source_enrolled',actor,{'dataset':dataset,'environment_id':environment})
        return {'id':sid,'token':token,'message':'Save this credential in a local secret file. It is shown only once.'}

    def authenticate(self, token):
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM ingest_sources WHERE token_hash=? AND enabled=1',(hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if not row: raise HTTPException(401,'Invalid or disabled ingestion credential.')
        env = self.store.get(row['tenant'],'environment',row['environment'])
        if not env or env['status'] in ('archived','inactive'):
            raise HTTPException(403,'Source environment is unavailable.')
        return dict(row)

    def change_source(self, tenant, sid, revision, enabled, rotate, actor):
        token = secrets.token_urlsafe(40) if rotate else None
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM ingest_sources WHERE id=? AND tenant=?',(sid,tenant)).fetchone()
            if not row: raise HTTPException(404,'Source not found.')
            if row['revision'] != revision: raise Conflict('Source changed. Refresh first.')
            db.execute('UPDATE ingest_sources SET enabled=?,token_hash=?,revision=revision+1 WHERE id=?',
                       (enabled if enabled is not None else row['enabled'],hashlib.sha256(token.encode()).hexdigest() if token else row['token_hash'],sid))
            self.store.event(db,tenant,sid,'source_credentials_rotated' if rotate else 'source_state_changed',actor,{})
        return {'id':sid,'token':token,'revision':revision+1}

    def normalize(self, source, raw, received):
        if not isinstance(raw,dict): raise ValueError('Event must be a JSON object.')
        if len(json.dumps(raw,allow_nan=False).encode()) > 65536: raise ValueError('Event exceeds 64 KiB.')
        event=raw.get('event',{})
        if not isinstance(event,dict): raise ValueError('event must be an object.')
        original=raw.get('id') or event.get('id')
        if not isinstance(original,str) or not 1 <= len(original) <= 256: raise ValueError('Provide a stable string id of 1–256 characters.')
        timestamp=stamp(raw.get('@timestamp') or raw.get('timestamp'))
        epoch=datetime.fromisoformat(timestamp).timestamp()
        if epoch > received+300: raise ValueError('Event timestamp is more than five minutes in the future.')
        action=event.get('action') or raw.get('event_action')
        if not isinstance(action,str) or not 1 <= len(action) <= 256: raise ValueError('event.action is required (1–256 characters).')
        dataset=event.get('dataset') or raw.get('dataset') or source['dataset']
        if dataset != source['dataset']: raise ValueError('Dataset does not match the enrolled source.')
        for name in ('source','destination','host','aws','network'):
            if raw.get(name) is not None and not isinstance(raw[name],dict): raise ValueError(f'{name} must be an object.')
        if raw.get('asset_id') is not None and (not isinstance(raw['asset_id'],str) or len(raw['asset_id'])>512): raise ValueError('asset_id must be a string of at most 512 characters.')
        doc=json.loads(json.dumps(raw,allow_nan=False))
        identity=digest([source['tenant'],source['environment'],source['id'],original])
        doc.update(id=identity,original_event_id=original,tenant_id=source['tenant'],environment_id=source['environment'],
                   source_id=source['id'],timestamp=timestamp,simulation=self.mode=='demo',data_source='authenticated ingestion')
        endpoint=next((e for e in self.store.list(source['tenant'],'endpoint') if e['source_id']==source['id']),None)
        if endpoint:
            doc['host']={'id':endpoint['id'],'name':endpoint['hostname'],'os':{'type':endpoint['os']}}
            doc['agent']={'id':endpoint['id'],'type':'cloudshield-vm'}
            doc['asset_id']=endpoint['id'];doc['endpoint_id']=endpoint['id']
        doc['ecs']={'version':'8.11.0'}
        doc['@timestamp']=timestamp
        doc['event']={**event,'id':identity,'action':action,'dataset':dataset,'outcome':event.get('outcome',raw.get('outcome','unknown')),'ingested':datetime.fromtimestamp(received,timezone.utc).isoformat()}
        if doc['event']['outcome'] not in ('success','failure','unknown'): raise ValueError('Invalid event outcome.')
        if isinstance(doc.get('user'),str): doc['user']={'name':doc['user']}
        if doc.get('user') is not None and not isinstance(doc['user'],dict): raise ValueError('user must be an object or name.')
        import ipaddress
        for key in ('source','destination'):
            ip=(doc.get(key) or {}).get('ip')
            if ip: doc[key]['ip']=str(ipaddress.ip_address(ip))
        # Preserve an exact JSON representation, separate from trusted scope and normalization.
        doc['raw_event_json']=json.dumps(raw,sort_keys=True,separators=(',', ':'),allow_nan=False)
        doc['raw_sha256']=hashlib.sha256(doc['raw_event_json'].encode()).hexdigest()
        return doc,epoch

    def ingest(self, source, events, dropped=0, assets=None, heartbeat=True):
        tenant=source['tenant']; self.catalog(tenant)
        evaluator=RuleEvaluator(); received=time.time()
        accepted=duplicates=late=0; errors=[]; alert_ids=set(); normalized=[]
        for i, raw in enumerate(events):
            try:
                doc,epoch=self.normalize(source,raw,received)
                normalized.append((epoch,i,doc))
            except (ValueError,TypeError,HTTPException,OverflowError) as e:
                errors.append({'index':i,'error':e.detail if isinstance(e,HTTPException) else str(e)})
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            # Recheck credential after acquiring the write lock (revocation races fail closed).
            current=db.execute('SELECT enabled,token_hash FROM ingest_sources WHERE id=?',(source['id'],)).fetchone()
            env=get(db,tenant,'environment',source['environment'])
            if not current or not current['enabled'] or current['token_hash']!=source['token_hash'] or not env or env['status'] in ('inactive','archived'):
                raise HTTPException(403,'Source changed; refresh its credential and environment.')
            rules=[json.loads(r['body']) for r in db.execute("SELECT body FROM records WHERE tenant=? AND kind='rule'",(tenant,))]
            exceptions=[json.loads(r['body']) for r in db.execute("SELECT body FROM records WHERE tenant=? AND kind='exception'",(tenant,))]
            for epoch,i,doc in sorted(normalized):
                previous=db.execute('SELECT fingerprint FROM ingest_events WHERE tenant=? AND id=? UNION ALL SELECT fingerprint FROM event_tombstones WHERE tenant=? AND id=? LIMIT 1',(tenant,doc['id'],tenant,doc['id'])).fetchone()
                if previous:
                    if previous['fingerprint']!=doc['raw_sha256']:
                        errors.append({'index':i,'error':'Event ID already exists with different content.'})
                    else: duplicates+=1
                    continue
                db.execute('INSERT INTO ingest_events VALUES (?,?,?,?,?,?,?)',(tenant,doc['id'],source['id'],received,epoch,doc['raw_sha256'],json.dumps(doc)))
                if self.mode=='demo':
                    put(db,self.store,tenant,'log',doc,'collector','event_received')
                else:
                    db.execute('INSERT INTO telemetry_outbox(tenant,id,body) VALUES (?,?,?)',(tenant,doc['id'],json.dumps(doc)))
                accepted+=1

                for rule in rules:
                    if not rule['enabled'] or not evaluator.evaluate_condition(doc,rule['condition']): continue
                    value=evaluator.field(doc,rule['threshold']['field'])
                    if value is None:
                        value=evaluator.field(doc,'source.ip') or evaluator.field(doc,'user.name') or evaluator.field(doc,'host.name') or 'local'
                    if value is None or isinstance(value,(dict,list)): continue
                    if any(e['enabled'] and e['expires_at']>now() and e['rule_id']==rule['id'] and e['environment_id']==source['environment'] and e['field']==rule['threshold']['field'] and e['value']==str(value) for e in exceptions):
                        self.store.event(db,tenant,doc['id'],'detection_excepted','detector',{'rule_id':rule['id']})
                        continue
                    scope=digest([source['environment'],rule['id'],rule['version'],str(value)])
                    state=db.execute('SELECT * FROM detection_state WHERE tenant=? AND scope=?',(tenant,scope)).fetchone()
                    watermark=max(epoch,state['watermark'] if state else epoch)
                    window=rule['threshold']['time_window_seconds']
                    if epoch < watermark-window:
                        late+=1
                        continue
                    db.execute('INSERT INTO detection_state(tenant,scope,watermark) VALUES (?,?,?) ON CONFLICT(tenant,scope) DO UPDATE SET watermark=excluded.watermark',(tenant,scope,watermark))
                    db.execute('DELETE FROM detection_matches WHERE tenant=? AND scope=? AND event_time<?',(tenant,scope,watermark-window))
                    db.execute('INSERT INTO detection_matches VALUES (?,?,?,?)',(tenant,scope,doc['id'],epoch))
                    matches=db.execute('SELECT event_id FROM detection_matches WHERE tenant=? AND scope=? ORDER BY event_time,event_id',(tenant,scope)).fetchall()
                    if len(matches)<rule['threshold']['count']: continue
                    old=get(db,tenant,'alert',state['alert_id']) if state and state['alert_id'] else None
                    merge=old and state['fired_at'] is not None and watermark-state['fired_at']<rule['suppression_seconds']
                    rid=old['id'] if merge else 'ALT-'+digest([tenant,scope,doc['id']])[:20].upper()
                    ids=list(dict.fromkeys((old.get('evidence',{}).get('log_ids',[]) if merge else [])+[m['event_id'] for m in matches]))
                    # Evidence associations are stored separately and are not truncated by the UI limit.
                    for lid in ids:
                        db.execute('INSERT OR IGNORE INTO alert_evidence VALUES (?,?,?)',(tenant,rid,lid))
                    total=db.execute('SELECT count(*) FROM alert_evidence WHERE tenant=? AND alert_id=?',(tenant,rid)).fetchone()[0]
                    entity=doc.get('asset_id') or evaluator.field(doc,'user.name') or evaluator.field(doc,'source.ip') or str(value)
                    correlation_id='COR-'+digest([tenant,source['environment'],entity,int(epoch//900)])[:20]
                    correlation=get(db,tenant,'correlation',correlation_id) or {'id':correlation_id,'entity':entity,'environment_id':source['environment'],'alert_ids':[],'rule_ids':[],'first_seen':doc['timestamp']}
                    correlation['alert_ids']=list(dict.fromkeys(correlation['alert_ids']+[rid]))
                    correlation['rule_ids']=list(dict.fromkeys(correlation['rule_ids']+[rule['id']]))
                    correlation['last_seen']=max(correlation.get('last_seen',doc['timestamp']),doc['timestamp'])
                    put(db,self.store,tenant,'correlation',correlation,event='correlation_updated')
                    asset=(assets or {}).get(doc.get('asset_id'))
                    scoring=risk(rule,asset,total,len(correlation['rule_ids']))
                    body=old if merge else evaluator._create_alert(doc,rule)
                    body.update(id=rid,alert_id=rid,kind='detection',environment_id=source['environment'],source_id=source['id'],
                                risk_score=scoring['score'],risk_source='context-v1',risk_explanation=scoring['explanation'],risk_factors=scoring['factors'],
                                correlation_id=correlation_id,last_seen=max(body.get('last_seen',doc['timestamp']),doc['timestamp']),data_source='authenticated ingestion',simulation=self.mode=='demo')
                    body.setdefault('owner',None); body.setdefault('disposition',None)
                    body['evidence']={'log_ids':ids[:500],'matched_event_count':total,'condition':rule['condition'],'rule_version':rule['version'],
                                      'rule_snapshot':{k:v for k,v in rule.items() if k!='revision'},'group_field':rule['threshold']['field'],'group_value':str(value),'complete_evidence_url':f'/api/alerts/{rid}/evidence'}
                    put(db,self.store,tenant,'alert',body,event='detection_correlated' if merge else 'detection_created')
                    if not merge: db.execute('UPDATE detection_state SET fired_at=?,alert_id=? WHERE tenant=? AND scope=?',(watermark,rid,tenant,scope))
                    alert_ids.add(rid)
            db.execute('UPDATE ingest_sources SET heartbeat=CASE WHEN ? THEN ? ELSE heartbeat END,last_event=NULLIF(MAX(COALESCE(last_event,0),COALESCE(?,0)),0),accepted=accepted+?,duplicates=duplicates+?,rejected=rejected+?,late=late+?,dropped=dropped+?,lag=COALESCE(?,lag) WHERE id=?',
                       (heartbeat,received,max((x[0] for x in normalized),default=None) if accepted else None,accepted,duplicates,len(errors),late,dropped,max(0,received-max(x[0] for x in normalized)) if accepted else None,source['id']))
        return {'accepted':accepted,'duplicates':duplicates,'rejected':len(errors),'late_rule_matches':late,'errors':errors,'alert_ids':sorted(alert_ids),'durable':True,'indexed':self.mode=='demo'}

    def health(self, tenant):
        with self.store.connect() as db:
            sources=[]
            for row in db.execute('SELECT * FROM ingest_sources WHERE tenant=? ORDER BY name',(tenant,)):
                r=dict(row); r.pop('token_hash')
                r['status']='disabled' if not r['enabled'] else 'waiting' if r['heartbeat'] is None else 'stale' if time.time()-r['heartbeat']>r['stale_seconds'] else 'active'
                r['events_last_minute']=db.execute('SELECT count(*) FROM ingest_events WHERE source=? AND received>?',(r['id'],time.time()-60)).fetchone()[0]
                r['events_per_second']=round(r['events_last_minute']/60,3)
                r['last_received_at']=datetime.fromtimestamp(r['heartbeat'],timezone.utc).isoformat() if r['heartbeat'] else None
                r['last_event_at']=datetime.fromtimestamp(r['last_event'],timezone.utc).isoformat() if r['last_event'] else None
                r['telemetry_status']='no events' if r['last_event'] is None else 'stale' if time.time()-r['last_event']>r['stale_seconds'] else 'fresh'
                sources.append(r)
            pending=db.execute('SELECT count(*),max(attempts) FROM telemetry_outbox WHERE tenant=?',(tenant,)).fetchone()
        return {'items':sources,'pending_index':pending[0],'max_index_attempts':pending[1] or 0,'mode':self.mode,'checked_at':now()}

    def maintain(self):
        # Serialized by the existing single worker. Never dispatch cloud response actions here.
        with self.store.connect() as db:
            sources=[dict(r) for r in db.execute('SELECT * FROM ingest_sources WHERE enabled=1')]
            for source in sources:
                stale=time.time()-(source['heartbeat'] or datetime.fromisoformat(source['created']).timestamp())>source['stale_seconds']
                previous=get(db,source['tenant'],'source_warning',source['id'])
                status='disconnected' if stale else 'healthy'
                if (stale or previous) and (not previous or previous['status']!=status):
                    put(db,self.store,source['tenant'],'source_warning',{'id':source['id'],'status':status,'name':source['name'],'timestamp':now()},event='source_'+status)
            # Prune relative to each group's event-time watermark, never the wall clock.
            # This preserves historical backfills split across multiple collector batches.
            db.execute('DELETE FROM detection_matches WHERE EXISTS (SELECT 1 FROM detection_state s WHERE s.tenant=detection_matches.tenant AND s.scope=detection_matches.scope AND detection_matches.event_time<s.watermark-86400)')
        if self.mode!='live' or not self.data or not self.data.client: return
        with self.store.connect() as db:
            rows=db.execute('SELECT * FROM telemetry_outbox WHERE next_try<=? ORDER BY next_try LIMIT 100',(time.time(),)).fetchall()
        deadline=time.monotonic()+2
        for row in rows:
            if time.monotonic()>deadline: break
            try:
                self.data.client.index(index=os.getenv('ES_INDEX_LOGS','siem-logs'),id=digest([row['tenant'],row['id']]),document=json.loads(row['body']))
            except Exception:
                with self.store.connect() as db:
                    db.execute('UPDATE telemetry_outbox SET attempts=attempts+1,next_try=?,error=? WHERE tenant=? AND id=?',(time.time()+min(300,2**min(row['attempts']+1,8)),'Index delivery failed; check Elasticsearch availability and mapping.',row['tenant'],row['id']))
                break
            else:
                with self.store.connect() as db: db.execute('DELETE FROM telemetry_outbox WHERE tenant=? AND id=?',(row['tenant'],row['id']))
