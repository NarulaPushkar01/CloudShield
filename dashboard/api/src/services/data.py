"""Explicit demo or live data. Search failures never become sample results."""
import json
import ipaddress
import os
import shlex
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
from fastapi import HTTPException
from .store import now

ROOT = Path(__file__).resolve().parents[4]
FIELDS = {'outcome':'outcome','event.outcome':'outcome','dataset':'dataset','event.dataset':'dataset',
          'source_ip':'source_ip','source.ip':'source_ip','user':'user','event_action':'event_action','event.action':'event_action'}
ES_FIELDS = {'outcome':'event.outcome','dataset':'event.dataset','source_ip':'source.ip','user':'user.name','event_action':'event.action'}


def parse_query(q):
    if not q or q.strip() == '*':
        return []
    try:
        tokens = shlex.split(q)
    except ValueError:
        raise HTTPException(422, 'Unclosed quote in query.')
    clauses = []
    for t in tokens:
        if t == 'AND':
            continue
        if t in ('OR','NOT') or any(c in t for c in '(){}[]*?'):
            raise HTTPException(422, 'Use text terms or field:value joined by spaces/AND. OR, NOT and wildcards are not supported.')
        if ':' in t:
            field, value = t.split(':',1)
            if field not in FIELDS or not value:
                raise HTTPException(422, 'Unsupported search field. Use outcome, dataset, source_ip, user or event_action.')
            clauses.append((FIELDS[field], value))
        else:
            clauses.append((None, t))
    return clauses


def stamp(value):
    try:
        t = datetime.fromisoformat(value.replace('Z','+00:00'))
        if t.tzinfo is None:
            raise ValueError()
        return t.astimezone(timezone.utc).isoformat()
    except (ValueError, AttributeError):
        raise HTTPException(422, 'Timestamps must be ISO 8601 with a timezone.')


def normalize_log(raw, rid=None):
    event = raw.get('event') or {}
    source = raw.get('source') or {}
    usr = raw.get('user')
    return {**raw, 'id':raw.get('id',rid), 'timestamp':raw.get('@timestamp',raw.get('timestamp')),
            'dataset':event.get('dataset',raw.get('dataset','unknown')),
            'event_action':event.get('action',raw.get('event_action','unknown')),
            'outcome':event.get('outcome',raw.get('outcome','unknown')),
            'source_ip':source.get('ip',raw.get('source_ip')),
            'user':usr.get('name') if isinstance(usr,dict) else usr}


class DataService:
    def __init__(self, store, mode):
        self.store, self.mode = store, mode
        self.client = None
        if mode == 'live':
            from elasticsearch import Elasticsearch
            host = os.getenv('ELASTICSEARCH_HOST','https://elasticsearch:9200')
            lab=os.getenv('CLOUDSHIELD_LAB_HTTP')=='true' and host=='http://elasticsearch:9200'
            if not host.startswith('https://') and not lab:raise RuntimeError('Live Elasticsearch requires HTTPS.')
            key=os.getenv('ELASTICSEARCH_API_KEY')
            if not key and not lab:raise RuntimeError('Set ELASTICSEARCH_API_KEY for live mode.')
            self.client=Elasticsearch(host,**({'api_key':key} if key else {}),ca_certs=os.getenv('ELASTICSEARCH_CA_CERT') or None,request_timeout=10,max_retries=0)

    def seed(self, tenant):
        if self.mode != 'demo':
            return
        if self.store.get(tenant,'setting','demo-seeded'):
            if not self.store.get(tenant,'setting','presentation-fixtures-v5'):
                anchor=datetime.now(timezone.utc)-timedelta(hours=3)
                for kind in ('alerts','logs'):
                    for i,sample in enumerate(json.loads((ROOT/'shared/mock_data'/f'demo_{kind}.json').read_text())):
                        current=self.store.get(tenant,kind[:-1],sample['id'])
                        if not current: continue
                        current['timestamp']=(anchor+timedelta(minutes=i*10)).isoformat()
                        if kind=='alerts':
                            for key in ('rule_name','description','risk_source','risk_explanation','asset_id'):
                                if key in sample: current[key]=sample[key]
                        self.store.save(tenant,kind[:-1],current,event='demo_sample_refreshed',expected=current['revision'])
                self.store.save(tenant,'setting',{'id':'presentation-fixtures-v5','timestamp':now()},event='demo_presentation_migrated')
            return
        # CLI/startup is the only seed entry point; the marker prevents deleted records reappearing.
        anchor=datetime.now(timezone.utc)-timedelta(hours=3)
        for kind in ('alerts','logs'):
            for i,row in enumerate(json.loads((ROOT/'shared/mock_data'/f'demo_{kind}.json').read_text())):
                row['timestamp']=(anchor+timedelta(minutes=i*10)).isoformat()
                if kind=='alerts':
                    row.update(risk_source='sample_priority',risk_explanation='Curated sample case priority; not an attack probability.')
                if kind == 'alerts':
                    row.update(owner=None,disposition=None,kind='detection',asset_id=row.get('asset_id') or row.get('target_resource'))
                self.store.save(tenant,kind[:-1],row,event='demo_record_loaded')
        self.store.save(tenant,'setting',{'id':'demo-seeded','timestamp':now()},event='demo_initialized')
        self.store.save(tenant,'setting',{'id':'presentation-fixtures-v5','timestamp':now()},event='demo_presentation_initialized')

    def meta(self, **extras):
        return {'mode':self.mode, 'source':'demo fixtures' if self.mode=='demo' else 'Elasticsearch',
                'generated_at':now(), **extras}

    def es(self, **kwargs):
        try:
            return self.client.search(**kwargs)
        except Exception:
            raise HTTPException(503,'Live telemetry is unavailable. Check the service logs and Elasticsearch connection.')

    def logs(self, tenant, q='*', dataset=None, start=None, end=None, size=100, offset=0):
        clauses = parse_query(q)
        start, end = stamp(start) if start else None, stamp(end) if end else None
        if start and end and start > end:
            raise HTTPException(422,'Start time must be before end time.')
        if self.mode == 'demo':
            rows = [normalize_log(r) for r in self.store.list(tenant,'log')]
            rows = [r for r in rows if (not dataset or r['dataset']==dataset)
                    and (not start or stamp(r['timestamp'])>=start) and (not end or stamp(r['timestamp'])<=end)]
            for field,value in clauses:
                rows = [r for r in rows if (str(r.get(field,'')).casefold()==value.casefold() if field else
                    any(value.casefold() in str(r.get(k,'')).casefold() for k in ('event_action','source_ip','user','dataset','outcome')))]
            rows.sort(key=lambda r:(stamp(r['timestamp']),r['id']),reverse=True)
            total = len(rows)
            items = rows[offset:offset+size]
        else:
            filters = [{'term':{'tenant_id':tenant}}]
            if dataset:
                filters.append({'term':{'event.dataset':dataset}})
            if start or end:
                filters.append({'range':{'@timestamp':{**({'gte':start} if start else {}),**({'lte':end} if end else {})}}})
            must=[]
            for field,value in clauses:
                if field:
                    filters.append({'term':{ES_FIELDS[field]:{'value':value,'case_insensitive':field!='source_ip'}}})
                else:
                    # Literal substring over the same displayed fields as demo; query parser rejects wildcard metacharacters.
                    should=[{'wildcard':{f:{'value':f'*{value}*','case_insensitive':True}}} for f in ES_FIELDS.values() if f!='source.ip']
                    # IP mappings cannot accept wildcard queries. Add an exact IP clause only for valid addresses.
                    try: should.append({'term':{'source.ip':str(ipaddress.ip_address(value))}})
                    except ValueError: pass
                    must.append({'bool':{'should':should, 'minimum_should_match':1}})
            result=self.es(index=os.getenv('ES_INDEX_LOGS','siem-logs'),body={'query':{'bool':{'filter':filters,'must':must}},
                'from':offset,'size':size,'track_total_hits':True,'sort':[{'@timestamp':'desc'},{'event.id':'desc'}]})
            total=result['hits']['total']['value']
            items=[normalize_log(r['_source'],r['_id']) for r in result['hits']['hits']]
        return {'items':items,'total':total,'next_cursor':offset+size if offset+size<min(total,10000) else None,
                'meta':self.meta(start_time=start,end_time=end,query=q)}

    def stats(self, tenant, start=None, end=None):
        if self.mode=='demo':
            rows=self.logs(tenant,start=start,end=end,size=10000)['items']
            counts=Counter(r['dataset'] for r in rows)
            buckets=Counter(stamp(r['timestamp'])[:13]+':00:00+00:00' for r in rows)
            latest=max((stamp(r['timestamp']) for r in rows),default=None)
            return {'total_logs':len(rows),'by_dataset':dict(counts),'series':[{'time':k,'events':v} for k,v in sorted(buckets.items())],
                    'latest_event_at':latest,'meta':self.meta(start_time=start,end_time=end)}
        filters=[{'term':{'tenant_id':tenant}}]
        if start or end:
            filters.append({'range':{'@timestamp':{**({'gte':stamp(start)} if start else {}),**({'lte':stamp(end)} if end else {})}}})
        if start and end and stamp(start)>stamp(end):
            raise HTTPException(422,'Start time must be before end time.')
        r=self.es(index=os.getenv('ES_INDEX_LOGS','siem-logs'),body={'size':0,'track_total_hits':True,'query':{'bool':{'filter':filters}},
          'aggs':{'datasets':{'terms':{'field':'event.dataset','size':100}},'series':{'auto_date_histogram':{'field':'@timestamp','buckets':24}},'latest':{'max':{'field':'@timestamp','format':'strict_date_time'}}}})
        a=r['aggregations']; counts={x['key']:x['doc_count'] for x in a['datasets']['buckets']}
        if a['datasets']['sum_other_doc_count']:
            counts['other']=a['datasets']['sum_other_doc_count']
        return {'total_logs':r['hits']['total']['value'],'by_dataset':counts,'series':[{'time':x['key_as_string'],'events':x['doc_count']} for x in a['series']['buckets']],
                'latest_event_at':a['latest'].get('value_as_string'),'bucket_interval':a['series']['interval'],'meta':self.meta(start_time=start,end_time=end)}

    def alerts(self, tenant):
        # Operational cases are persisted locally; detection imports upsert by stable alert_id.
        return self.store.list(tenant,'alert')

    def log_by_id(self, tenant, lid):
        with self.store.connect() as db:
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ingest_events'").fetchone()
            if exists:
                raw=db.execute('SELECT body FROM ingest_events WHERE tenant=? AND id=?',(tenant,lid)).fetchone()
                if raw: return normalize_log(json.loads(raw['body']))
        if self.mode=='demo':
            row=self.store.get(tenant,'log',lid)
            return normalize_log(row) if row else None
        result=self.es(index=os.getenv('ES_INDEX_LOGS','siem-logs'),body={
            'size':1,'query':{'bool':{'filter':[{'term':{'tenant_id':tenant}},{'term':{'event.id':lid}}]}}})
        hits=result['hits']['hits']
        return normalize_log(hits[0]['_source'],hits[0]['_id']) if hits else None

    def collector_health(self, tenant):
        if self.mode=='demo': return {}
        try:
            r=self.es(index=os.getenv('ES_INDEX_LOGS','siem-logs'),body={'size':0,'query':{'term':{'tenant_id':tenant}},
                'aggs':{'environments':{'terms':{'field':'environment_id','size':1000},'aggs':{'latest':{'max':{'field':'event.ingested','format':'strict_date_time'}}}}}})
            result={}
            for bucket in r['aggregations']['environments']['buckets']:
                latest=bucket['latest'].get('value_as_string')
                age=(datetime.now(timezone.utc)-datetime.fromisoformat(stamp(latest))).total_seconds() if latest else None
                result[bucket['key']]={'collector_status':'active' if age is not None and 0<=age<900 else 'stale' if age is not None else 'unverified', 'last_ingested_at':latest}
            return result
        except HTTPException:
            return None
