"""Canonicalize one normalized ECS event before indexing. Scope comes from deployment config."""
import copy
import hashlib
import json
from datetime import datetime, timezone


def normalize(document, tenant_id, environment_id):
    if not tenant_id or not environment_id:
        raise ValueError('Trusted tenant and environment identifiers are required.')
    doc=copy.deepcopy(document)
    # Expand legacy dotted ECS keys into objects before applying trusted metadata.
    for key in list(doc):
        if '.' not in key: continue
        value=doc.pop(key); target=doc
        parts=key.split('.')
        for part in parts[:-1]: target=target.setdefault(part,{})
        target[parts[-1]]=value
    doc['tenant_id']=tenant_id
    doc['environment_id']=environment_id
    doc['@timestamp']=doc.pop('timestamp',doc.get('@timestamp'))
    if not doc['@timestamp']:
        raise ValueError('Event timestamp is required.')
    stamp=datetime.fromisoformat(str(doc['@timestamp']).replace('Z','+00:00'))
    if stamp.tzinfo is None: raise ValueError('Event occurrence time must include a timezone.')
    doc['@timestamp']=stamp.astimezone(timezone.utc).isoformat()
    event=doc.setdefault('event',{})
    identity=copy.deepcopy(doc)
    identity.get('event',{}).pop('ingested',None)
    event.setdefault('id',hashlib.sha256(json.dumps(identity,sort_keys=True,default=str).encode()).hexdigest())
    event.setdefault('dataset',doc.pop('dataset','unknown'))
    event.setdefault('action',doc.pop('event_action','unknown'))
    event.setdefault('outcome',doc.pop('outcome','unknown'))
    event['ingested']=datetime.now(timezone.utc).isoformat()
    if 'source_ip' in doc: doc.setdefault('source',{})['ip']=doc.pop('source_ip')
    if isinstance(doc.get('user'),str): doc['user']={'name':doc['user']}
    return doc
