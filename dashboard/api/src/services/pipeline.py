"""Durable ingress outbox -> Kafka normalized topic -> detector/Redis/ES outbox.
The source HTTP receipt is local-durable, not a claim of broker or index completion.
"""
import json,os,time
from fastapi import HTTPException
from .operations import digest

def initialize(store):
    with store.connect() as db:
        db.executescript('CREATE TABLE IF NOT EXISTS pipeline_receipts(tenant TEXT,id TEXT,fingerprint TEXT,PRIMARY KEY(tenant,id)); CREATE TABLE IF NOT EXISTS pipeline_outbox(tenant TEXT,id TEXT,body TEXT,PRIMARY KEY(tenant,id));')

def submit(ops,source,events,dropped=0):
    initialize(ops.store);accepted=duplicates=0;errors=[];received=time.time()
    with ops.store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        current=db.execute('SELECT enabled,token_hash FROM ingest_sources WHERE id=?',(source['id'],)).fetchone()
        if not current or not current['enabled'] or current['token_hash']!=source['token_hash']:raise HTTPException(403,'Source credential changed.')
        for index,raw in enumerate(events):
            try:doc,_=ops.normalize(source,raw,received)
            except (ValueError,TypeError,HTTPException,OverflowError) as e:
                errors.append({'index':index,'error':getattr(e,'detail',str(e))});continue
            prior=db.execute('SELECT fingerprint FROM pipeline_receipts WHERE tenant=? AND id=?',(source['tenant'],doc['id'])).fetchone()
            if prior:
                if prior['fingerprint']!=doc['raw_sha256']:errors.append({'index':index,'error':'Event ID content conflict.'})
                else:duplicates+=1
                continue
            envelope={'tenant':source['tenant'],'source_id':source['id'],'credential_hash':source['token_hash'],'document':doc}
            db.execute('INSERT INTO pipeline_receipts VALUES (?,?,?)',(source['tenant'],doc['id'],doc['raw_sha256']))
            db.execute('INSERT INTO pipeline_outbox VALUES (?,?,?)',(source['tenant'],doc['id'],json.dumps(envelope)))
            accepted+=1
        db.execute('UPDATE ingest_sources SET heartbeat=?,rejected=rejected+?,duplicates=duplicates+?,dropped=dropped+? WHERE id=?',(received,len(errors),duplicates,dropped,source['id']))
    return {'accepted':accepted,'duplicates':duplicates,'rejected':len(errors),'errors':errors,'durable':True,'indexed':False,'alert_ids':[],'delivery':'queued for Kafka detection'}

def dispatch(store,producer):
    with store.connect() as db:rows=db.execute('SELECT * FROM pipeline_outbox ORDER BY rowid LIMIT 100').fetchall()
    for row in rows:
        envelope=json.loads(row['body']);doc=envelope['document']
        producer.send('siem.logs.normalized',key=(doc['tenant_id']+':'+doc['environment_id']).encode(),value=envelope).get(timeout=20)
        with store.connect() as db:db.execute('DELETE FROM pipeline_outbox WHERE tenant=? AND id=?',(row['tenant'],row['id']))
    return len(rows)

def consume(ops,envelope,sequences,producer):
    with ops.store.connect() as db:source=db.execute('SELECT * FROM ingest_sources WHERE id=? AND tenant=?',(envelope['source_id'],envelope['tenant'])).fetchone()
    if not source:raise ValueError('Unknown enrolled source in queue.')
    doc=envelope['document']
    if doc['tenant_id']!=source['tenant'] or doc['environment_id']!=source['environment']:raise ValueError('Invalid queue scope.')
    # A revoked source must not create new detections after revocation. Record a durable discard.
    if not source['enabled'] or source['token_hash']!=envelope['credential_hash']:
        ops.store.save(source['tenant'],'pipeline_discard',{'id':doc['id'],'reason':'Source disabled or rotated before processing'},event='queued_event_discarded');return
    result=ops.ingest(dict(source),[json.loads(doc['raw_event_json'])],heartbeat=False)
    if result['rejected']:raise ValueError('Queued event normalization failed; offset retained for operator review.')
    with ops.store.connect() as db:stored=db.execute('SELECT body FROM ingest_events WHERE tenant=? AND id=?',(source['tenant'],doc['id'])).fetchone()
    canonical=json.loads(stored['body'])
    ids=set(result['alert_ids'])|set(sequences.process(canonical))
    # Include prior event-linked alerts on replay; a crash before publish cannot lose notification.
    with ops.store.connect() as db:ids.update(r[0] for r in db.execute('SELECT alert_id FROM alert_evidence WHERE tenant=? AND event_id=?',(source['tenant'],doc['id'])))
    for rid in sorted(ids):
        producer.send('siem.alerts',key=source['tenant'].encode(),value={'tenant':source['tenant'],'alert_id':rid}).get(timeout=20)
