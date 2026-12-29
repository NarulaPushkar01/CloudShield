"""P1 operations API. Session roles protect management; source tokens only ingest."""
import csv
import io
import json
import tempfile
import time
from datetime import datetime, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from ..services.auth import user, role
from ..services.operations import Operations, validate_rule, DATASETS
from ..services.store import Store, now
from ..services.data import normalize_log, stamp
from ..services.topology import graph_for

class Model(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)

class Source(Model):
    name: str=Field(min_length=1,max_length=100)
    environment_id: str=Field(min_length=1,max_length=100)
    dataset: Literal['cloudtrail','windows_events','vpc_flow','syslog','s3_access']
    stale_seconds: int=Field(default=300,ge=60,le=86400)

class LocalEnvironment(Model):
    name: str=Field(min_length=1,max_length=100)

class SourceChange(Model):
    revision: int=Field(ge=1)
    enabled: bool|None=None
    rotate: bool=False

class RuleChange(Model):
    rule: dict
    revision: int|None=Field(default=None,ge=1)

class RuleTest(Model):
    rule: dict
    events: list[dict]=Field(min_length=1,max_length=100)

class ExceptionRule(Model):
    rule_id: str=Field(max_length=80)
    environment_id: str=Field(max_length=100)
    field: str=Field(max_length=100)
    value: str=Field(min_length=1,max_length=256)
    reason: str=Field(min_length=10,max_length=2000)
    expires_at: str

class ExceptionChange(Model):
    revision: int=Field(ge=1)
    enabled: bool


def router(ops):
    api=APIRouter(prefix='/api')
    store=ops.store

    @api.get('/sources')
    def sources(u=Depends(user)):
        result=ops.health(u['tenant'])
        result['warnings']=store.list(u['tenant'],'source_warning')
        return result

    @api.post('/source-environments',status_code=201)
    def local_environment(p:LocalEnvironment,u=Depends(role('admin'))):
        import uuid
        return store.save(u['tenant'],'environment',{'id':'env-'+uuid.uuid4().hex[:12],
            'name':p.name,'provider':'onprem','account_id':'On-premises','region':'local',
            'status':'registered','verification':'not_applicable','collector_status':'unverified','created_at':now()},u['username'],'local_environment_registered')

    @api.post('/sources',status_code=201)
    def enroll(p:Source,u=Depends(role('admin'))):
        try: return ops.source(u['tenant'],p.name,p.environment_id,p.dataset,p.stale_seconds,u['username'])
        except ValueError as e: raise HTTPException(422,str(e))

    @api.patch('/sources/{sid}')
    def source_change(sid:str,p:SourceChange,u=Depends(role('admin'))):
        return ops.change_source(u['tenant'],sid,p.revision,p.enabled,p.rotate,u['username'])

    @api.post('/ingest/events')
    async def ingest(request:Request):
        auth=request.headers.get('authorization','')
        if not auth.startswith('Bearer '): raise HTTPException(401,'Use a source-scoped Bearer credential.')
        source=ops.authenticate(auth[7:])
        chunks=[]; size=0
        async for chunk in request.stream():
            size+=len(chunk)
            if size>1024*1024: raise HTTPException(413,'Ingestion batch exceeds 1 MiB.')
            chunks.append(chunk)
        try:
            payload=json.loads(b''.join(chunks))
            if not isinstance(payload,dict) or set(payload)-{'events','dropped'}: raise ValueError()
            events=payload.get('events')
            dropped=payload.get('dropped',0)
            if not isinstance(events,list) or len(events)>100 or type(dropped) is not int or not 0<=dropped<=1000000: raise ValueError()
        except (ValueError,TypeError): raise HTTPException(422,'Send {events: [up to 100 normalized events], dropped: nonnegative integer}. Empty events is a heartbeat.')
        import os
        if os.getenv('CLOUDSHIELD_PIPELINE')=='kafka':
            from ..services.pipeline import submit
            return submit(ops,source,events,dropped)
        graph,_=graph_for(store,ops.mode,source['tenant'])
        assets={}
        for nid,asset in graph.nodes(data=True):
            # Ambiguous raw IDs must never inherit another environment's classification.
            if asset.get('environment_id')==source['environment'] or (ops.mode=='demo' and asset.get('environment_id') is None):
                assets[nid]=asset
                assets.setdefault(asset.get('raw_asset_id',nid),asset)
        return ops.ingest(source,events,dropped,assets)

    @api.get('/rules')
    def rules(u=Depends(user)): return {'items':ops.catalog(u['tenant'])}

    @api.post('/rules',status_code=201)
    def publish_rule(p:RuleChange,u=Depends(role('admin'))):
        try: return ops.save_rule(u['tenant'],p.rule,u['username'],p.revision)
        except ValueError as e: raise HTTPException(422,str(e))

    @api.post('/rules/test')
    def test_rule(p:RuleTest,u=Depends(role('analyst','admin'))):
        try: rule=validate_rule(p.rule)
        except ValueError as e: raise HTTPException(422,str(e))
        # Run the actual durable engine against an isolated database; no user's records change.
        with tempfile.TemporaryDirectory(prefix='cloudshield-rule-test-') as folder:
            scratch=Store(folder+'/test.db'); test=Operations(scratch,'demo')
            scratch.save('test','environment',{'id':'test-env','status':'demo'})
            catalog=test.catalog('test')
            for existing in catalog:
                raw={k:v for k,v in existing.items() if k not in ('revision','version','updated_at','updated_by')}
                raw['enabled']=False; test.save_rule('test',raw,'rule test',existing['revision'])
            current=scratch.get('test','rule',rule['id'])
            test.save_rule('test',rule,'rule test',current['revision'] if current else None)
            enrollment=test.source('test','Rule test','test-env',rule['condition']['dataset'],300,'rule test')
            result=test.ingest(test.authenticate(enrollment['token']),p.events)
            result['detections']=scratch.list('test','alert')
            result['scope']='Isolated test; no production state or external calls.'
            return result

    @api.get('/rules/{rid}/versions')
    def versions(rid:str,u=Depends(user)):
        with store.connect() as db:
            return {'items':[dict(r,body=json.loads(r['body'])) for r in db.execute('SELECT version,body,actor,created FROM rule_versions WHERE tenant=? AND id=? ORDER BY version DESC',(u['tenant'],rid))]}

    @api.get('/exceptions')
    def exceptions(u=Depends(user)): return {'items':store.list(u['tenant'],'exception')}

    @api.post('/exceptions',status_code=201)
    def exception(p:ExceptionRule,u=Depends(role('admin'))):
        import uuid
        rule=store.get(u['tenant'],'rule',p.rule_id)
        if not rule or p.field!=rule['threshold']['field']: raise HTTPException(422,'Select a rule and its threshold grouping field.')
        if not store.get(u['tenant'],'environment',p.environment_id): raise HTTPException(422,'Unknown environment.')
        expires=stamp(p.expires_at)
        if not 0<datetime.fromisoformat(expires).timestamp()-time.time()<=30*86400: raise HTTPException(422,'Exception must expire within 30 days.')
        return store.save(u['tenant'],'exception',p.model_dump()|{'id':'exc-'+uuid.uuid4().hex,'expires_at':expires,'enabled':True,'created_by':u['username'],'created_at':now()},u['username'],'exception_created')

    @api.patch('/exceptions/{eid}')
    def disable_exception(eid:str,p:ExceptionChange,u=Depends(role('admin'))):
        row=store.get(u['tenant'],'exception',eid)
        if not row: raise HTTPException(404,'Exception not found.')
        row['enabled']=p.enabled
        return store.save(u['tenant'],'exception',row,u['username'],'exception_updated',p.revision)

    @api.get('/correlations')
    def correlations(u=Depends(user)):
        return {'items':sorted(store.list(u['tenant'],'correlation'),key=lambda x:x['last_seen'],reverse=True)}

    @api.get('/events/{eid}')
    def evidence_event(eid:str,u=Depends(user)):
        with store.connect() as db:
            row=db.execute('SELECT body FROM ingest_events WHERE tenant=? AND id=?',(u['tenant'],eid)).fetchone()
        if row: return json.loads(row['body'])
        row=ops.data.log_by_id(u['tenant'],eid) if ops.data else None
        if not row: raise HTTPException(404,'Event not found.')
        return row

    @api.get('/alerts/{rid}/evidence')
    def evidence(rid:str,offset:int=Query(0,ge=0),limit:int=Query(100,ge=1,le=500),u=Depends(user)):
        alert=store.get(u['tenant'],'alert',rid)
        if not alert: raise HTTPException(404,'Incident not found.')
        with store.connect() as db:
            total=db.execute('SELECT count(*) FROM alert_evidence WHERE tenant=? AND alert_id=?',(u['tenant'],rid)).fetchone()[0]
            rows=db.execute('SELECT e.body FROM alert_evidence a JOIN ingest_events e ON a.tenant=e.tenant AND a.event_id=e.id WHERE a.tenant=? AND a.alert_id=? ORDER BY e.event_time,e.id LIMIT ? OFFSET ?',(u['tenant'],rid,limit,offset)).fetchall()
        items=[json.loads(r['body']) for r in rows]
        if not total:
            ids=alert.get('evidence',{}).get('log_ids',[]); total=len(ids)
            items=[ops.data.log_by_id(u['tenant'],lid) for lid in ids[offset:offset+limit]] if ops.data else []
            items=[r for r in items if r]
        return {'items':items,'total':total,'offset':offset,'next_cursor':offset+limit if offset+limit<total else None,
                'linked_actions':[a for a in store.list(u['tenant'],'action') if a.get('incident_id')==rid]}

    @api.get('/audit')
    def audit(offset:int=Query(0,ge=0),limit:int=Query(100,ge=1,le=500),q:str=Query('',max_length=100),u=Depends(role('admin'))):
        with store.connect() as db:
            rows=db.execute('SELECT * FROM events WHERE tenant=? AND (event LIKE ? OR resource LIKE ? OR actor LIKE ?) ORDER BY seq DESC LIMIT ? OFFSET ?',
                            (u['tenant'],'%'+q+'%','%'+q+'%','%'+q+'%',limit,offset)).fetchall()
        return {'items':[dict(r,details=json.loads(r['details'])) for r in rows]}

    @api.get('/audit/export')
    def audit_export(u=Depends(role('admin'))):
        import csv, io
        from fastapi.responses import Response
        with store.connect() as db:
            rows=db.execute('SELECT seq, timestamp, actor, event, resource, details FROM events WHERE tenant=? ORDER BY seq DESC', (u['tenant'],)).fetchall()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Sequence', 'Timestamp (UTC)', 'Actor', 'Event', 'Resource', 'Details'])
        for r in rows:
            writer.writerow([r['seq'], r['timestamp'], r['actor'], r['event'], r['resource'], r['details']])
        return Response(
            content=output.getvalue(),
            media_type='text/csv; charset=utf-8',
            headers={
                'Content-Disposition': 'attachment; filename="cloudshield_audit_history.csv"',
                'Cache-Control': 'no-cache'
            }
        )

    return api
