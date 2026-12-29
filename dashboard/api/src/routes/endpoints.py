"""VM inventory; an enrollment credential binds telemetry to exactly one VM."""
import json,time,uuid
from datetime import datetime,timezone
from typing import Literal
from fastapi import APIRouter,Depends,HTTPException,Query
from pydantic import BaseModel,Field,ConfigDict
from ..services.auth import user,role
from ..services.store import now

class Enroll(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)
    name:str=Field(min_length=1,max_length=100)
    hostname:str=Field(min_length=1,max_length=120,pattern=r'^[A-Za-z0-9_.-]+$')
    os:Literal['windows','linux']
    ip:str=Field(min_length=7,max_length=45)
class Edit(BaseModel):
    revision:int=Field(ge=1)
    enabled:bool|None=None
    rotate:bool=False

def router(ops):
    api=APIRouter(prefix='/api/endpoints');store=ops.store
    def endpoint(tenant,eid):
        e=store.get(tenant,'endpoint',eid)
        if not e:raise HTTPException(404,'Endpoint not found.')
        return e
    def view(tenant,e):
        with store.connect() as db:
            source=db.execute('SELECT * FROM ingest_sources WHERE id=? AND tenant=?',(e['source_id'],tenant)).fetchone()
            count=db.execute('SELECT count(*) FROM ingest_events WHERE tenant=? AND source=?',(tenant,e['source_id'])).fetchone()[0]
        elapsed=time.time()-(source['heartbeat'] or 0)
        return e|{'enabled':bool(source['enabled']),'source_revision':source['revision'],'status':'disabled' if not source['enabled'] else 'never_connected' if not source['heartbeat'] else 'online' if elapsed<source['stale_seconds'] else 'offline','last_seen':datetime.fromtimestamp(source['heartbeat'],timezone.utc).isoformat() if source['heartbeat'] else None,'accepted':source['accepted'],'rejected':source['rejected'],'duplicates':source['duplicates'],'stored_events':count,'lag_seconds':source['lag']}
    @api.get('')
    def listing(u=Depends(user)):return {'items':[view(u['tenant'],e) for e in store.list(u['tenant'],'endpoint')]}
    @api.post('',status_code=201)
    def enroll(p:Enroll,u=Depends(role('admin'))):
        import ipaddress
        try:ipaddress.ip_address(p.ip)
        except ValueError:raise HTTPException(422,'Enter a valid VM IP address.')
        if any(e['hostname'].lower()==p.hostname.lower() for e in store.list(u['tenant'],'endpoint')):raise HTTPException(409,'This hostname is already enrolled. Rotate its credential instead.')
        eid='vm-'+uuid.uuid4().hex[:16];environment='env-'+eid
        store.save(u['tenant'],'environment',{'id':environment,'name':p.name,'provider':'vm','account_id':'VM lab','region':'local','status':'registered','verification':'agent_pending','created_at':now()},u['username'],'vm_environment_created')
        source=ops.source(u['tenant'],p.name,environment,'windows_events' if p.os=='windows' else 'syslog',90,u['username'])
        e=store.save(u['tenant'],'endpoint',p.model_dump()|{'id':eid,'source_id':source['id'],'environment_id':environment,'created_at':now()},u['username'],'endpoint_enrolled')
        return view(u['tenant'],e)|{'token':source['token'],'instructions':'Save the token privately on this VM. Run agents/endpoint_agent.py with its config.json; the token is displayed only once.'}
    @api.get('/{eid}')
    def detail(eid:str,u=Depends(user)):return view(u['tenant'],endpoint(u['tenant'],eid))
    @api.patch('/{eid}')
    def edit(eid:str,p:Edit,u=Depends(role('admin'))):
        e=endpoint(u['tenant'],eid)
        result=ops.change_source(u['tenant'],e['source_id'],p.revision,p.enabled,p.rotate,u['username'])
        return view(u['tenant'],e)|{'token':result['token']}
    @api.delete('/{eid}')
    def remove(eid:str,u=Depends(role('admin'))):
        e=endpoint(u['tenant'],eid)
        with store.connect() as db:
            db.execute('DELETE FROM records WHERE tenant=? AND kind=? AND id=?',(u['tenant'],'endpoint',eid))
            if e.get('environment_id'):
                db.execute('DELETE FROM records WHERE tenant=? AND kind=? AND id=?',(u['tenant'],'environment',e['environment_id']))
            if e.get('source_id'):
                db.execute('DELETE FROM ingest_sources WHERE tenant=? AND id=?',(u['tenant'],e['source_id']))
                db.execute('DELETE FROM ingest_events WHERE tenant=? AND source=?',(u['tenant'],e['source_id']))
            store.event(db,u['tenant'],eid,'endpoint_removed',u['username'],{'endpoint_id':eid,'name':e.get('name'),'hostname':e.get('hostname')})
        return {'status':'deleted','id':eid}
    @api.get('/{eid}/logs')
    def logs(eid:str,q:str=Query('',max_length=200),outcome:Literal['success','failure','unknown']|None=None,offset:int=Query(0,ge=0),limit:int=Query(50,ge=1,le=200),u=Depends(user)):
        e=endpoint(u['tenant'],eid)
        where='tenant=? AND source=?';args=[u['tenant'],e['source_id']]
        if q:where+=' AND instr(lower(body),lower(?))>0';args.append(q)
        if outcome:where+=" AND json_extract(body,'$.event.outcome')=?";args.append(outcome)
        with store.connect() as db:
            total=db.execute('SELECT count(*) FROM ingest_events WHERE '+where,args).fetchone()[0]
            rows=db.execute('SELECT body FROM ingest_events WHERE '+where+' ORDER BY event_time DESC,id LIMIT ? OFFSET ?',args+[limit,offset]).fetchall()
        return {'items':[json.loads(r['body']) for r in rows],'total':total,'offset':offset}
    @api.get('/{eid}/alerts')
    def alerts(eid:str,u=Depends(user)):
        e=endpoint(u['tenant'],eid)
        return {'items':[a for a in store.list(u['tenant'],'alert') if a.get('source_id')==e['source_id'] or a.get('asset_id')==eid or a.get('environment_id')==e['environment_id']]}
    return api
