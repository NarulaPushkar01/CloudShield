import json,os,uuid
from typing import Literal
from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,Field
from ..services.auth import role,user
from ..services.store import now
from ..services.topology import graph_for,analyze
from ..services.sequences import catalog

class Policy(BaseModel):
    name:str=Field(min_length=1,max_length=100)
    rule_id:str=Field(min_length=1,max_length=100)
    environment_id:str
    action_type:Literal['host_isolation','block_ip','iam_revocation']
    target:str|None=None
    enabled:bool=False
class Toggle(BaseModel):
    revision:int
    enabled:bool
class Narrative(BaseModel):asset_id:str=Field(min_length=1,max_length=512)

def router(ops):
    api=APIRouter(prefix='/api');store=ops.store
    @api.get('/attack-chains')
    def chains(u=Depends(user)):
        return {'rules':catalog(),'pipeline':os.getenv('CLOUDSHIELD_PIPELINE','direct'),'state_backend':'Redis' if os.getenv('CLOUDSHIELD_PIPELINE')=='kafka' else 'Not running: start the CloudShield stack','detections':[a for a in store.list(u['tenant'],'alert') if a.get('data_source')=='Redis ordered correlation']}
    @api.get('/soar/policies')
    def policies(u=Depends(user)):
        return {'items':store.list(u['tenant'],'soar_policy'),'automatic_enabled':os.getenv('CLOUDSHIELD_ALLOW_AUTORESPONSE')=='true','mode':ops.mode}
    @api.post('/soar/policies',status_code=201)
    def create(p:Policy,u=Depends(role('admin'))):
        env=store.get(u['tenant'],'environment',p.environment_id)
        if not env or env.get('provider','aws')!='aws':raise HTTPException(422,'Automatic adapters require an AWS environment.')
        if p.rule_id not in {r['id'] for r in ops.catalog(u['tenant'])+catalog()}:raise HTTPException(422,'Select an installed rule.')
        if p.target:
            g,_=graph_for(store,ops.mode,u['tenant'])
            if p.target not in g or g.nodes[p.target].get('environment_id')!=p.environment_id:raise HTTPException(422,'Target must belong to the selected AWS environment.')
        if p.action_type=='iam_revocation' and not p.target:raise HTTPException(422,'Explicit IAM role target required.')
        return store.save(u['tenant'],'soar_policy',p.model_dump()|{'id':'policy-'+uuid.uuid4().hex,'created_by':u['username'],'created_at':now()},u['username'],'soar_policy_authorized')
    @api.patch('/soar/policies/{rid}')
    def toggle(rid:str,p:Toggle,u=Depends(role('admin'))):
        row=store.get(u['tenant'],'soar_policy',rid)
        if not row:raise HTTPException(404,'Policy not found.')
        row['enabled']=p.enabled;return store.save(u['tenant'],'soar_policy',row,u['username'],'soar_policy_changed',p.revision)
    @api.post('/blast-radius/narrative')
    def narrative(p:Narrative,u=Depends(role('analyst','admin'))):
        g,meta=graph_for(store,ops.mode,u['tenant']);result=analyze(g,p.asset_id,meta,ops.mode)
        from ..services.narrative import generate
        text=generate(result)
        store.save(u['tenant'],'impact_narrative',{'id':uuid.uuid4().hex,'asset_id':p.asset_id,'provider':'Google Gemini','generated_at':now(),'text':text},u['username'],'impact_narrative_generated')
        return {'text':text,'provider':'Google Gemini','generated_at':now()}
    @api.get('/pipeline/status')
    def pipeline(u=Depends(user)):
        from ..services.pipeline import initialize
        initialize(store)
        with store.connect() as db:
            queued=db.execute('SELECT count(*) FROM pipeline_outbox WHERE tenant=?',(u['tenant'],)).fetchone()[0]
            index=db.execute('SELECT count(*) FROM telemetry_outbox WHERE tenant=?',(u['tenant'],)).fetchone()[0]
        return {'mode':os.getenv('CLOUDSHIELD_PIPELINE','direct'),'pending_kafka':queued,'pending_elasticsearch':index,'gemini_configured':bool(os.getenv('GEMINI_API_KEY') and os.getenv('GEMINI_MODEL')),'note':'Queue counts do not prove end-to-end service health. Verify with a test event.'}
    return api
