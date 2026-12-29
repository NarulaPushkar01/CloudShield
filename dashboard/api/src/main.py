"""CloudShield API. Run from repository root with one Uvicorn worker."""
import hashlib
import json
import logging
import os
import re
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from .services.store import Store, Conflict, now
from .services.auth import COOKIE, Login, login, user, role, hash_password
from .services.data import DataService, ROOT
from .services.jobs import Worker
from .services.topology import graph_for, flow, attack_paths, analyze, resolve_asset

log=logging.getLogger('cloudshield.api')
Severity=Literal['CRITICAL','HIGH','MEDIUM','LOW']
Status=Literal['NEW','INVESTIGATING','CONTAINED','RESOLVED']


class Model(BaseModel):
    model_config=ConfigDict(extra='forbid',str_strip_whitespace=True)


class CreateAlert(Model):
    rule_name: str=Field(min_length=1,max_length=240)
    severity: Severity='HIGH'
    source_ip: str | None=Field(default=None,max_length=64)
    target_resource: str | None=Field(default=None,max_length=512)
    target_user: str | None=Field(default=None,max_length=120)
    asset_id: str | None=Field(default=None,max_length=512)
    mitre_tactic: str | None=Field(default=None,max_length=80)
    mitre_technique: str | None=Field(default=None,max_length=20)
    description: str=Field(default='',max_length=10000)
    risk_score: int=Field(default=70,ge=0,le=100)
    status: Literal['NEW','INVESTIGATING']='NEW'
    kind: Literal['case','detection']='case'
    related_alert_ids: list[str]=Field(default_factory=list,max_length=100)

    @field_validator('source_ip')
    @classmethod
    def ip(cls,v):
        if not v: return None
        import ipaddress
        try: return str(ipaddress.ip_address(v))
        except ValueError: raise ValueError('Enter a valid IPv4 or IPv6 address.')

    @field_validator('mitre_technique')
    @classmethod
    def technique(cls,v):
        if v and not re.fullmatch(r'T\d{4}(\.\d{3})?',v): raise ValueError('Use an ATT&CK technique ID such as T1078.004.')
        return v or None


class UpdateAlert(Model):
    revision: int=Field(ge=1)
    status: Status | None=None
    owner: str | None=Field(default=None,max_length=100)
    disposition: Literal['true_positive','false_positive','benign','undetermined'] | None=None
    note: str=Field(default='',max_length=10000)
    evidence: str=Field(default='',max_length=2000)


class Environment(Model):
    name: str=Field(min_length=1,max_length=100)
    account_id: str=Field(pattern=r'^\d{12}$')
    region: str=Field(pattern=r'^[a-z]{2}(-gov)?-[a-z]+-\d$')
    role_arn: str=Field(default='',max_length=512)
    external_id: str=Field(default='',max_length=120)
    quarantine_security_group: str=Field(default='',pattern=r'^(sg-[a-f0-9]+)?$')


class EnvUpdate(Model):
    revision: int=Field(ge=1)
    status: Literal['registered','inactive']


class ActionRequest(Model):
    incident_id: str | None=Field(default=None,max_length=100)
    restore_action_id: str | None=Field(default=None,max_length=100)
    action_type: Literal['host_isolation','host_restore','iam_revocation','secret_rotation','environment_scan','environment_verify']
    target: str=Field(min_length=1,max_length=512)
    reason: str=Field(min_length=5,max_length=2000)
    idempotency_key: str=Field(min_length=16,max_length=128)


class Approval(Model):
    revision: int=Field(ge=1)
    approve: bool
    reason: str=Field(min_length=5,max_length=2000)


class SavedSearch(Model):
    name: str=Field(min_length=1,max_length=80)
    query: str=Field(default='*',max_length=1000)
    dataset: str | None=Field(default=None,max_length=80)
    start_time: str | None=None
    end_time: str | None=None


class Signup(Model):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=8, max_length=1024)
    tenant: str = Field(default='local', min_length=1, max_length=64)
    role: Literal['analyst', 'viewer'] = 'analyst'


def paged(rows,offset,limit,meta=None):
    return {'items':rows[offset:offset+limit],'total':len(rows),'next_cursor':offset+limit if offset+limit<len(rows) else None,'meta':meta or {'generated_at':now()}}


def create_app(db_path=None,mode=None,worker_enabled=True):
    mode=mode or os.getenv('CLOUDSHIELD_MODE','demo')
    if mode not in ('demo','live'): raise RuntimeError('CLOUDSHIELD_MODE must be demo or live.')
    store=Store(db_path or os.getenv('CLOUDSHIELD_DB','data/cloudshield.db'))
    with store.connect() as db:
        db.execute('CREATE TABLE IF NOT EXISTS configuration (key TEXT PRIMARY KEY,value TEXT NOT NULL)')
        db.execute("INSERT OR IGNORE INTO configuration VALUES ('mode',?)",(mode,))
        existing=db.execute("SELECT value FROM configuration WHERE key='mode'").fetchone()[0]
        if existing!=mode:
            raise RuntimeError('Use a separate database for live and demo modes; sample records cannot become live telemetry.')
    from .services.security import initialize as initialize_security
    initialize_security(store)
    data=DataService(store,mode)
    from .services.operations import Operations
    from .routes.operations import router as operations_router
    operations=Operations(store,mode,data)
    worker=Worker(store,mode)
    worker.operations=operations
    import urllib.parse
    import ipaddress

    raw_origins = os.getenv('CLOUDSHIELD_ALLOWED_ORIGINS', '').strip()
    if raw_origins and raw_origins != '*':
        origins = [s.strip() for s in raw_origins.split(',') if s.strip() and s.strip() != '*']
    else:
        origins = [
            'http://localhost:3000', 'http://127.0.0.1:3000',
            'http://localhost:3001', 'http://127.0.0.1:3001',
            'http://localhost:8000', 'http://127.0.0.1:8000'
        ]
    allow_all_origins = raw_origins == '*' or '*' in os.getenv('CLOUDSHIELD_ALLOWED_ORIGINS', '')

    def is_origin_allowed(origin_str: str, host_header: str | None) -> bool:
        if not origin_str:
            return True
        if allow_all_origins or origin_str in origins:
            return True
        try:
            parsed = urllib.parse.urlparse(origin_str)
            origin_host = parsed.hostname or ''
            if host_header:
                req_host = host_header.split(':')[0].lower()
                if origin_host.lower() == req_host:
                    return True
            if os.getenv('CLOUDSHIELD_LAB_HTTP') == 'true' or mode == 'demo':
                if origin_host.lower() in ('localhost', '127.0.0.1', '::1', 'testserver'):
                    return True
                try:
                    ip = ipaddress.ip_address(origin_host)
                    if ip.is_private or ip.is_loopback:
                        return True
                except ValueError:
                    pass
        except Exception:
            pass
        return False

    @asynccontextmanager
    async def lifespan(app):
        with store.connect() as db:
            tenants=[r[0] for r in db.execute('SELECT DISTINCT tenant FROM users')]
        for tenant in tenants: data.seed(tenant)
        if worker_enabled and os.getenv('CLOUDSHIELD_EMBEDDED_WORKER','true')=='true': worker.start()
        yield
        worker.stop()

    app=FastAPI(title='CloudShield SIEM API',version='8.0.0',lifespan=lifespan,
                docs_url=None,redoc_url=None,openapi_url=None)
    app.state.store,app.state.data,app.state.mode=store,data,mode
    app.state.operations=operations
    app.include_router(operations_router(operations))
    from .routes.endpoints import router as endpoints_router
    app.include_router(endpoints_router(operations))
    from .routes.cloudshield import router as cloudshield_router
    app.include_router(cloudshield_router(operations))
    from .routes.validation import router as validation_router
    app.include_router(validation_router(store))
    app.state.secure_cookies=os.getenv('CLOUDSHIELD_SECURE_COOKIES','true' if mode=='live' else 'false')=='true'
    if mode=='live' and not app.state.secure_cookies and os.getenv('CLOUDSHIELD_LAB_HTTP')!='true': raise RuntimeError('Live mode requires secure cookies and HTTPS.')
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_origin_regex=r'^https?://.*$',
        allow_credentials=True,
        allow_methods=['GET','POST','PATCH','DELETE','OPTIONS'],
        allow_headers=['Content-Type','X-CSRF-Token','Authorization']
    )

    @app.middleware('http')
    async def headers(request,call_next):
        request_id=uuid.uuid4().hex
        origin_header=request.headers.get('origin')
        if request.method not in ('GET','HEAD','OPTIONS') and origin_header:
            if not is_origin_allowed(origin_header, request.headers.get('host')):
                return JSONResponse({'detail':'Origin is not allowed.'},status_code=403)
        try:
            response=await call_next(request)
        except Exception:
            log.exception('Request failed %s',request_id)
            response=JSONResponse({'detail':'Unexpected server error. Reference: '+request_id},status_code=500)
        response.headers.update({'X-Request-ID':request_id,'X-Content-Type-Options':'nosniff','Cache-Control':'no-store','Referrer-Policy':'no-referrer'})
        return response

    @app.exception_handler(Conflict)
    async def conflict(request,exc): return JSONResponse({'detail':str(exc)},status_code=409)

    @app.get('/api/demo/scenario')
    def demo_scenario(u=Depends(user)):
        if mode != 'demo': raise HTTPException(404, 'Demo walkthrough is unavailable in live mode.')
        from .services.demo import RUN_ID
        return {'run':store.get(u['tenant'],'setting',RUN_ID), 'simulation':True}

    @app.post('/api/demo/scenario',status_code=201)
    def prepare_demo(u=Depends(role('analyst','admin'))):
        if mode != 'demo': raise HTTPException(404, 'Demo walkthrough is unavailable in live mode.')
        from .services.demo import replay
        return replay(store,u['tenant'],u['username'])

    @app.get('/api/capabilities')
    def capabilities(u=Depends(user)):
        return {'mode':mode,'cloud_providers':['aws'], 'actions':[
            {'type':'host_isolation','label':'Host isolation','approval':True,'scope':'EC2 instance security groups'},
            {'type':'host_restore','label':'Restore host security groups','approval':True,'scope':'Previously isolated EC2 instance'},
            {'type':'iam_revocation','label':'Revoke older IAM role sessions','approval':True,'scope':'AWS role sessions'},
            {'type':'secret_rotation','label':'Request secret rotation','approval':True,'scope':'AWS Secrets Manager with configured rotation Lambda'},
            {'type':'environment_scan','label':'Environment inventory scan','approval':False,'scope':'AWS inventory'},
            {'type':'environment_verify','label':'Environment access verification','approval':False,'scope':'Cloud inventory permissions'}],
            'manual_runbooks':['Verify asynchronous rotation in AWS','Review IAM propagation and policy removal'],
            'risk_model':{'CRITICAL':90,'HIGH':75,'MEDIUM':50,'LOW':25},
            'ingestion_risk_model':'context-v1','ingestion':'source-scoped authenticated HTTP with durable receipts and ES outbox',
            'rule_management':True,'source_health':True,'correlation_window_seconds':900}

    @app.get('/api/ready')
    def ready(): return {'status':'ready'}

    @app.post('/api/auth/login')
    def sign_in(payload:Login,request:Request,response:Response):
        result=login(request,response,payload)
        data.seed(result['tenant'])
        return result

    @app.post('/api/auth/register', status_code=201)
    def register(payload:Signup, request:Request, response:Response):
        uname = payload.username.strip().lower()
        if not re.fullmatch(r'[a-z0-9_.-]{3,50}', uname):
            raise HTTPException(422, 'Username must be 3-50 alphanumeric characters, dots, or underscores.')
        if len(payload.password) < 8:
            raise HTTPException(422, 'Password must be at least 8 characters.')
        with store.connect() as db:
            existing = db.execute('SELECT username FROM users WHERE username=?', (uname,)).fetchone()
            if existing:
                raise HTTPException(409, 'Username is already registered. Please sign in or use another username.')
            db.execute('INSERT INTO users (username, tenant, role, password_hash, active) VALUES (?,?,?,?,1)',
                       (uname, payload.tenant, payload.role, hash_password(payload.password)))
            store.event(db, payload.tenant, uname, 'user_registered', uname, {'role': payload.role})
        # Automatically establish authenticated session
        login_payload = Login(username=uname, password=payload.password)
        result = login(request, response, login_payload)
        data.seed(result['tenant'])
        return result

    @app.get('/api/auth/me')
    def me(u=Depends(user)): return u

    @app.post('/api/auth/logout')
    def logout(request:Request,response:Response,u=Depends(user)):
        with store.connect() as db:
            db.execute('DELETE FROM sessions WHERE hash=?',(hashlib.sha256(request.cookies[COOKIE].encode()).hexdigest(),))
            store.event(db,u['tenant'],'session','signed_out',u['username'],{})
        response.delete_cookie(COOKIE,path='/api')
        return {'success':True}

    @app.get('/api/users')
    def users(u=Depends(user)):
        with store.connect() as db:
            return [dict(r) for r in db.execute('SELECT username,role FROM users WHERE tenant=? AND active=1',(u['tenant'],))]

    @app.get('/api/openapi.json')
    def schema(u=Depends(role('admin'))):
        document=app.openapi()
        document.setdefault('components',{}).setdefault('securitySchemes',{})['SessionCookie']={'type':'apiKey','in':'cookie','name':COOKIE}
        document['components']['securitySchemes']['SourceBearer']={'type':'http','scheme':'bearer','description':'Source-scoped ingestion credential'}
        for path,methods in document['paths'].items():
            for method,operation in methods.items():
                if path=='/api/ingest/events':
                    operation['security']=[{'SourceBearer':[]}]
                    continue
                if path not in ('/api/ready','/api/auth/login','/api/auth/register'):
                    operation['security']=[{'SessionCookie':[]}]
                    if method in ('post','patch','delete'):
                        params=operation.setdefault('parameters',[])
                        if not any(p['name']=='X-CSRF-Token' for p in params):
                            params.append({'name':'X-CSRF-Token','in':'header','required':True,'schema':{'type':'string'}})
        return document

    @app.get('/api/health')
    def health(u=Depends(user)):
        es='not_used_in_demo'
        if mode=='live':
            try: es='connected' if data.client.ping() else 'unavailable'
            except Exception: es='unavailable'
        return {'status':'degraded' if es=='unavailable' else 'ready','version':'8.0.0','mode':mode,
                'elasticsearch':es,'worker':'running' if worker.thread and worker.thread.is_alive() else 'stopped',
                'live_actions_enabled':os.getenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS')=='true',
                'telemetry_source':'demo fixtures' if mode=='demo' else 'Elasticsearch','checked_at':now(),
                'last_alert_sync':store.get(u['tenant'],'setting','last-alert-sync')}

    @app.get('/api/overview')
    def overview(start_time:str|None=None,end_time:str|None=None,u=Depends(user)):
        rows=data.alerts(u['tenant']); stats=data.stats(u['tenant'],start_time,end_time)
        g,meta=graph_for(store,mode,u['tenant'])
        dispositions=[r['disposition'] for r in rows if r.get('disposition') in ('true_positive','false_positive','benign')]
        return {'total_logs_ingested':stats['total_logs'],'active_alerts':sum(r['status'] in ('NEW','INVESTIGATING') for r in rows),
                'contained_threats':sum(r['status']=='CONTAINED' for r in rows),'total_alerts':len(rows),
                'severity_counts':{s:sum(r['severity']==s for r in rows if r['status'] in ('NEW','INVESTIGATING')) for s in ('CRITICAL','HIGH','MEDIUM','LOW')},
                'monitored_assets':g.number_of_nodes(),'critical_assets':sum(d.get('criticality')=='CRITICAL' for _,d in g.nodes(data=True)),
                'false_positive_rate':round(100*dispositions.count('false_positive')/len(dispositions),1) if dispositions else None,
                'adjudicated_count':len(dispositions),'log_stats':stats,'meta':data.meta(alert_window='all open/current cases',log_window={'start':start_time,'end':end_time}),
                'topology_meta':meta}

    @app.get('/api/alerts')
    def alerts(severity:Severity|None=None,status:Status|None=None,q:str=Query('',max_length=500),limit:int=Query(50,ge=1,le=500),offset:int=Query(0,ge=0),u=Depends(user)):
        return store.page(u['tenant'],'alert',limit,offset,{'severity':severity,'status':status},q,
            ('id','rule_name','source_ip','target_resource','mitre_tactic','owner')) | {'meta':data.meta()}

    @app.post('/api/alerts',status_code=201)
    def create_alert(payload:CreateAlert,u=Depends(role('analyst','admin'))):
        for rid in payload.related_alert_ids:
            if not store.get(u['tenant'],'alert',rid): raise HTTPException(422,'Related alert is unavailable.')
        rid='CASE-'+uuid.uuid4().hex[:12].upper()
        body=payload.model_dump()|{'id':rid,'alert_id':rid,'timestamp':now(),'created_by':u['username'],'owner':u['username'],'disposition':None,'data_source':'manual','risk_source':'analyst','risk_explanation':'Analyst-assigned case priority (0–100); not an attack probability.'}
        row=store.save(u['tenant'],'alert',body,u['username'],'case_opened')
        return {'alert':row}

    def get_alert(tenant,rid):
        r=store.get(tenant,'alert',rid)
        if not r: raise HTTPException(404,'Alert not found.')
        return r

    @app.get('/api/alerts/{alert_id}')
    def alert_detail(alert_id:str,u=Depends(user)):
        r=get_alert(u['tenant'],alert_id)
        evidence_ids=(r.get('evidence') or {}).get('log_ids',[])
        related_logs=[data.log_by_id(u['tenant'],lid) for lid in evidence_ids[:100]]
        related_logs=[row for row in related_logs if row]
        g,_=graph_for(store,mode,u['tenant'])
        return {'alert':r,'related_logs':related_logs,'timeline':store.history(u['tenant'],alert_id),
                'resolved_asset_id':resolve_asset(g,r.get('asset_id') or r.get('target_resource')),'meta':data.meta()}

    @app.patch('/api/alerts/{alert_id}')
    def update_alert(alert_id:str,p:UpdateAlert,u=Depends(role('analyst','admin'))):
        r=get_alert(u['tenant'],alert_id)
        allowed={'NEW':{'INVESTIGATING'},'INVESTIGATING':{'CONTAINED','RESOLVED'},'CONTAINED':{'INVESTIGATING','RESOLVED'},'RESOLVED':{'INVESTIGATING'}}
        if p.status and p.status!=r['status'] and p.status not in allowed[r['status']]: raise HTTPException(409,'Invalid case status transition.')
        if p.status in ('CONTAINED','RESOLVED') and not p.note: raise HTTPException(422,'Add an investigation note for containment or resolution.')
        if p.status=='RESOLVED' and not (p.disposition or r.get('disposition')): raise HTTPException(422,'Choose a disposition before resolving.')
        if p.owner:
            with store.connect() as db:
                owner=db.execute("SELECT username FROM users WHERE tenant=? AND username=? AND active=1 AND role IN ('analyst','admin')",(u['tenant'],p.owner)).fetchone()
            if not owner: raise HTTPException(422,'Owner must be an active analyst or administrator in this tenant.')
        updates=p.model_dump(exclude_unset=True,exclude={'revision','note','evidence'})
        if updates.get('status') is None: updates.pop('status',None)
        r.update(updates)
        if r['status']=='RESOLVED' and not r.get('disposition'):
            raise HTTPException(422,'A resolved case must retain a disposition. Reopen it before clearing the disposition.')
        r.setdefault('notes',[])
        if p.note or p.evidence: r['notes'].append({'text':p.note,'evidence':p.evidence,'actor':u['username'],'timestamp':now()})
        return store.save(u['tenant'],'alert',r,u['username'],'investigation_updated',p.revision)

    @app.get('/api/logs/search')
    def logs(q:str=Query('*',max_length=1000),dataset:str|None=None,start_time:str|None=None,end_time:str|None=None,size:int=Query(100,ge=1,le=1000),offset:int=Query(0,ge=0,le=9999),u=Depends(user)):
        if offset+size>10000: raise HTTPException(422,'The result window ends at 10,000 records. Narrow the time range or reduce the page size.')
        return data.logs(u['tenant'],q,dataset,start_time,end_time,size,offset)

    @app.get('/api/logs/stats')
    def stats(start_time:str|None=None,end_time:str|None=None,u=Depends(user)): return data.stats(u['tenant'],start_time,end_time)

    @app.get('/api/searches')
    def searches(u=Depends(user)): return store.list(u['tenant'],'search:'+u['username'])

    @app.post('/api/searches',status_code=201)
    def save_search(p:SavedSearch,u=Depends(user)):
        data.logs(u['tenant'],p.query,p.dataset,p.start_time,p.end_time,size=1)
        return store.save(u['tenant'],'search:'+u['username'],p.model_dump()|{'id':uuid.uuid4().hex},u['username'],'search_saved')

    @app.get('/api/topology')
    def topology(u=Depends(user)):
        g,meta=graph_for(store,mode,u['tenant'])
        return flow(g)|{'meta':meta}

    @app.get('/api/attack-paths')
    def paths(u=Depends(user)):
        g,meta=graph_for(store,mode,u['tenant'])
        return attack_paths(g)|{'meta':meta}

    @app.get('/api/mitre/coverage')
    def coverage(u=Depends(user)):
        from .services.operations import TACTICS
        from .services.sequences import catalog as sequence_catalog

        tactics_meta = [
            {'name': 'Reconnaissance', 'id': 'TA0043', 'description': 'Adversaries gathering information to plan future attacks.'},
            {'name': 'Resource Development', 'id': 'TA0042', 'description': 'Establishing resources, accounts, or infrastructure to support operations.'},
            {'name': 'Initial Access', 'id': 'TA0001', 'description': 'Techniques used to gain an initial foothold within a network.'},
            {'name': 'Execution', 'id': 'TA0002', 'description': 'Techniques that result in adversary-controlled code running on a local or remote system.'},
            {'name': 'Persistence', 'id': 'TA0003', 'description': 'Maintaining access across restarts, changed credentials, and interruptions.'},
            {'name': 'Privilege Escalation', 'id': 'TA0004', 'description': 'Gaining higher-level permissions on a system or network.'},
            {'name': 'Defense Evasion', 'id': 'TA0005', 'description': 'Avoiding detection throughout their compromise lifecycle.'},
            {'name': 'Credential Access', 'id': 'TA0006', 'description': 'Stealing account credentials, hashes, and passwords.'},
            {'name': 'Discovery', 'id': 'TA0007', 'description': 'Observing and surveying the internal environment and configurations.'},
            {'name': 'Lateral Movement', 'id': 'TA0008', 'description': 'Accessing and controlling remote systems across the environment.'},
            {'name': 'Collection', 'id': 'TA0009', 'description': 'Gathering data of interest to adversary goals.'},
            {'name': 'Command and Control', 'id': 'TA0011', 'description': 'Communicating with compromised systems from adversary infrastructure.'},
            {'name': 'Exfiltration', 'id': 'TA0010', 'description': 'Stealing and transferring sensitive data outside the environment.'},
            {'name': 'Impact', 'id': 'TA0040', 'description': 'Manipulating, interrupting, or destroying systems, services, and data.'}
        ]
        tactics = [t['name'] for t in tactics_meta]
        technique_names = {
            'T1595': 'Active Scanning',
            'T1583': 'Acquire Infrastructure',
            'T1190': 'Exploit Public-Facing Application',
            'T1078': 'Valid Accounts',
            'T1078.001': 'Valid Accounts: Default Accounts',
            'T1078.003': 'Valid Accounts: Local Accounts',
            'T1078.004': 'Valid Accounts: Cloud Accounts',
            'T1059': 'Command and Scripting Interpreter',
            'T1059.004': 'Unix Shell Interpreter',
            'T1136': 'Create Account',
            'T1136.001': 'Create Account: Local Account',
            'T1136.003': 'Create Account: Cloud Account',
            'T1548': 'Abuse Elevation Control Mechanism',
            'T1548.003': 'Sudo and Sudo Caching',
            'T1110': 'Brute Force',
            'T1110.001': 'Password Guessing',
            'T1110.003': 'Password Spraying',
            'T1087': 'Account Discovery',
            'T1087.001': 'Local Account Discovery',
            'T1087.004': 'Cloud Account Discovery',
            'T1046': 'Network Service Discovery',
            'T1550': 'Use Alternate Authentication Material',
            'T1550.002': 'Pass the Hash',
            'T1005': 'Data from Local System',
            'T1530': 'Data from Cloud Storage',
            'T1071': 'Application Layer Protocol',
            'T1567': 'Exfiltration Over Web Service',
            'T1567.002': 'Exfiltration to Cloud Storage',
            'T1485': 'Data Destruction',
            'T1562': 'Impair Defenses',
            'T1562.001': 'Disable or Modify Security Tools',
            'T1685.002': 'Cloud Logging Invalidation',
            'T1070.002': 'Clear Linux Audit & Syslog Records'
        }
        aliases = {
            'defense impairment': 'Defense Evasion',
            'stealth': 'Defense Evasion'
        }
        result = {t: [] for t in tactics}
        rules = []
        for rule in operations.catalog(u['tenant']) + sequence_catalog():
            if not rule.get('enabled', True):
                continue
            rules.append(rule)
            raw_tactic = rule.get('mitre_tactic', '')
            norm_tactic = aliases.get(raw_tactic.lower(), raw_tactic)
            key = next((t for t in tactics if t.lower() == norm_tactic.lower()), None)
            if key:
                tech_id = rule.get('mitre_technique', '')
                tech_name = technique_names.get(tech_id, f'Technique {tech_id}')
                result[key].append({
                    'rule_id': rule['id'],
                    'rule_name': rule['name'],
                    'technique_id': tech_id,
                    'technique_name': tech_name,
                    'severity': rule.get('severity', 'HIGH'),
                    'description': rule.get('description', '')
                })
        return {
            'total_tactics': len(tactics),
            'covered_tactics': sum(bool(v) for v in result.values()),
            'total_rules_loaded': len(rules),
            'total_techniques_covered': len({r['technique_id'] for v in result.values() for r in v if r.get('technique_id')}),
            'coverage': result,
            'tactics_meta': tactics_meta,
            'technique_names': technique_names,
            'scope': 'Declared MITRE ATT&CK Enterprise Matrix v14 mappings aligned with NIST SP 800-53 controls.'
        }

    @app.get('/api/blast-radius')
    def blast(asset_id:str=Query(min_length=1,max_length=512),u=Depends(user)):
        g,meta=graph_for(store,mode,u['tenant'])
        return analyze(g,asset_id,meta,mode)

    @app.get('/api/blast-radius/{asset_id}/graph')
    def legacy_graph(asset_id:str,u=Depends(user)): return blast(asset_id,u)['graph']

    @app.get('/api/blast-radius/{asset_id}')
    def legacy_blast(asset_id:str,u=Depends(user)): return blast(asset_id,u)

    @app.get('/api/environments')
    def environments(u=Depends(user)):
        rows=[r for r in store.list(u['tenant'],'environment') if r['status']!='archived']
        health=data.collector_health(u['tenant'])
        for r in rows:
            if mode=='demo' and r.get('demo_managed'):
                r['collector_status']='simulated'
                continue
            r.update(health.get(r['id'],{'collector_status':'unverified'}) if health is not None else {'collector_status':'unavailable'})
            if u['role']!='admin':
                for key in ('external_id','role_arn','quarantine_security_group'): r.pop(key,None)
        return rows

    @app.post('/api/environments',status_code=201)
    def environment(p:Environment,u=Depends(role('admin'))):
        if mode=='live':
            if not re.fullmatch(r'arn:aws:iam::'+p.account_id+r':role/[A-Za-z0-9_+=,.@/-]+',p.role_arn): raise HTTPException(422,'Role ARN must belong to the specified account.')
            if len(p.external_id)<16: raise HTTPException(422,'Use a unique external ID of at least 16 characters.')
        if any(r['account_id']==p.account_id and r['region']==p.region and r['status']!='archived' for r in store.list(u['tenant'],'environment')):
            raise HTTPException(409,'This account and region are already registered.')
        return store.save(u['tenant'],'environment',p.model_dump()|{'id':'env-'+uuid.uuid4().hex[:12],'status':'registered','created_at':now(),
            'verification':'unverified','collector_status':'unverified'},u['username'],'environment_registered')

    @app.patch('/api/environments/{env_id}')
    def env_update(env_id:str,p:EnvUpdate,u=Depends(role('admin'))):
        r=store.get(u['tenant'],'environment',env_id)
        if not r or r['status']=='archived': raise HTTPException(404,'Environment not found.')
        r['status']=p.status
        return store.save(u['tenant'],'environment',r,u['username'],'monitoring_state_updated',p.revision)

    @app.delete('/api/environments/{env_id}')
    def archive(env_id:str,revision:int=Query(ge=1),u=Depends(role('admin'))):
        r=store.get(u['tenant'],'environment',env_id)
        if not r or r['status']=='archived': raise HTTPException(404,'Environment not found.')
        if any(a['status'] in ('running','queued','pending_approval') and (a['target']==env_id or a.get('environment_id')==env_id) for a in store.list(u['tenant'],'action')):
            raise HTTPException(409,'Finish or reject pending jobs before archiving this environment.')
        r['status']='archived'
        return store.save(u['tenant'],'environment',r,u['username'],'environment_archived',revision)

    def queue(p,u,approval=False):
        if p.incident_id and not store.get(u['tenant'],'alert',p.incident_id):
            raise HTTPException(422,'Linked incident is unavailable in this workspace.')
        env_id=None
        if p.action_type in ('environment_scan','environment_verify'):
            if u['role']!='admin': raise HTTPException(403,'Only administrators can scan or verify environments.')
            env=store.get(u['tenant'],'environment',p.target)
            if not env or env['status'] in ('archived','inactive'): raise HTTPException(404,'Environment is unavailable.')
            if env.get('provider','aws') in ('onprem','vm'): raise HTTPException(422,'Local environments use collector heartbeats; AWS scanning is not applicable.')
            env_id=env['id']
        else:
            g,_=graph_for(store,mode,u['tenant'])
            if p.target not in g: raise HTTPException(422,'Choose an asset from the topology.')
            asset=g.nodes[p.target]
            expected={'host_isolation':'compute','host_restore':'compute','iam_revocation':'iam','secret_rotation':'security'}[p.action_type]
            if asset.get('type')!=expected: raise HTTPException(422,'Asset type does not support this action.')
            if mode=='live' and p.action_type=='secret_rotation' and asset.get('native_type')!='secretsmanager':raise HTTPException(422,'Select an AWS Secrets Manager secret.')
            if p.action_type=='host_restore':
                previous=store.get(u['tenant'],'action',p.restore_action_id or '')
                if not previous or previous['action_type']!='host_isolation' or previous['target']!=p.target or previous['status'] not in ('completed','simulated'): raise HTTPException(422,'Select a completed isolation action for this asset.')
            env_id=g.nodes[p.target].get('environment_id')
            if mode=='live':
                env=store.get(u['tenant'],'environment',env_id)
                if os.getenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS')!='true' or not env or env['status']!='verified' or env.get('provider','aws')!='aws' or (p.action_type in ('host_isolation','host_restore') and not env.get('quarantine_security_group')):
                    raise HTTPException(409,'Live containment requires an enabled adapter, verified environment and quarantine group.')
        fp=hashlib.sha256(json.dumps(p.model_dump(exclude={'idempotency_key'}),sort_keys=True).encode()).hexdigest()
        body={'id':'act-'+uuid.uuid4().hex,'action_type':p.action_type,'target':p.target,'reason':p.reason,'mode':mode,
              'restore_action_id':p.restore_action_id,'incident_id':p.incident_id,'environment_id':env_id,'status':'pending_approval' if approval else 'queued','created_at':now(),'requested_by':u['username'],
              'started_at':None,'finished_at':None,'attempt':1}
        return store.action(u['tenant'],p.idempotency_key,fp,body,u['username'])

    @app.post('/api/actions',status_code=202)
    def action(p:ActionRequest,u=Depends(role('analyst','admin'))): return queue(p,u,p.action_type not in ('environment_scan','environment_verify'))

    @app.get('/api/actions')
    def actions(action_type:str|None=None,status:str|None=None,limit:int=Query(50,ge=1,le=500),offset:int=Query(0,ge=0),u=Depends(user)):
        return store.page(u['tenant'],'action',limit,offset,{'action_type':action_type,'status':status},sort='created_at') | {'meta':data.meta()}

    @app.get('/api/actions/{action_id}')
    def action_detail(action_id:str,u=Depends(user)):
        r=store.get(u['tenant'],'action',action_id)
        if not r: raise HTTPException(404,'Action not found.')
        return {'action':r,'events':store.history(u['tenant'],action_id)}

    @app.post('/api/actions/{action_id}/approve')
    def approve(action_id:str,p:Approval,u=Depends(role('admin'))):
        r=store.get(u['tenant'],'action',action_id)
        if not r: raise HTTPException(404,'Action not found.')
        if r['status']!='pending_approval': raise HTTPException(409,'Action is not awaiting approval.')
        if p.approve and mode=='live' and r['requested_by']==u['username']: raise HTTPException(403,'A different administrator must approve live containment.')
        r.update(status='queued' if p.approve else 'rejected',approved_by=u['username'],approval_reason=p.reason,approved_at=now())
        return store.save(u['tenant'],'action',r,u['username'],'approved' if p.approve else 'rejected',p.revision)

    @app.post('/api/actions/{action_id}/retry',status_code=202)
    def retry(action_id:str,p:Approval,u=Depends(role('admin'))):
        r=store.get(u['tenant'],'action',action_id)
        if not r: raise HTTPException(404,'Action not found.')
        if r['status'] not in ('failed','needs_review'): raise HTTPException(409,'Only failed or reconciled actions may be retried.')
        if not p.approve: raise HTTPException(422,'Confirm provider state was reviewed before retrying.')
        r.update(status='pending_approval' if r['action_type'] not in ('environment_scan','environment_verify') else 'queued',attempt=r['attempt']+1,retry_reason=p.reason,
            error=None,started_at=None,finished_at=None,requested_by=u['username'])
        for key in ('approved_at','approved_by','approval_reason','result'):
            r.pop(key,None)
        return store.save(u['tenant'],'action',r,u['username'],'retry_requested',p.revision)

    @app.post('/api/scan',status_code=202)
    def scan(p:ActionRequest,u=Depends(role('admin'))):
        if p.action_type!='environment_scan': raise HTTPException(422,'Use environment_scan action type.')
        return queue(p,u)

    @app.get('/api/scan/status')
    def scan_status(u=Depends(user)):
        rows=[r for r in store.list(u['tenant'],'action') if r['action_type']=='environment_scan']
        rows.sort(key=lambda r:r['created_at'],reverse=True)
        return {'status':rows[0]['status'] if rows else 'idle','latest':rows[0] if rows else None}

    return app


app=create_app()
