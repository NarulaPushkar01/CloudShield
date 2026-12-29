"""Pre-authorized, scoped AWS automatic response. Never execute model-generated code."""
import ipaddress,os,hashlib,json
from .topology import graph_for
from .store import now

def schedule(store,mode,tenant,alert_id):
    alert=store.get(tenant,'alert',alert_id)
    if not alert or alert.get('severity') not in ('HIGH','CRITICAL'):return []
    results=[];graph,_=graph_for(store,mode,tenant)
    for p in store.list(tenant,'soar_policy'):
        if not p['enabled'] or p['environment_id']!=alert.get('environment_id') or p['rule_id']!=alert.get('rule_id',alert.get('evidence',{}).get('rule_snapshot',{}).get('id')):continue
        target=p.get('target') or alert.get('asset_id')
        if target not in graph or graph.nodes[target].get('environment_id')!=p['environment_id']:continue
        asset=graph.nodes[target];expected='iam' if p['action_type']=='iam_revocation' else 'compute'
        if asset.get('type')!=expected:continue
        env=store.get(tenant,'environment',p['environment_id'])
        if env.get('provider','aws')!='aws':continue
        source_ip=alert.get('source_ip')
        if p['action_type']=='block_ip':
            try:source_ip=str(ipaddress.ip_address(source_ip))
            except ValueError:continue
        key='auto:'+p['id']+':'+alert_id
        body={'id':'act-'+hashlib.sha256(key.encode()).hexdigest()[:24],'action_type':p['action_type'],'target':target,'source_ip':source_ip,'incident_id':alert_id,'environment_id':p['environment_id'],'reason':'Pre-authorized policy '+p['id'],'policy_id':p['id'],'requested_by':'soar','mode':mode,'created_at':now(),'attempt':1,'started_at':None,'finished_at':None}
        allowed=mode=='demo' or os.getenv('CLOUDSHIELD_ALLOW_AUTORESPONSE')=='true' and os.getenv('CLOUDSHIELD_ALLOW_LIVE_ACTIONS')=='true' and env.get('status')=='verified'
        if not allowed:continue
        body['status']='queued'
        results.append(store.action(tenant,key,hashlib.sha256(json.dumps([p['id'],alert_id,target,p['action_type']]).encode()).hexdigest(),body,'soar'))
    return results
