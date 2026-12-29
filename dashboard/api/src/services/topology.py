import json
from collections import Counter
from itertools import islice
from pathlib import Path
import networkx as nx
from fastapi import HTTPException
from .data import ROOT
from .store import now


def graph_for(store, mode, tenant):
    if mode == 'demo':
        raw=json.loads((ROOT/'shared/mock_data/asset_graph.json').read_text())
        graph=nx.node_link_graph(raw, edges='links' if 'links' in raw else 'edges')
        # Earlier exports created untyped dependency nodes. Preserve unknowns honestly.
        for node,d in graph.nodes(data=True):
            if not d.get('type'):
                d.update(name=node,type='iam' if node.startswith('role-') else 'network' if node.startswith('subnet-') else 'unknown',criticality='UNKNOWN')
        add_endpoints(graph,store,tenant)
        return graph, {'source':'demo fixtures','mode':mode,'snapshot_at':None,'generated_at':now()}
    snapshots=store.list(tenant,'snapshot')
    graph=nx.DiGraph()
    times=[]
    for snap in snapshots:
        env=store.get(tenant,'environment',snap['id'])
        if not env or env['status']=='archived':
            continue
        g=nx.node_link_graph(snap['graph'],edges='links')
        graph=nx.compose(graph,g)
        times.append(snap['snapshot_at'])
    for relationship in store.list(tenant,'relationship'):
        if relationship['source'] in graph and relationship['target'] in graph:
            graph.add_edge(relationship['source'],relationship['target'],relation=relationship['relation'],
                evidence=relationship['evidence'],observed_at=relationship['observed_at'],provenance='reviewed import')
    add_endpoints(graph,store,tenant)
    return graph, {'source':'AWS inventory and enrolled VMs','mode':mode,'snapshot_at':min(times) if times else None,'generated_at':now()}


def flow(graph):
    nodes=[]
    ordered=sorted(graph.nodes(data=True),key=lambda pair: ({'compute':0,'iam':1,'database':2,'storage':3,'security':4,'network':5}.get(pair[1].get('type'),6),pair[0]))
    for i,(nid,d) in enumerate(ordered):
        nodes.append({'id':nid,'position':{'x':(i%3)*310,'y':(i//3)*130},
          'data':{'label':d.get('name',nid),'asset_type':d.get('type','unknown'),'criticality':d.get('criticality','UNKNOWN'),
                  'ip':d.get('private_ip') or d.get('public_ip'),'subnet':d.get('subnet_id'),'environment_id':d.get('environment_id'),
                  'provenance':d.get('provenance','Inventory scan'), 'raw_asset_id':d.get('raw_asset_id',nid)},
          'style':{'width':230,'padding':12,'borderRadius':10,'background':'#162438','color':'#edf6ff','fontSize':13,'border':'2px solid '+{'CRITICAL':'#f87171','HIGH':'#fbbf24','MEDIUM':'#60a5fa','LOW':'#34d399'}.get(d.get('criticality'),'#61768f')}})
    edges=[{'id':f'{a}->{b}','source':a,'target':b,'label':d.get('relation','dependency'),'animated':False,'data':{'evidence':d.get('evidence','Inventory relationship'),'observed_at':d.get('observed_at')}}
           for a,b,d in graph.edges(data=True)]
    return {'nodes':nodes,'edges':edges,'node_count':len(nodes),'edge_count':len(edges)}


def attack_paths(graph, maximum=500):
    # Membership describes inventory, not lateral movement. Exclude it from reachability.
    g=graph.copy()
    g.remove_edges_from([(a,b) for a,b,d in g.edges(data=True) if d.get('relation') in ('in_subnet','protects')])
    out=[]; truncated=False
    for entry,d in g.nodes(data=True):
        if not d.get('is_internet_facing'):
            continue
        for target,td in g.nodes(data=True):
            if td.get('criticality')!='CRITICAL' or entry==target:
                continue
            for path in nx.all_simple_paths(g,entry,target,cutoff=5):
                if len(out)>=maximum:
                    truncated=True
                    return {'attack_paths':out,'total_attack_paths':len(out),'truncated':truncated,'choke_points':chokes(out,g)}
                hops=[{'from':a,'to':b,'from_name':g.nodes[a].get('name',a),'to_name':g.nodes[b].get('name',b),**g.edges[a,b]} for a,b in zip(path,path[1:])]
                out.append({'path':path,'hops':hops,'hop_count':len(hops),'entry_name':d.get('name',entry),'target_name':td.get('name',target),
                            'risk_level':'POTENTIAL','evidence':'Dependency reachability; exploitability unverified'})
    return {'attack_paths':out,'total_attack_paths':len(out),'truncated':truncated,'choke_points':chokes(out,g)}


def chokes(paths,g):
    counts=Counter(n for p in paths for n in p['path'][1:-1])
    return [{'asset_id':n,'asset_name':g.nodes[n].get('name',n),'paths_blocked':count} for n,count in counts.most_common()]


def resolve_asset(g, value):
    if not value:
        return None
    if value in g:
        return value
    # Aliases never choose between multiple matching environments/accounts.
    def variants(text):
        if not isinstance(text,str): return set()
        values={text}
        if text.startswith('s3://'): values.add(text[5:].split('/')[0])
        if text.startswith('arn:aws:s3:::'): values.add(text.split(':::',1)[1].split('/')[0])
        return values
    requested=variants(value)
    matches=[]
    for n,d in g.nodes(data=True):
        aliases=set()
        for candidate in [n,d.get('raw_asset_id'),d.get('arn'),d.get('name'),*(d.get('aliases') or [])]:
            aliases.update(variants(candidate))
        if requested & aliases: matches.append(n)
    return matches[0] if len(matches)==1 else None


def analyze(g, asset_id, meta, mode):
    asset_id=resolve_asset(g,asset_id)
    if asset_id is None:
        raise HTTPException(404,'Asset is not present in the current topology. Choose an asset from the topology view.')
    propagation=g.copy()
    propagation.remove_edges_from([(a,b) for a,b,d in propagation.edges(data=True) if d.get('relation') in ('in_subnet','protects')])
    distances=nx.single_source_shortest_path(propagation,asset_id,cutoff=3)
    upstream_paths=nx.single_source_shortest_path(propagation.reverse(),asset_id,cutoff=3)
    upstream=[{'asset_id':n,'name':g.nodes[n].get('name',n),'path':list(reversed(path))} for n,path in upstream_paths.items() if n!=asset_id]
    threatened=[]
    for n,path in distances.items():
        if n==asset_id: continue
        d=g.nodes[n]
        threatened.append({'asset_id':n,'name':d.get('name',n),'type':d.get('type','unknown'),'criticality':d.get('criticality','UNKNOWN'),
                           'distance':len(path)-1,'attack_path':path})
    threatened.sort(key=lambda d:({'CRITICAL':0,'HIGH':1}.get(d['criticality'],2),d['distance'],d['asset_id']))
    critical=sum(d['criticality']=='CRITICAL' for d in threatened)
    high=sum(d['criticality']=='HIGH' for d in threatened)
    score=min(100,critical*20+high*10+len(threatened)*2)
    root=g.nodes[asset_id]
    playbooks=[]
    if root.get('type')=='compute':
        playbooks.append({'playbook_id':'isolate_host','action':'host_isolation','target':asset_id,
            'description':'Replace all instance security groups with the verified quarantine group. This can interrupt service.',
            'supported':True,'requires_approval':True,'mode':mode})
    if root.get('iam_role'):
        playbooks.append({'playbook_id':'revoke_sessions','action':'iam_revocation','target':root['iam_role'],
            'description':'Review and revoke affected IAM sessions using your approved IAM runbook.',
            'supported':False,'unavailable_reason':'IAM execution adapter is not configured; manual review required.'})
    if critical:
        playbooks.append({'playbook_id':'rotate_credentials','action':'credential_rotation','target':None,
            'description':'Identify exposed secrets and rotate them using the owning application runbook.',
            'supported':False,'unavailable_reason':'A secret-specific rotation adapter and target must be configured.'})
    name=root.get('name',asset_id)
    narrative=f'''## Hypothetical compromise: {name}

This analysis assumes the selected asset is compromised. It does not establish that an incident occurred.

**Reachability score:** {score}/100. This heuristic is not a probability or a validated exploitability score.

| Measure | Value |
| --- | --- |
| Reachable assets within three hops | {len(threatened)} |
| Critical assets | {critical} |
| High criticality assets | {high} |

Dependency edges require validation against network policy, credentials and observed activity before response.
'''
    return {'asset_id':asset_id,'analysis':{'compromised_asset':{'id':asset_id,'name':name,'type':root.get('type','unknown')},
        'blast_radius_metrics':{'blast_score':score,'score_formula':'min(100, critical × 20 + high × 10 + reachable × 2)', 'score_source':'dependency_reachability','severity':'CRITICAL' if score>=80 else 'HIGH' if score>=50 else 'MEDIUM' if score>0 else 'LOW',
            'total_impacted_assets':len(threatened),'critical_assets_threatened':critical,'by_asset_type':dict(Counter(d['type'] for d in threatened))},
        'threatened_assets':threatened,'upstream_assets':upstream,'recommended_soar_playbooks':playbooks},
        'graph':flow(g.subgraph(distances)), 'ai_narrative':narrative,'narrative_provider':'deterministic','simulation':True,'meta':meta}


def add_endpoints(graph,store,tenant):
    for e in store.list(tenant,'endpoint'):
        graph.add_node(e['id'],name=e['name'],raw_asset_id=e['id'],type='compute',criticality='UNKNOWN',environment_id=e['environment_id'],private_ip=e.get('ip'),provenance='Enrolled virtual machine; dependencies require evidence')
