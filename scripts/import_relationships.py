"""Import reviewed relationships without inferring access from subnet membership."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dashboard.api.src.services.store import Store
from dashboard.api.src.services.topology import graph_for
from dashboard.api.src.services.data import stamp


def import_relationships(store, tenant, rows):
    graph,_=graph_for(store,'live',tenant)
    allowed={'routes_traffic','queries_db','reads_storage','reads_secret','assumes_role','authenticates_with','ssh_management'}
    validated=[]
    for row in rows:
        if row.get('source') not in graph or row.get('target') not in graph:
            raise ValueError('Every endpoint must be a canonical asset in this tenant inventory.')
        if row.get('relation') not in allowed or len(row.get('evidence','').strip())<10:
            raise ValueError('A supported relationship and a meaningful evidence reference are required.')
        body={k:row[k] for k in ('source','target','relation','evidence')}
        body['observed_at']=stamp(row.get('observed_at'))
        body['id']='rel-'+hashlib.sha256((body['source']+'|'+body['target']).encode()).hexdigest()[:20]
        validated.append(body)
    for body in validated: store.save(tenant,'relationship',body,'local_admin','relationship_reviewed')
    return len(validated)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('file',type=Path);p.add_argument('--tenant',required=True);p.add_argument('--db',default='data/cloudshield.db')
    args=p.parse_args()
    store=Store(args.db)
    with store.connect() as db:
        mode=db.execute("SELECT value FROM configuration WHERE key='mode'").fetchone()
    if not mode or mode[0]!='live':p.error('Use an initialized live database for reviewed relationship import.')
    try: print('Reviewed relationships imported:',import_relationships(store,args.tenant,json.loads(args.file.read_text())))
    except (ValueError,KeyError,TypeError) as error:p.error(str(error))
