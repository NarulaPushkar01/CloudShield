"""Repeatable local storage/rule benchmark; no network and no production SLA claim."""
import argparse,json,tempfile,time,sys
from pathlib import Path
from datetime import datetime,timezone
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dashboard.api.src.main import create_app
from dashboard.api.src.services.store import now
p=argparse.ArgumentParser();p.add_argument('--events',type=int,default=1000);a=p.parse_args()
if not 1<=a.events<=100000:p.error('Use 1 through 100,000 events.')
with tempfile.TemporaryDirectory() as directory:
    app=create_app(Path(directory)/'bench.db',mode='demo',worker_enabled=False)
    store=app.state.store;ops=app.state.operations
    store.save('benchmark','environment',{'id':'bench-env','name':'Benchmark','provider':'onprem','status':'active'})
    source=ops.source('benchmark','benchmark','bench-env','syslog',300,'benchmark')
    authenticated=ops.authenticate(source['token']);start=time.perf_counter();accepted=0
    for offset in range(0,a.events,100):
        rows=[{'id':str(i),'timestamp':now(),'event':{'dataset':'syslog','action':'benchmark_event'},'host':{'name':'benchmark'}} for i in range(offset,min(offset+100,a.events))]
        accepted+=ops.ingest(authenticated,rows)['accepted']
    elapsed=time.perf_counter()-start
    print(json.dumps({'events':accepted,'seconds':round(elapsed,3),'events_per_second':round(accepted/elapsed,1),'mode':'local demo ingestion; one source; no Elasticsearch; informational only'},indent=2))
