"""Generate normalized events for an enrolled CloudTrail source; never contact AWS."""
import argparse
import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
import uuid
p=argparse.ArgumentParser()
p.add_argument('--output',default='collector-input/events.jsonl')
a=p.parse_args()
path=Path(a.output); path.parent.mkdir(parents=True,exist_ok=True)
run=uuid.uuid4().hex
with path.open('a',encoding='utf-8') as f:
    for i in range(7):
        event={'id':f'{run}-{i}','timestamp':(datetime.now(timezone.utc)-timedelta(seconds=60-i*8)).isoformat(),
               'event':{'dataset':'cloudtrail','action':'ConsoleLogin','outcome':'failure' if i<6 else 'success'},
               'source':{'ip':'198.51.100.25'},'user':{'name':'ingestion.test'},'asset_id':'i-0a1b2c3d4e5f0001'}
        f.write(json.dumps(event)+'\n')
print(f'Appended 7 sample events to {path}; enroll a cloudtrail source to collect them.')
