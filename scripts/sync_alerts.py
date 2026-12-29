"""Import tenant-scoped detections from ES without overwriting case dispositions.
Run periodically from the repository root. Use least-privilege ES credentials.
"""
import argparse
import os
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dashboard.api.src.services.store import Store
from dashboard.api.src.services.data import DataService
from dashboard.api.src.services.ingestion import sync_alerts
p=argparse.ArgumentParser()
p.add_argument('--tenant',required=True)
p.add_argument('--db',default=os.getenv('CLOUDSHIELD_DB','data/cloudshield.db'))
a=p.parse_args()
store=Store(a.db)
data=DataService(store,'live')
print(sync_alerts(store,data,a.tenant),'new detections imported')
