"""Idempotent tenant-scoped ingestion; timestamps and IDs must come from the detector."""
import os
from .data import stamp
from .store import now


def sync_alerts(store, data, tenant):
    from elasticsearch.helpers import scan
    imported=0
    query={'query':{'term':{'tenant_id':tenant}}}
    for hit in scan(data.client,index=os.getenv('ES_INDEX_ALERTS','siem-alerts'),query=query,size=500,scroll='2m'):
        a=hit['_source']; rid=a.get('alert_id')
        if not rid or a.get('tenant_id')!=tenant: continue
        if store.get(tenant,'alert',rid): continue
        severity=a.get('severity','MEDIUM').upper()
        if severity not in ('CRITICAL','HIGH','MEDIUM','LOW'): severity='MEDIUM'
        body={**a,'id':rid,'alert_id':rid,'status':'NEW','owner':None,'disposition':None,'kind':'detection',
              'severity':severity,'timestamp':stamp(a.get('timestamp') or a.get('@timestamp')),'data_source':'Elasticsearch',
              'risk_score':max(0,min(100,int(a.get('risk_score',0))))}
        store.save(tenant,'alert',body,actor='detection_importer',event='detection_imported')
        imported+=1
    store.save(tenant,'setting',{'id':'last-alert-sync','timestamp':now(),'imported':imported},event='alerts_synchronized')
    return imported
