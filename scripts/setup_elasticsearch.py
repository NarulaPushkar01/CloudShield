"""Install canonical mappings before live ingestion. Uses environment credentials."""
import json
import os
from pathlib import Path
from elasticsearch import Elasticsearch
host=os.environ['ELASTICSEARCH_HOST']
lab=os.getenv('CLOUDSHIELD_LAB_HTTP')=='true' and host=='http://elasticsearch:9200'
if not host.startswith('https://') and not lab:raise SystemExit('Elasticsearch HTTPS required outside isolated lab.')
key=os.getenv('ELASTICSEARCH_API_KEY')
if not key and not lab:raise SystemExit('Elasticsearch API key required.')
client=Elasticsearch(host,**({'api_key':key} if key else {}),ca_certs=os.getenv('ELASTICSEARCH_CA_CERT') or None)
template=json.loads((Path(__file__).parent/'es_index_template.json').read_text())
index=os.getenv('ES_INDEX_LOGS','siem-logs')
if any(c in index for c in '*?, '):raise SystemExit('ES_INDEX_LOGS must be one concrete writable index or write alias.')
template['index_patterns']=list(set(template['index_patterns']+[index]))
client.indices.put_index_template(name='cloudshield-logs-v6',body=template)
if not client.indices.exists(index=index):client.indices.create(index=index)
print('Canonical telemetry mappings installed. Existing indices require mapping review or reindexing.')
