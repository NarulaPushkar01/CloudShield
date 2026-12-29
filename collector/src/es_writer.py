"""Canonical tenant-scoped Elasticsearch delivery with stable IDs and a replay spool.
Install the supplied index template first. One process owns each spool path.
"""

import os
import sys
import json
import time
import threading
from pathlib import Path
from scripts.normalize_for_dashboard import normalize
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from elasticsearch import Elasticsearch, helpers, ConnectionError as ESConnectionError
    ES_AVAILABLE = True
except ImportError:
    ES_AVAILABLE = False
    print("[WARN] elasticsearch package not installed. Run: pip install elasticsearch")


# ─── Index Mappings ──────────────────────────────────────────────────────────

LOG_INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "timestamp":      {"type": "date"},
            "dataset":        {"type": "keyword"},
            "event.action":   {"type": "keyword"},
            "event.category": {"type": "keyword"},
            "event.outcome":  {"type": "keyword"},
            "source.ip":      {"type": "ip"},
            "source.port":    {"type": "integer"},
            "destination.ip": {"type": "ip"},
            "destination.port": {"type": "integer"},
            "user.name":      {"type": "keyword"},
            "host.name":      {"type": "keyword"},
            "network.protocol":{"type": "keyword"},
            "network.bytes":  {"type": "long"},
            "raw_payload":    {"type": "object", "enabled": False},
        }
    },
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0
    }
}

ALERT_INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "timestamp":      {"type": "date"},
            "alert_id":       {"type": "keyword"},
            "rule_id":        {"type": "keyword"},
            "rule_name":      {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
            "severity":       {"type": "keyword"},
            "risk_score":     {"type": "integer"},
            "source_ip":      {"type": "ip"},
            "target_user":    {"type": "keyword"},
            "status":         {"type": "keyword"},
            "mitre_tactic":   {"type": "keyword"},
            "mitre_technique":{"type": "keyword"},
        }
    },
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0
    }
}


class ElasticsearchWriter:
    """
    Writes normalized logs and alerts to Elasticsearch.
    Supports single-document and bulk indexing.
    Graceful offline fallback with local JSONL buffer file.
    """

    def __init__(
        self,
        host: Optional[str] = None,
        offline_buffer_path: Optional[str] = None
    ):
        self.host = host or os.getenv("ELASTICSEARCH_HOST", "https://localhost:9200")
        self.offline_buffer_path = offline_buffer_path or os.path.join(
            PROJECT_ROOT, "shared", "mock_data", "es_offline_buffer.jsonl"
        )
        self._buffer_lock = threading.RLock()
        self.client = None
        self.is_connected = False
        self._created_indices = set()
        self._connect()

    def _connect(self):
        """Attempt connection to Elasticsearch."""
        if not ES_AVAILABLE:
            print("[OFFLINE] elasticsearch package missing. Buffering locally.")
            return

        try:
            if not self.host.startswith("https://"):
                raise ValueError("Elasticsearch delivery requires HTTPS")
            self.client = Elasticsearch(self.host, api_key=os.getenv("ELASTICSEARCH_API_KEY") or None, ca_certs=os.getenv("ELASTICSEARCH_CA_CERT") or None, request_timeout=10)
            info = self.client.info()
            self.is_connected = True
            print(f"[INFO] ElasticsearchWriter connected to {self.host} (ES v{info['version']['number']})")
        except Exception as e:
            self.is_connected = False
            self.client = None
            print(f"[OFFLINE] Elasticsearch unreachable at {self.host} ({type(e).__name__}).")
            print(f"[OFFLINE] Buffering to: {self.offline_buffer_path}")

    def _get_index_name(self, dataset: str, is_alert: bool = False) -> str:
        """Generate time-partitioned index name."""
        return os.getenv('ES_INDEX_ALERTS', 'siem-alerts') if is_alert else os.getenv('ES_INDEX_LOGS', 'siem-logs')

    def _ensure_index(self, index_name, is_alert=False):
        # Install scripts/es_index_template.json before live ingestion; do not create legacy mappings.
        return

    def _buffer_offline(self, doc, index):
        eid = doc.get('alert_id') or doc.get('event', {}).get('id')
        entry = {'_index':index, '_id':eid, '_source':doc}
        path = Path(self.offline_buffer_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._buffer_lock, path.open('a',encoding='utf-8') as handle:
            handle.write(json.dumps(entry,default=str)+'\n')
            handle.flush()
            os.fsync(handle.fileno())

    def _canonical(self, document, is_alert=False):
        if hasattr(document, 'model_dump'):
            document=document.model_dump(mode='json')
        tenant=os.getenv('CLOUDSHIELD_TENANT_ID')
        environment=os.getenv('CLOUDSHIELD_ENVIRONMENT_ID')
        if not tenant or not environment:
            raise ValueError('Set trusted CLOUDSHIELD_TENANT_ID and CLOUDSHIELD_ENVIRONMENT_ID for ingestion.')
        if is_alert:
            doc=dict(document,tenant_id=tenant,environment_id=environment)
            if not doc.get('alert_id'): raise ValueError('A stable detector alert_id is required.')
            return doc
        return normalize(document,tenant,environment)

    def _write(self, document, is_alert=False):
        doc=self._canonical(document,is_alert)
        index=self._get_index_name('',is_alert)
        eid=doc.get('alert_id') or doc['event']['id']
        if self.is_connected:
            try:
                self.client.index(index=index,id=eid,document=doc)
                return True
            except Exception:
                pass
        self._buffer_offline(doc,index)
        return False

    def write_log(self, normalized_log):
        return self._write(normalized_log)

    def write_alert(self, alert):
        return self._write(alert,True)

    def bulk_write_logs(self, normalized_logs):
        success=0
        for document in normalized_logs:
            success += self.write_log(document)
        return {'success':success,'failed':0,'buffered':len(normalized_logs)-success}

    def flush_offline_buffer(self):
        # One writer owns each spool path; atomic replacement preserves all failed/unattempted items.
        path=Path(self.offline_buffer_path)
        if not self.is_connected or not path.exists(): return 0
        with self._buffer_lock:
            entries=[json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            remaining=[];success=0
            for entry in entries:
                try:
                    self.client.index(index=entry['_index'],id=entry.get('_id') or entry['_source'].get('alert_id') or entry['_source'].get('event',{}).get('id'),document=entry['_source'])
                    success+=1
                except Exception:
                    remaining.append(entry)
            temporary=path.with_suffix(path.suffix+'.tmp')
            with temporary.open('w',encoding='utf-8') as handle:
                for entry in remaining: handle.write(json.dumps(entry)+'\n')
                handle.flush();os.fsync(handle.fileno())
            os.replace(temporary,path)
            return success

    def search_logs(self, query_string: str, dataset: str = "*", size: int = 10) -> List[Dict]:
        """Simple search helper for testing."""
        if not self.is_connected:
            print("[OFFLINE] Cannot search — Elasticsearch not connected.")
            return []

        index = f"siem-logs-{dataset}-*"
        try:
            resp = self.client.search(
                index=index,
                body={"query": {"query_string": {"query": query_string}}, "size": size}
            )
            return [hit["_source"] for hit in resp["hits"]["hits"]]
        except Exception as e:
            print(f"[ERROR] Search failed: {e}")
            return []

    def get_alert_stats(self) -> Dict[str, Any]:
        """Returns high-level alert stats from Elasticsearch."""
        if not self.is_connected:
            return {}
        try:
            resp = self.client.search(
                index="siem-alerts-*",
                body={
                    "size": 0,
                    "aggs": {
                        "by_severity": {"terms": {"field": "severity"}},
                        "total": {"value_count": {"field": "alert_id"}},
                    }
                }
            )
            buckets = resp["aggregations"]["by_severity"]["buckets"]
            return {b["key"]: b["doc_count"] for b in buckets}
        except Exception as e:
            return {"error": str(e)}


def _flatten_for_es(doc: Dict[str, Any]) -> Dict[str, Any]:
    """
    Legacy utility: flatten nested dicts (event, source, destination, user) into
    dot-notation keys so ES can index them properly without conflicts.
    """
    flat = {}
    for key, val in doc.items():
        if isinstance(val, dict):
            for sub_key, sub_val in val.items():
                flat[f"{key}.{sub_key}"] = sub_val
        else:
            flat[key] = val
    return flat


# ─── Quick Self-Test ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    from collector.src.collectors.windows_events import WindowsEventsCollector, WindowsEventNormalizer
    from collector.src.collectors.vpc_flow import VPCFlowCollector, VPCFlowNormalizer

    print("\n[INFO] ElasticsearchWriter — Self Test")
    print("=" * 55)

    writer = ElasticsearchWriter()

    # Collect Windows Events
    win_collector = WindowsEventsCollector()
    win_events = win_collector.collect()
    win_normalized = [WindowsEventNormalizer.normalize(e) for e in win_events]
    
    result = writer.bulk_write_logs(win_normalized)
    status = "LIVE" if writer.is_connected else "OFFLINE"
    print(f"\n[Windows Events] Status: {status} | Written: {result}")

    # Collect VPC Flow Logs
    vpc_collector = VPCFlowCollector()
    vpc_lines = vpc_collector.collect()
    vpc_normalized = VPCFlowNormalizer.parse_batch(vpc_lines)

    result2 = writer.bulk_write_logs(vpc_normalized)
    print(f"[VPC Flow Logs]  Status: {status} | Written: {result2}")

    # Attempt to flush offline buffer if it exists
    flushed = writer.flush_offline_buffer()
    if flushed:
        print(f"[Buffer Flush]   Replayed {flushed} buffered docs into ES.")

    if writer.is_connected:
        # Test search
        print("\n[Search Test] Querying siem-logs-windows_events-*...")
        results = writer.search_logs("event.outcome:failure", dataset="windows_events", size=3)
        for r in results:
            print(f"  -> {r.get('event.action')} | IP: {r.get('source.ip')} | Outcome: {r.get('event.outcome')}")
