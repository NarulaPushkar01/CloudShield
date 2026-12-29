"""
Unified Ingestion Pipeline (pipeline.py)
Member 1's complete Week 2 add-on:

Runs ALL 5 log sources simultaneously and pipes them through:
  1. Collect  (CloudTrail / Syslog / Windows / VPC Flow / Mock Simulator)
  2. Normalize (UnifiedNormalizer → ECS NormalizedLog / dict)
  3. Kafka Publish  (siem.logs.normalized)
  4. Elasticsearch Write (siem-logs-* indices)

Usage:
  python -m collector.src.pipeline --sources all --count 10
  python -m collector.src.pipeline --sources cloudtrail windows vpc_flow
"""

import os
import sys
import time
import argparse
import threading
from typing import List, Dict, Any
from datetime import datetime

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from collector.src.collectors.cloudtrail import CloudTrailCollector
from collector.src.collectors.syslog import SyslogCollector
from collector.src.collectors.windows_events import WindowsEventsCollector, WindowsEventNormalizer
from collector.src.collectors.vpc_flow import VPCFlowCollector, VPCFlowNormalizer
from collector.src.collectors.s3_access import S3AccessLogCollector, S3AccessNormalizer
from collector.src.inventory import export_complete_topology
from collector.src.mock_generator import AttackSimulator
from collector.src.normalizer.ecs_normalizer import UnifiedNormalizer
from collector.src.kafka_forwarder import KafkaForwarder
from collector.src.es_writer import ElasticsearchWriter


class IngestionPipeline:
    """
    Full end-to-end ingestion pipeline:
      Source -> Normalize -> Kafka -> Elasticsearch
    """

    def __init__(self):
        self.kafka = KafkaForwarder()
        self.es = ElasticsearchWriter()
        self.stats = {
            "cloudtrail": 0, "syslog": 0,
            "windows": 0, "vpc_flow": 0, "s3_access": 0, "stream": 0,
            "kafka_sent": 0, "es_written": 0, "es_buffered": 0
        }

    def _process_and_forward(self, normalized: Dict[str, Any], dataset: str):
        """Common step: Kafka publish + ES write for any normalized log."""
        # Kafka — works for pydantic and plain dict
        if hasattr(normalized, "model_dump"):
            payload = normalized.model_dump(mode="json")
        else:
            payload = normalized

        # Forward to Kafka
        from shared.schemas.ecs_schema import NormalizedLog
        if isinstance(normalized, NormalizedLog):
            sent = self.kafka.send_normalized_log(normalized)
        else:
            sent = self.kafka.send_raw_log(payload)

        if sent:
            self.stats["kafka_sent"] += 1

        # Write to Elasticsearch
        result = self.es.write_log(payload)
        if result:
            self.stats["es_written"] += 1
        else:
            self.stats["es_buffered"] += 1

    # ── Source Runners ────────────────────────────────────────

    def run_cloudtrail(self, file_path: str = None):
        mock_path = file_path or os.path.join(PROJECT_ROOT, "shared", "mock_data", "sample_cloudtrail_log.json")
        collector = CloudTrailCollector(sample_file_path=mock_path)
        raw_logs = collector.collect()
        for raw in raw_logs:
            norm = UnifiedNormalizer.normalize(raw)
            self._process_and_forward(norm, "cloudtrail")
            self.stats["cloudtrail"] += 1
        self.kafka.flush()
        print(f"  [CloudTrail]   +{self.stats['cloudtrail']} logs ingested")

    def run_windows_events(self, file_path: str = None):
        mock_path = file_path or os.path.join(PROJECT_ROOT, "shared", "mock_data", "sample_windows_events.json")
        collector = WindowsEventsCollector(sample_file_path=mock_path)
        raw_events = collector.collect()
        count = 0
        for raw in raw_events:
            norm_dict = WindowsEventNormalizer.normalize(raw)
            if norm_dict:
                self._process_and_forward(norm_dict, "windows_events")
                count += 1
        self.stats["windows"] += count
        self.kafka.flush()
        print(f"  [Windows Evts] +{count} logs ingested")

    def run_vpc_flow(self, file_path: str = None):
        mock_path = file_path or os.path.join(PROJECT_ROOT, "shared", "mock_data", "sample_vpc_flow.txt")
        collector = VPCFlowCollector(file_path=mock_path if os.path.exists(mock_path or "") else None)
        raw_lines = collector.collect()
        parsed = VPCFlowNormalizer.parse_batch(raw_lines)
        count = len(parsed)
        if count:
            result = self.es.bulk_write_logs(parsed)
            self.stats["vpc_flow"] += count
            self.stats["es_written"] += result.get("success", 0)
            self.stats["es_buffered"] += result.get("buffered", 0)
        self.kafka.flush()
        print(f"  [VPC Flow]     +{count} records ingested")

    def run_s3_access(self, file_path: str = None):
        mock_path = file_path or os.path.join(PROJECT_ROOT, "shared", "mock_data", "sample_s3_access.log")
        collector = S3AccessLogCollector(file_path=mock_path if os.path.exists(mock_path or "") else None)
        raw_lines = collector.collect()
        result = S3AccessNormalizer.parse_batch(raw_lines)
        valid_logs = result["valid_logs"]
        count = len(valid_logs)
        for log in valid_logs:
            self._process_and_forward(log, "s3_access")
        self.stats["s3_access"] += count
        self.kafka.flush()
        print(f"  [S3 Access]    +{count} logs ingested ({result['discarded_count']} invalid discarded)")

    def run_stream(self, total_events: int = 10, delay: float = 0.3):
        count = 0
        for raw in AttackSimulator.stream_logs(total_events=total_events, delay_seconds=delay):
            norm = UnifiedNormalizer.normalize(raw)
            self._process_and_forward(norm, "cloudtrail")
            count += 1
        self.stats["stream"] += count
        self.kafka.flush()
        print(f"  [Stream Sim]   +{count} events ingested")

    def run_syslog_server(self, port: int = 5140, self_test: bool = True):
        count_ref = [0]

        def on_log(raw_dict):
            norm = UnifiedNormalizer.normalize(raw_dict)
            self._process_and_forward(norm, "syslog")
            count_ref[0] += 1

        server = SyslogCollector(port=port, on_log_received=on_log)
        server.start_server()

        if self_test:
            time.sleep(0.3)
            SyslogCollector.send_test_message(target_port=port)
            time.sleep(0.5)
            server.stop_server()
            self.stats["syslog"] += count_ref[0]
            print(f"  [Syslog]       +{count_ref[0]} logs ingested (self-test)")
        else:
            print(f"  [Syslog]       Listening on UDP port {port}. Press Ctrl+C to stop.")
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                server.stop_server()
                self.stats["syslog"] += count_ref[0]
                print(f"  [Syslog]       Stopped. +{count_ref[0]} logs ingested.")

    # ── Main Runner ───────────────────────────────────────────

    def run(self, sources: List[str], stream_count: int = 8):
        print("\n" + "=" * 60)
        print("  CloudShield — Unified Ingestion Pipeline")
        print(f"  Sources: {', '.join(sources)}")
        print(f"  Kafka:  {'LIVE' if self.kafka.is_connected else 'OFFLINE'}")
        print(f"  ES:     {'LIVE' if self.es.is_connected else 'OFFLINE'}")
        print("=" * 60 + "\n")

        start = time.time()

        if "cloudtrail" in sources or "all" in sources:
            self.run_cloudtrail()
        if "windows" in sources or "all" in sources:
            self.run_windows_events()
        if "vpc_flow" in sources or "all" in sources:
            self.run_vpc_flow()
        if "s3_access" in sources or "all" in sources:
            self.run_s3_access()
        if "syslog" in sources or "all" in sources:
            self.run_syslog_server(self_test=True)
        if "stream" in sources or "all" in sources:
            self.run_stream(total_events=stream_count)

        # Flush any offline buffer
        flushed = self.es.flush_offline_buffer()

        elapsed = round(time.time() - start, 2)
        total = sum([
            self.stats["cloudtrail"], self.stats["windows"],
            self.stats["vpc_flow"], self.stats["s3_access"],
            self.stats["syslog"], self.stats["stream"]
        ])

        print("\n" + "=" * 60)
        print("  PIPELINE COMPLETE")
        print(f"  Total logs ingested : {total}")
        print(f"  Kafka sent          : {self.stats['kafka_sent']}")
        print(f"  ES live written     : {self.stats['es_written']}")
        print(f"  ES buffered (offline): {self.stats['es_buffered']}")
        if flushed:
            print(f"  ES buffer flushed   : {flushed}")
        print(f"  Time taken          : {elapsed}s")
        print("=" * 60 + "\n")

        self.kafka.close()


def main():
    parser = argparse.ArgumentParser(description="CloudShield Unified Ingestion Pipeline")
    parser.add_argument(
        "--sources", nargs="+",
        choices=["all", "cloudtrail", "windows", "vpc_flow", "s3_access", "syslog", "stream"],
        default=["all"],
        help="Which log sources to ingest"
    )
    parser.add_argument("--count", type=int, default=8,
                        help="Number of events for stream mode")
    parser.add_argument("--scan-inventory", action="store_true",
                        help="Run full AWS asset discovery and export topology graph")
    args = parser.parse_args()

    if args.scan_inventory:
        print("[INFO] Triggering AWS Asset Scanner and Graph Exporter...")
        topo = export_complete_topology()
        print(f"[OK] Topology scanned: {topo['summary']['total_nodes']} nodes, {topo['summary']['total_edges']} edges.")

    pipeline = IngestionPipeline()
    pipeline.run(sources=args.sources, stream_count=args.count)


if __name__ == "__main__":
    main()
