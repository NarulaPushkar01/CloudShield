"""Acknowledged Kafka forwarding. Disconnected sends return False; callers own durable retry.
Use a dedicated spool/consumer and reconcile delivery errors before committing offsets.
"""

import json
import os
import sys
import time
from typing import Dict, Any, List, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from shared.schemas.ecs_schema import NormalizedLog

try:
    from kafka import KafkaProducer
    from kafka.errors import NoBrokersAvailable
    KAFKA_AVAILABLE = True
except ImportError:
    KAFKA_AVAILABLE = False


class KafkaForwarder:
    """
    Acknowledged forwarder; callers must persist/retry records when False is returned.
    """

    def __init__(
        self,
        bootstrap_servers: Optional[str] = None,
        default_raw_topic: str = "siem.logs.raw",
        default_norm_topic: str = "siem.logs.normalized",
        request_timeout_ms: int = 3000,
        batch_size: int = 65536,    # 64KB batches
        linger_ms: int = 20,        # 20ms batch accumulation
    ):
        self.bootstrap_servers = bootstrap_servers or os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
        self.default_raw_topic = default_raw_topic
        self.default_norm_topic = default_norm_topic
        self.request_timeout_ms = request_timeout_ms
        self.batch_size = batch_size
        self.linger_ms = linger_ms
        self.producer = None
        self.is_connected = False
        self.stats = {"sent_count": 0, "batch_count": 0, "failed_count": 0}

        self._connect()

    def _connect(self):
        """Attempts high-throughput connection to Kafka broker."""
        if not KAFKA_AVAILABLE:
            print("[WARN] kafka-python package not installed. Running in offline/simulation mode.")
            return

        try:
            self.producer = KafkaProducer(
                bootstrap_servers=self.bootstrap_servers,
                value_serializer=lambda v: json.dumps(v, default=str).encode("utf-8"),
                key_serializer=lambda k: k.encode("utf-8") if k else None,
                request_timeout_ms=self.request_timeout_ms,
                batch_size=self.batch_size,
                linger_ms=self.linger_ms,
                acks="all", retries=5
            )
            self.is_connected = True
            print(f"[INFO] KafkaForwarder (High-Throughput Batching) connected to {self.bootstrap_servers}")
        except Exception as e:
            self.is_connected = False
            self.producer = None
            print(f"[OFFLINE] Kafka broker unreachable at {self.bootstrap_servers} ({type(e).__name__}).")

    def send_raw_log(self, raw_data: Dict[str, Any], topic: Optional[str] = None) -> bool:
        """Publishes raw unparsed log to Kafka."""
        target_topic = topic or self.default_raw_topic
        if self.is_connected and self.producer:
            try:
                self.producer.send(target_topic, value=raw_data).get(timeout=10)
                self.stats["sent_count"] += 1
                return True
            except Exception as e:
                self.stats["failed_count"] += 1
                return False
        return False

    def send_normalized_log(self, normalized_log: Any, topic: Optional[str] = None) -> bool:
        """Publishes a single ECS NormalizedLog into Kafka topic."""
        target_topic = topic or self.default_norm_topic
        if hasattr(normalized_log, "model_dump"):
            payload = normalized_log.model_dump(mode="json")
            key = normalized_log.source.ip if normalized_log.source and normalized_log.source.ip else "default"
        else:
            payload = normalized_log
            key = normalized_log.get("source", {}).get("ip", "default") if isinstance(normalized_log, dict) else "default"

        if self.is_connected and self.producer:
            try:
                self.producer.send(target_topic, key=key, value=payload).get(timeout=10)
                self.stats["sent_count"] += 1
                return True
            except Exception as e:
                self.stats["failed_count"] += 1
                return False
        return False

    def send_batch_normalized(self, logs: List[Any], topic: Optional[str] = None) -> int:
        """
        High-performance bulk dispatcher for lists of normalized logs.
        Leverages Kafka internal batch buffer with minimal I/O context switching.
        """
        if not logs:
            return 0

        count = sum(self.send_normalized_log(log, topic) for log in logs)
        self.stats['batch_count'] += 1
        return count

    def flush(self):
        """Flushes buffered records to the broker."""
        if self.is_connected and self.producer:
            self.producer.flush()

    def close(self):
        """Closes the Kafka producer connection cleanly."""
        if self.is_connected and self.producer:
            self.flush()
            self.producer.close()
            self.is_connected = False
            print("[INFO] KafkaForwarder connection flushed and closed.")

    def benchmark_throughput(self, count: int = 500) -> Dict[str, Any]:
        """
        Benchmarking tool to evaluate batch forwarding throughput and events/second.
        """
        from shared.schemas.ecs_schema import Event, Source
        sample_log = NormalizedLog(
            event=Event(action="BenchmarkTest", outcome="success", dataset="benchmark"),
            source=Source(ip="10.0.0.1")
        )
        batch = [sample_log] * count

        start_time = time.time()
        sent = self.send_batch_normalized(batch)
        self.flush()
        elapsed = time.time() - start_time

        events_per_sec = round(sent / elapsed, 2) if elapsed > 0 else count

        return {
            "total_sent": sent,
            "elapsed_seconds": round(elapsed, 4),
            "events_per_second": events_per_sec,
            "status": "ACKNOWLEDGED" if self.is_connected else "UNAVAILABLE"
        }


if __name__ == "__main__":
    forwarder = KafkaForwarder()
    print("\n[BENCHMARK] Running Kafka Batch Throughput Benchmark (500 events)...")
    res = forwarder.benchmark_throughput(500)
    print(f"  Result: {res['total_sent']} events sent in {res['elapsed_seconds']}s")
    print(f"  Throughput: {res['events_per_second']} events/sec (Status: {res['status']})")
    forwarder.close()
