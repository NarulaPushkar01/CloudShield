"""
Detection & Correlation Engine Service (detection/src/main.py)
Consumes normalized logs from Kafka topic 'siem.logs.normalized',
evaluates detection rules, generates alerts, and forwards them to:
  1. Kafka topic 'siem.alerts'
  2. Elasticsearch index 'siem-alerts-*'
"""

import sys
import os
import json
import time
from typing import List, Dict, Any, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scripts.normalize_for_dashboard import normalize
from detection.src.engine.rule_parser import RuleParser
from detection.src.engine.rule_evaluator import RuleEvaluator
from collector.src.es_writer import ElasticsearchWriter
from collector.src.kafka_forwarder import KafkaForwarder

try:
    from kafka import KafkaConsumer
    KAFKA_AVAILABLE = True
except ImportError:
    KAFKA_AVAILABLE = False


class DetectionService:
    """
    Continuous detection service monitoring Kafka normalized log stream.
    """

    def __init__(self, rules_dir: Optional[str] = None):
        self.rules_dir = rules_dir or os.path.join(PROJECT_ROOT, "detection", "rules")
        self.evaluator = RuleEvaluator()
        self.es_writer = ElasticsearchWriter()
        self.kafka_forwarder = KafkaForwarder(default_raw_topic="siem.alerts")
        self.rules = []
        self.stats = {"logs_processed": 0, "alerts_fired": 0}
        self.load_rules()

    def load_rules(self):
        """Loads all YAML rules from detection/rules/."""
        self.rules = RuleParser.load_all_rules(self.rules_dir)
        print(f"[INFO] DetectionService: Loaded {len(self.rules)} active detection rules.")

    def process_single_log(self, log_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Evaluates a single log event and writes any generated alerts."""
        log_dict = normalize(log_dict, os.getenv("CLOUDSHIELD_TENANT_ID"), os.getenv("CLOUDSHIELD_ENVIRONMENT_ID"))
        alerts = self.evaluator.process_log(log_dict, self.rules)
        self.stats["logs_processed"] += 1

        self.last_delivery_ok = True
        for alert in alerts:
            self.stats["alerts_fired"] += 1
            print(f"🚨 [ALERT FIRED] [{alert['severity']}] {alert['rule_name']} (Target: {alert.get('target_resource') or alert.get('target_user')})")

            # 1. Publish to Kafka siem.alerts
            delivered_kafka = self.kafka_forwarder.send_raw_log(alert, topic="siem.alerts")

            # 2. Write to Elasticsearch siem-alerts-*
            delivered_es = self.es_writer.write_alert(alert)
            self.last_delivery_ok = self.last_delivery_ok and delivered_kafka and delivered_es

        return alerts

    def run_kafka_consumer(self, topic: str = "siem.logs.normalized", max_messages: Optional[int] = None):
        """Streams logs from Kafka topic in real-time."""
        if not KAFKA_AVAILABLE or not self.kafka_forwarder.is_connected:
            print("[OFFLINE] Kafka consumer unavailable. Use process_single_log() for offline evaluation.")
            return

        print(f"[INFO] DetectionService listening for security logs on Kafka topic '{topic}'...")
        consumer = KafkaConsumer(
            topic,
            bootstrap_servers=self.kafka_forwarder.bootstrap_servers,
            auto_offset_reset="latest",
            value_deserializer=lambda m: json.loads(m.decode("utf-8")),
            group_id=os.getenv("CLOUDSHIELD_DETECTION_GROUP", "cloudshield-detection-v5"),
            enable_auto_commit=False
        )

        try:
            for message in consumer:
                self.process_single_log(message.value)
                if not self.last_delivery_ok:
                    raise RuntimeError("Delivery incomplete; offset not committed. Inspect spool/broker before restarting.")
                consumer.commit()
                if max_messages and self.stats["logs_processed"] >= max_messages:
                    break
        except KeyboardInterrupt:
            print("[INFO] Detection consumer stopped.")
        finally:
            consumer.close()


if __name__ == "__main__":
    DetectionService().run_kafka_consumer()
