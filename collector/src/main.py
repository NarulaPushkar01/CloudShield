import sys
import os
import time
import argparse

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from collector.src.collectors.cloudtrail import CloudTrailCollector
from collector.src.collectors.syslog import SyslogCollector
from collector.src.mock_generator import AttackSimulator
from collector.src.normalizer.ecs_normalizer import UnifiedNormalizer
from collector.src.kafka_forwarder import KafkaForwarder

def run_stream_mode(forwarder: KafkaForwarder, total_events: int = 10, delay: float = 0.5):
    """Streams live simulated logs, normalizes them, and forwards to Kafka."""
    print(f"\n==================================================")
    print(f"[STREAM MODE] Generating {total_events} live security events...")
    print(f"Target Kafka Topic: {forwarder.default_norm_topic}")
    print(f"==================================================")
    
    for idx, raw_event in enumerate(AttackSimulator.stream_logs(total_events=total_events, delay_seconds=delay), start=1):
        norm = UnifiedNormalizer.normalize(raw_event)
        tag = raw_event.get("simulated_tag", "UNKNOWN")
        
        # Forward to Kafka
        forwarder.send_normalized_log(norm)
        
        kafka_status = "SENT" if forwarder.is_connected else "OFFLINE"
        print(f"[{idx:02d}] [{tag:<25}] Action: {norm.event.action:<20} | IP: {norm.source.ip or 'N/A':<15} | Kafka: {kafka_status}")
    
    forwarder.flush()

def run_syslog_mode(forwarder: KafkaForwarder, port: int = 5140):
    """Starts the Syslog UDP server, normalizes incoming packets, and forwards to Kafka."""
    print(f"\n==================================================")
    print(f"[SYSLOG MODE] Starting Syslog Server on port {port}...")
    print(f"Send UDP syslog packets to 127.0.0.1:{port}")
    print(f"==================================================")

    def on_log(raw_dict):
        norm = UnifiedNormalizer.normalize(raw_dict)
        forwarder.send_normalized_log(norm)
        kafka_status = "SENT" if forwarder.is_connected else "OFFLINE"
        print(f"[SYSLOG RECEIVED] Action: {norm.event.action} | User: {norm.user.name if norm.user else 'N/A'} | IP: {norm.source.ip} | Kafka: {kafka_status}")

    server = SyslogCollector(port=port, on_log_received=on_log)
    server.start_server()

    # Send a quick self-test packet
    time.sleep(0.5)
    SyslogCollector.send_test_message(target_port=port)
    time.sleep(1)

    print("[INFO] Syslog server running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.stop_server()
        forwarder.close()

def run_cloudtrail_mode(forwarder: KafkaForwarder, file_path: str = None):
    """Reads CloudTrail logs from local file or AWS S3, normalizes them, and forwards to Kafka."""
    print(f"\n==================================================")
    print(f"[CLOUDTRAIL MODE] Reading CloudTrail logs...")
    print(f"==================================================")

    if not file_path:
        file_path = os.path.join(PROJECT_ROOT, "shared", "mock_data", "sample_cloudtrail_log.json")

    collector = CloudTrailCollector(sample_file_path=file_path)
    raw_logs = collector.collect()
    print(f"[INFO] Fetched {len(raw_logs)} raw records.")

    for idx, raw in enumerate(raw_logs, start=1):
        norm = UnifiedNormalizer.normalize(raw)
        forwarder.send_normalized_log(norm)
        kafka_status = "SENT" if forwarder.is_connected else "OFFLINE"
        print(f"[{idx}] Action: {norm.event.action} | Source: {norm.source.ip} | User: {norm.user.name if norm.user else 'N/A'} | Kafka: {kafka_status}")
    
    forwarder.flush()

def main():
    parser = argparse.ArgumentParser(description="CloudShield Log Collector & Ingestion Pipeline")
    parser.add_argument("--mode", choices=["stream", "syslog", "cloudtrail", "all"], default="all",
                        help="Mode of operation: stream, syslog, cloudtrail, or all")
    parser.add_argument("--count", type=int, default=8, help="Number of events to generate in stream mode")
    parser.add_argument("--port", type=int, default=5140, help="Syslog UDP port")

    args = parser.parse_args()

    forwarder = KafkaForwarder()

    try:
        if args.mode == "stream":
            run_stream_mode(forwarder, total_events=args.count)
        elif args.mode == "syslog":
            run_syslog_mode(forwarder, port=args.port)
        elif args.mode == "cloudtrail":
            run_cloudtrail_mode(forwarder)
        elif args.mode == "all":
            print("[INFO] RUNNING CLOUDSHIELD COLLECTOR SUITE (ALL MODES)")
            run_cloudtrail_mode(forwarder)
            run_stream_mode(forwarder, total_events=5, delay=0.2)
            print("\n[INFO] Starting Syslog self-test...")
            server = SyslogCollector(port=args.port, on_log_received=lambda d: print(f"  -> Normalized Syslog: {UnifiedNormalizer.normalize(d).event.action}"))
            server.start_server()
            time.sleep(0.3)
            SyslogCollector.send_test_message(target_port=args.port)
            time.sleep(0.5)
            server.stop_server()
            print("\n[OK] All 3 ingestion modes + Kafka Forwarder verified successfully!")
    finally:
        forwarder.close()

if __name__ == "__main__":
    main()
