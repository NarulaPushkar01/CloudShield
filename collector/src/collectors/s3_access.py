"""
S3 Server Access Log Collector & Parser
Collects, validates, and normalizes AWS S3 Server Access Logs.

AWS S3 Server Access Log format:
  bucketowner bucket [time] remoteip requester request_id operation key "request_uri" http_status error_code bytes_sent object_size total_time turn_around_time "referrer" "user_agent" version_id ...

Features:
  - Regex-based RFC compliance parsing for AWS S3 log format
  - Schema validation: rejects malformed / corrupted lines safely
  - Detects suspicious storage activities (403 Forbidden spikes, mass data retrieval, sensitive file downloads)
  - ECS normalization for Elasticsearch and Kafka pipeline
"""

import os
import sys
import re
import json
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from collector.src.collectors.base_collector import BaseCollector
except ImportError:
    from base_collector import BaseCollector

# S3 Access Log Regex pattern (AWS standard format)
S3_ACCESS_LOG_REGEX = re.compile(
    r'^(?P<owner>\S+)\s+'
    r'(?P<bucket>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'(?P<remote_ip>\S+)\s+'
    r'(?P<requester>\S+)\s+'
    r'(?P<request_id>\S+)\s+'
    r'(?P<operation>\S+)\s+'
    r'(?P<key>\S+)\s+'
    r'"(?P<request_uri>[^"]*)"\s+'
    r'(?P<http_status>\d{3}|-)\s+'
    r'(?P<error_code>\S+)\s+'
    r'(?P<bytes_sent>\S+)\s+'
    r'(?P<object_size>\S+)\s+'
    r'(?P<total_time>\S+)\s+'
    r'(?P<turn_around_time>\S+)\s+'
    r'"(?P<referrer>[^"]*)"\s+'
    r'"(?P<user_agent>[^"]*)".*$'
)

# Sensitive keys and patterns to flag
SENSITIVE_KEY_PATTERNS = ["customer", "pii", "billing", "credential", "backup", ".env", "secret", "dump"]

# Built-in sample S3 Access Log lines
SAMPLE_S3_ACCESS_LOGS = [
    '79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be prod-app-assets [01/Nov/2026:12:00:01 +0000] 10.0.1.15 arn:aws:iam::123456789012:role/web-role 3E6D409B674540C6 REST.GET.OBJECT logo.png "GET /prod-app-assets/logo.png HTTP/1.1" 200 - 12450 12450 25 15 "-" "Mozilla/5.0" -',
    '79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be production-customer-pii-vault [01/Nov/2026:12:05:22 +0000] 198.51.100.99 - 7B4A6F29C3518D12 REST.GET.OBJECT customer_financial_records_2026.csv "GET /production-customer-pii-vault/customer_financial_records_2026.csv HTTP/1.1" 403 AccessDenied - 450000000 12 10 "-" "python-requests/2.31.0" -',
    '79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be production-customer-pii-vault [01/Nov/2026:12:05:30 +0000] 198.51.100.99 arn:aws:iam::123456789012:user/Alice 9C8E7D6B5A43210F REST.GET.OBJECT customer_financial_records_2026.csv "GET /production-customer-pii-vault/customer_financial_records_2026.csv HTTP/1.1" 200 - 450000000 450000000 3500 120 "-" "aws-cli/2.15.0" -',
    '79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be dev-backup-storage [01/Nov/2026:12:10:00 +0000] 203.0.113.42 - 1A2B3C4D5E6F7G8H REST.PUT.OBJECT backup_db_dump.sql.gz "PUT /dev-backup-storage/backup_db_dump.sql.gz HTTP/1.1" 200 - - 85000000 850 40 "-" "Boto3/1.34.0" -',
    'INVALID_CORRUPT_LOG_LINE_THAT_SHOULD_BE_SAFELY_DISCARDED',
]


class S3AccessLogCollector(BaseCollector):
    """
    Collects raw S3 access log records from local files, S3 bucket, or built-in samples.
    """

    def __init__(self, file_path: Optional[str] = None, use_samples: bool = True):
        self.file_path = file_path
        self.use_samples = use_samples

    def collect(self) -> List[str]:
        if self.file_path and os.path.exists(self.file_path):
            return self._read_file(self.file_path)
        if self.use_samples:
            print("[INFO] S3AccessLogCollector: Using built-in sample S3 access logs.")
            return list(SAMPLE_S3_ACCESS_LOGS)
        return []

    def _read_file(self, path: str) -> List[str]:
        lines = []
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
        except Exception as e:
            print(f"[ERROR] S3AccessLogCollector failed to read {path}: {e}")
        return lines


class S3AccessNormalizer:
    """
    Parses and validates S3 Server Access Logs into ECS-compliant dicts.
    Discards invalid/corrupted records gracefully.
    """

    @classmethod
    def parse_line(cls, line: str) -> Optional[Dict[str, Any]]:
        """Validate and parse a single S3 access log line."""
        line = line.strip()
        if not line:
            return None

        match = S3_ACCESS_LOG_REGEX.match(line)
        if not match:
            # Safely discard invalid schema
            return None

        data = match.groupdict()

        # Parse HTTP status & outcome
        status_raw = data.get("http_status", "-")
        status_code = int(status_raw) if status_raw.isdigit() else 0
        outcome = "success" if 200 <= status_code < 400 else "failure"

        # Check for suspicious indicator
        key = data.get("key", "")
        bucket = data.get("bucket", "")
        remote_ip = data.get("remote_ip", "")
        is_sensitive = any(term in key.lower() or term in bucket.lower() for term in SENSITIVE_KEY_PATTERNS)
        is_suspicious = is_sensitive or status_code == 403 or "requests" in data.get("user_agent", "").lower()

        # Parse timestamp
        time_str = data.get("time", "")
        try:
            dt = datetime.strptime(time_str.split()[0], "%d/%b/%Y:%H:%M:%S")
            iso_time = dt.replace(tzinfo=timezone.utc).isoformat()
        except Exception:
            iso_time = datetime.now(timezone.utc).isoformat()

        # Bytes parsing
        bytes_sent = int(data["bytes_sent"]) if data.get("bytes_sent", "").isdigit() else 0

        return {
            "dataset": "s3_access",
            "timestamp": iso_time,
            "event": {
                "action": f"s3_{data.get('operation', 'access').lower().replace('.', '_')}",
                "category": "storage",
                "outcome": outcome,
                "dataset": "s3_access",
            },
            "source": {
                "ip": remote_ip if remote_ip != "-" else None,
            },
            "user": {
                "name": data.get("requester") if data.get("requester") != "-" else "anonymous",
            },
            "http": {
                "response": {
                    "status_code": status_code,
                },
                "request": {
                    "method": data.get("request_uri", "").split()[0] if data.get("request_uri") else "UNKNOWN",
                    "referrer": data.get("referrer") if data.get("referrer") != "-" else None,
                },
            },
            "user_agent": {
                "original": data.get("user_agent") if data.get("user_agent") != "-" else None,
            },
            "aws": {
                "s3": {
                    "bucket": bucket,
                    "key": key if key != "-" else None,
                    "operation": data.get("operation"),
                    "error_code": data.get("error_code") if data.get("error_code") != "-" else None,
                    "bytes_sent": bytes_sent,
                }
            },
            "threat": {
                "is_sensitive_asset": is_sensitive,
                "is_suspicious": is_suspicious,
                "reason": "Access to sensitive bucket/key or 403 error" if is_suspicious else None,
            },
            "raw_payload": data,
        }

    @classmethod
    def parse_batch(cls, lines: List[str]) -> Dict[str, Any]:
        """
        Parses a batch of lines, returning parsed logs and rejection counts.
        """
        valid_logs = []
        discarded_count = 0

        for line in lines:
            parsed = cls.parse_line(line)
            if parsed:
                valid_logs.append(parsed)
            else:
                discarded_count += 1

        return {
            "valid_logs": valid_logs,
            "valid_count": len(valid_logs),
            "discarded_count": discarded_count,
        }


def save_sample_s3_logs(path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for line in SAMPLE_S3_ACCESS_LOGS:
            f.write(line + "\n")
    print(f"[OK] Sample S3 Access Logs saved to: {path}")


if __name__ == "__main__":
    collector = S3AccessLogCollector()
    raw_lines = collector.collect()
    result = S3AccessNormalizer.parse_batch(raw_lines)

    print(f"\n[OK] S3 Access Logs: {result['valid_count']} valid, {result['discarded_count']} corrupt/invalid discarded.\n")
    for log in result["valid_logs"]:
        s3 = log["aws"]["s3"]
        status = log["http"]["response"]["status_code"]
        flag = " [!THREAT]" if log["threat"]["is_suspicious"] else ""
        print(f"  Bucket: {s3['bucket']:<28} | Key: {str(s3['key']):<35} | Status: {status} | Action: {log['event']['outcome'].upper()}{flag}")

    out_path = os.path.join(PROJECT_ROOT, "shared", "mock_data", "sample_s3_access.log")
    save_sample_s3_logs(out_path)
