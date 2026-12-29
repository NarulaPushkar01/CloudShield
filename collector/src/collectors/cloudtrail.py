import os
import json
import gzip
from typing import List, Dict, Any, Optional

try:
    from .base_collector import BaseCollector
except (ImportError, ValueError):
    from base_collector import BaseCollector

class CloudTrailCollector(BaseCollector):
    """
    CloudTrail log collector supporting:
    1. Local JSON / JSON.GZ files
    2. AWS S3 bucket polling (via boto3)
    """

    def __init__(
        self,
        sample_file_path: Optional[str] = None,
        s3_bucket: Optional[str] = None,
        s3_prefix: Optional[str] = None,
        aws_region: str = "us-east-1"
    ):
        self.sample_file_path = sample_file_path
        self.s3_bucket = s3_bucket
        self.s3_prefix = s3_prefix or "AWSLogs/"
        self.aws_region = aws_region
        self.s3_client = None

        if self.s3_bucket:
            try:
                import boto3
                self.s3_client = boto3.client("s3", region_name=self.aws_region)
                print(f"[INFO] CloudTrailCollector connected to S3 Bucket: {self.s3_bucket}")
            except Exception as e:
                print(f"[WARN] AWS S3 init failed ({e}). Falling back to local mode.")
                self.s3_client = None

    def collect(self) -> List[Dict[str, Any]]:
        """Collect logs from S3 if configured, otherwise from local file."""
        if self.s3_client and self.s3_bucket:
            return self.collect_from_s3()
        elif self.sample_file_path:
            return self.collect_from_local_file(self.sample_file_path)
        return []

    def collect_from_local_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Read records from local .json or .json.gz file."""
        if not os.path.exists(file_path):
            print(f"[WARN] File not found: {file_path}")
            return []

        try:
            if file_path.endswith(".gz"):
                with gzip.open(file_path, "rt", encoding="utf-8") as f:
                    data = json.load(f)
            else:
                with open(file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)

            if isinstance(data, dict):
                # Standard AWS CloudTrail wraps events in 'Records' array
                return data.get("Records", [data])
            elif isinstance(data, list):
                return data
        except Exception as e:
            print(f"[ERROR] Failed to read {file_path}: {e}")
        return []

    def collect_from_s3(self, max_keys: int = 10) -> List[Dict[str, Any]]:
        """Poll and download recent CloudTrail log files from S3 bucket."""
        records: List[Dict[str, Any]] = []
        if not self.s3_client:
            return records

        try:
            response = self.s3_client.list_objects_v2(
                Bucket=self.s3_bucket,
                Prefix=self.s3_prefix,
                MaxKeys=max_keys
            )
            contents = response.get("Contents", [])
            for obj in contents:
                key = obj.get("Key", "")
                if key.endswith((".json", ".json.gz")):
                    s3_obj = self.s3_client.get_object(Bucket=self.s3_bucket, Key=key)
                    body = s3_obj["Body"].read()

                    if key.endswith(".gz"):
                        decompressed = gzip.decompress(body).decode("utf-8")
                        payload = json.loads(decompressed)
                    else:
                        payload = json.loads(body.decode("utf-8"))

                    events = payload.get("Records", [payload]) if isinstance(payload, dict) else payload
                    records.extend(events)
        except Exception as e:
            print(f"[ERROR] Error reading from S3: {e}")

        return records

if __name__ == "__main__":
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    mock_file = os.path.join(project_root, "shared", "mock_data", "sample_cloudtrail_log.json")
    
    collector = CloudTrailCollector(sample_file_path=mock_file)
    logs = collector.collect()
    print(f"[OK] CloudTrailCollector fetched {len(logs)} event(s).")
    if logs:
        print(f"First Event: {logs[0].get('eventName')} from {logs[0].get('sourceIPAddress')}")
