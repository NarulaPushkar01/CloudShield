"""
VPC Flow Logs Parser (AWS VPC Flow Logs v2+)
Collects and parses AWS VPC Flow Log records.

VPC Flow Log format (space-delimited):
  version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status

Supports:
  - Local .txt / .log file parsing
  - Compressed .gz file parsing
  - Inline sample data for offline dev
"""

import os
import sys
import gzip
import json
from typing import List, Dict, Any, Optional
from datetime import datetime

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from collector.src.collectors.base_collector import BaseCollector
except ImportError:
    from base_collector import BaseCollector

# VPC Flow Log field names (v2 default)
VPC_FLOW_FIELDS = [
    "version", "account_id", "interface_id",
    "srcaddr", "dstaddr",
    "srcport", "dstport",
    "protocol", "packets", "bytes",
    "start", "end",
    "action", "log_status"
]

# Protocol number → name
PROTOCOL_MAP = {
    "6": "tcp", "17": "udp", "1": "icmp",
    "47": "gre", "50": "esp", "51": "ah"
}

# Well-known suspicious destination ports
SUSPICIOUS_PORTS = {
    22: "SSH", 23: "Telnet", 3389: "RDP",
    4444: "Metasploit", 9001: "Tor", 6667: "IRC C2",
    1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL"
}

# Sample VPC Flow records (inline)
SAMPLE_VPC_FLOW_LINES = [
    "2 123456789012 eni-0a1b2c3d 10.0.1.15 203.0.113.45 49152 443 6 10 5000 1730490000 1730490060 ACCEPT OK",
    "2 123456789012 eni-0a1b2c3d 192.168.10.55 10.0.1.15 54822 22 6 3 180 1730490100 1730490110 ACCEPT OK",
    "2 123456789012 eni-0a1b2c3d 198.51.100.99 10.0.2.80 61000 3389 6 1 40 1730490200 1730490201 REJECT OK",
    "2 123456789012 eni-0a1b2c3d 10.0.1.15 8.8.8.8 55000 53 17 2 130 1730490300 1730490301 ACCEPT OK",
    "2 123456789012 eni-0a1b2c3d 45.33.32.156 10.0.0.1 36458 4444 6 15 750 1730490400 1730490500 REJECT OK",
    "2 123456789012 eni-0a1b2c3d 10.0.1.15 172.16.5.200 52000 5432 6 5 2500 1730490600 1730490620 ACCEPT OK",
]


class VPCFlowCollector(BaseCollector):
    """
    Collects VPC Flow Logs from:
      - Local file (.txt / .log / .gz)
      - Inline sample data (offline dev)
    """

    def __init__(self, file_path: Optional[str] = None, use_samples: bool = True):
        self.file_path = file_path
        self.use_samples = use_samples

    def collect(self) -> List[str]:
        """Returns raw VPC flow log lines (unparsed)."""
        if self.file_path and os.path.exists(self.file_path):
            return self._read_file(self.file_path)
        if self.use_samples:
            print("[INFO] VPCFlowCollector: Using built-in sample flow records.")
            return list(SAMPLE_VPC_FLOW_LINES)
        return []

    def _read_file(self, path: str) -> List[str]:
        lines = []
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt", encoding="utf-8") as f:
                    lines = f.readlines()
            else:
                with open(path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
            # Skip header line if present
            if lines and lines[0].startswith("version"):
                lines = lines[1:]
        except Exception as e:
            print(f"[ERROR] VPCFlowCollector failed to read {path}: {e}")
        return [l.strip() for l in lines if l.strip() and l.strip() != "-"]


class VPCFlowNormalizer:
    """Parses raw VPC Flow Log lines into ECS-compatible dicts."""

    @staticmethod
    def parse_line(line: str) -> Optional[Dict[str, Any]]:
        """Parse a single space-delimited VPC flow log line."""
        parts = line.strip().split()
        if len(parts) < len(VPC_FLOW_FIELDS):
            return None

        record = dict(zip(VPC_FLOW_FIELDS, parts))

        # Skip NODATA or SKIPDATA records
        if record.get("log_status") in ("NODATA", "SKIPDATA"):
            return None

        src_port = int(record.get("srcport", 0))
        dst_port = int(record.get("dstport", 0))
        action = record.get("action", "UNKNOWN")
        protocol_num = record.get("protocol", "0")
        protocol_name = PROTOCOL_MAP.get(protocol_num, f"proto_{protocol_num}")

        # Detect suspicious destination ports
        suspicious_label = SUSPICIOUS_PORTS.get(dst_port) or SUSPICIOUS_PORTS.get(src_port)

        # Build ECS dict
        try:
            start_dt = datetime.utcfromtimestamp(int(record.get("start", 0))).isoformat() + "Z"
        except Exception:
            start_dt = None

        return {
            "dataset": "vpc_flow",
            "timestamp": start_dt,
            "event": {
                "action": f"network_{action.lower()}",
                "category": "network",
                "outcome": "success" if action == "ACCEPT" else "failure",
                "dataset": "vpc_flow",
            },
            "source": {
                "ip": record.get("srcaddr"),
                "port": src_port,
            },
            "destination": {
                "ip": record.get("dstaddr"),
                "port": dst_port,
            },
            "network": {
                "protocol": protocol_name,
                "bytes": int(record.get("bytes", 0)),
                "packets": int(record.get("packets", 0)),
                "direction": "outbound" if record.get("srcaddr", "").startswith("10.") else "inbound",
            },
            "aws": {
                "vpc": {
                    "action": action,
                    "interface_id": record.get("interface_id"),
                    "account_id": record.get("account_id"),
                }
            },
            "threat": {
                "indicator": suspicious_label,
                "is_suspicious": suspicious_label is not None,
            },
            "raw_payload": record,
        }

    @classmethod
    def parse_batch(cls, lines: List[str]) -> List[Dict[str, Any]]:
        parsed = []
        for line in lines:
            result = cls.parse_line(line)
            if result:
                parsed.append(result)
        return parsed


def save_sample_vpc_logs(path: str):
    """Saves sample VPC flow lines to a .txt file."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n")
        for line in SAMPLE_VPC_FLOW_LINES:
            f.write(line + "\n")
    print(f"[OK] Sample VPC Flow logs saved to: {path}")


if __name__ == "__main__":
    collector = VPCFlowCollector()
    raw_lines = collector.collect()
    parsed = VPCFlowNormalizer.parse_batch(raw_lines)

    print(f"\n[OK] Parsed {len(parsed)} VPC Flow records:\n")
    for rec in parsed:
        src = rec["source"]
        dst = rec["destination"]
        threat = rec["threat"]
        net = rec["network"]
        flag = " [!SUSPICIOUS]" if threat["is_suspicious"] else ""
        print(
            f"  {src['ip']:<16} :{src['port']:<6} -> "
            f"{dst['ip']:<16} :{dst['port']:<6} | "
            f"{net['protocol'].upper():<4} {net['bytes']:>7} bytes | "
            f"Action: {rec['event']['outcome'].upper()}{flag}"
        )

    # Save samples for Elasticsearch writer testing
    out_path = os.path.join(PROJECT_ROOT, "shared", "mock_data", "sample_vpc_flow.txt")
    save_sample_vpc_logs(out_path)
