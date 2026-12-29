"""
Windows Event Log Collector & Parser
Supports:
  1. Parsing mock/sample Windows Event XML or JSON
  2. Live Windows Event Log reading via `pywin32` (if available)
  3. WinRM remote collection from a Windows VM

Common Security Event IDs covered:
  4624 - Successful Logon
  4625 - Failed Logon
  4648 - Logon with explicit credentials (Pass-the-Hash)
  4672 - Admin/Special privileges assigned
  4688 - Process Creation
  4698 - Scheduled Task Created (Persistence)
  4720 - User account created
  4732 - User added to a Security group (Privilege Escalation)
"""

import os
import sys
import json
from typing import List, Dict, Any, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from collector.src.collectors.base_collector import BaseCollector
except ImportError:
    from base_collector import BaseCollector

# Windows Event ID → MITRE Technique mapping
EVENTID_MITRE_MAP = {
    4624: {"tactic": "Lateral Movement",     "technique": "T1078",    "category": "authentication"},
    4625: {"tactic": "Credential Access",    "technique": "T1110",    "category": "authentication"},
    4648: {"tactic": "Lateral Movement",     "technique": "T1550.002","category": "authentication"},
    4672: {"tactic": "Privilege Escalation", "technique": "T1078.003","category": "iam"},
    4688: {"tactic": "Execution",            "technique": "T1059",    "category": "process"},
    4698: {"tactic": "Persistence",          "technique": "T1053.005","category": "configuration"},
    4720: {"tactic": "Persistence",          "technique": "T1136.001","category": "iam"},
    4732: {"tactic": "Privilege Escalation", "technique": "T1098",    "category": "iam"},
}

SAMPLE_WINDOWS_EVENTS = [
    {
        "EventID": 4625,
        "TimeCreated": "2026-11-01T18:00:00Z",
        "Computer": "CORP-WIN-01",
        "SubjectUserName": "SYSTEM",
        "TargetUserName": "Administrator",
        "IpAddress": "192.168.10.55",
        "IpPort": "54821",
        "FailureReason": "Unknown user name or bad password",
        "LogonType": 3,
        "ProcessName": "C:\\Windows\\System32\\svchost.exe",
    },
    {
        "EventID": 4624,
        "TimeCreated": "2026-11-01T18:02:00Z",
        "Computer": "CORP-WIN-01",
        "SubjectUserName": "SYSTEM",
        "TargetUserName": "jdoe",
        "IpAddress": "10.0.1.20",
        "IpPort": "55001",
        "LogonType": 3,
        "ProcessName": "C:\\Windows\\System32\\lsass.exe",
    },
    {
        "EventID": 4688,
        "TimeCreated": "2026-11-01T18:05:00Z",
        "Computer": "CORP-WIN-01",
        "SubjectUserName": "jdoe",
        "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c whoami && net user",
        "IpAddress": "10.0.1.20",
    },
    {
        "EventID": 4720,
        "TimeCreated": "2026-11-01T18:10:00Z",
        "Computer": "CORP-WIN-01",
        "SubjectUserName": "jdoe",
        "TargetUserName": "backdoor_admin",
        "IpAddress": "10.0.1.20",
    },
    {
        "EventID": 4732,
        "TimeCreated": "2026-11-01T18:11:00Z",
        "Computer": "CORP-WIN-01",
        "SubjectUserName": "jdoe",
        "TargetUserName": "backdoor_admin",
        "GroupName": "Administrators",
        "IpAddress": "10.0.1.20",
    },
]


class WindowsEventsCollector(BaseCollector):
    """
    Collects Windows Security Event Log entries.
    Falls back to built-in sample data when no live source is available.
    """

    def __init__(
        self,
        sample_file_path: Optional[str] = None,
        use_live_wevtutil: bool = False,
        event_ids: Optional[List[int]] = None
    ):
        self.sample_file_path = sample_file_path
        self.use_live_wevtutil = use_live_wevtutil
        self.event_ids = event_ids or list(EVENTID_MITRE_MAP.keys())

    def collect(self) -> List[Dict[str, Any]]:
        """Collect Windows events from the best available source."""
        if self.sample_file_path and os.path.exists(self.sample_file_path):
            return self._load_from_file(self.sample_file_path)

        if self.use_live_wevtutil and sys.platform == "win32":
            return self._collect_live_wevtutil()

        # Fallback: built-in sample data
        print("[INFO] WindowsEventsCollector: Using built-in sample events.")
        return list(SAMPLE_WINDOWS_EVENTS)

    def _load_from_file(self, path: str) -> List[Dict[str, Any]]:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else [data]

    def _collect_live_wevtutil(self) -> List[Dict[str, Any]]:
        """
        Reads Windows Security event log using wevtutil.exe (no extra deps needed).
        Only works on Windows machines.
        """
        import subprocess, re
        events = []
        ids_query = " or ".join([f"EventID={eid}" for eid in self.event_ids])
        query = f"*[System[({ids_query})]]"
        try:
            result = subprocess.run(
                ["wevtutil", "qe", "Security",
                 f"/q:{query}", "/c:50", "/f:text", "/rd:true"],
                capture_output=True, text=True, timeout=15
            )
            # Parse text-format output into dicts
            current = {}
            for line in result.stdout.splitlines():
                line = line.strip()
                if line.startswith("Event["):
                    if current:
                        events.append(current)
                    current = {}
                elif ":" in line:
                    key, _, val = line.partition(":")
                    current[key.strip()] = val.strip()
            if current:
                events.append(current)
        except Exception as e:
            print(f"[WARN] wevtutil collection failed: {e}")
        return events


class WindowsEventNormalizer:
    """Converts raw Windows Event dict → ECS-compatible NormalizedLog dict."""

    @staticmethod
    def normalize(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        event_id = int(raw.get("EventID", 0))
        mitre = EVENTID_MITRE_MAP.get(event_id, {
            "tactic": "Unknown", "technique": "T0000", "category": "other"
        })

        # Determine outcome
        outcome = "success"
        if event_id in (4625, 4648):
            outcome = "failure" if event_id == 4625 else "unknown"

        # Build ECS-like dict
        normalized = {
            "dataset": "windows_events",
            "timestamp": raw.get("TimeCreated"),
            "event": {
                "id": str(event_id),
                "action": _event_id_to_action(event_id),
                "category": mitre["category"],
                "outcome": outcome,
                "dataset": "windows_events",
            },
            "source": {
                "ip": raw.get("IpAddress"),
                "port": raw.get("IpPort"),
            },
            "user": {
                "name": raw.get("TargetUserName") or raw.get("SubjectUserName"),
            },
            "host": {
                "name": raw.get("Computer"),
            },
            "process": {
                "name": raw.get("NewProcessName") or raw.get("ProcessName"),
                "command_line": raw.get("CommandLine"),
            },
            "mitre": {
                "tactic": mitre["tactic"],
                "technique": mitre["technique"],
            },
            "raw_payload": raw,
        }
        return normalized


def _event_id_to_action(event_id: int) -> str:
    return {
        4624: "user_logon_success",
        4625: "user_logon_failure",
        4648: "explicit_credential_logon",
        4672: "special_privileges_assigned",
        4688: "process_creation",
        4698: "scheduled_task_created",
        4720: "user_account_created",
        4732: "user_added_to_group",
    }.get(event_id, f"windows_event_{event_id}")


def save_sample_events(path: str):
    """Saves built-in samples to JSON for offline testing."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(SAMPLE_WINDOWS_EVENTS, f, indent=2)
    print(f"[OK] Sample Windows events saved to: {path}")


if __name__ == "__main__":
    collector = WindowsEventsCollector()
    raw_events = collector.collect()

    print(f"\n[OK] Collected {len(raw_events)} Windows Security Events:\n")
    for raw in raw_events:
        norm = WindowsEventNormalizer.normalize(raw)
        evt = norm["event"]
        user = norm["user"].get("name", "N/A")
        ip = norm["source"].get("ip", "N/A")
        print(
            f"  EventID {raw['EventID']:4d} | "
            f"Action: {evt['action']:<30} | "
            f"User: {user:<20} | "
            f"IP: {ip:<15} | "
            f"Outcome: {evt['outcome']}"
        )

    # Save samples for rest of team
    out_path = os.path.join(PROJECT_ROOT, "shared", "mock_data", "sample_windows_events.json")
    save_sample_events(out_path)
