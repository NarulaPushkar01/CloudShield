import sys
import os
import re
from datetime import datetime, timezone
from typing import Dict, Any, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from shared.schemas.ecs_schema import NormalizedLog, Event, Source, Destination, User, CloudMetadata

class CloudTrailNormalizer:
    """Transforms raw AWS CloudTrail JSON into ECS NormalizedLog."""
    
    @staticmethod
    def normalize(raw: dict) -> NormalizedLog:
        user_identity = raw.get("userIdentity", {})
        user_name = user_identity.get("userName") or user_identity.get("principalId")
        
        is_failure = "Failure" in str(raw.get("responseElements", {})) or "errorMessage" in raw
        outcome = "failure" if is_failure else "success"
        
        event_name = raw.get("eventName", "unknown")
        category = "authentication" if "Login" in event_name else ("iam" if "User" in event_name or "Policy" in event_name else "cloud_management")

        return NormalizedLog(
            timestamp=raw.get("eventTime") or datetime.now(timezone.utc),
            aws={"policy_arn":raw.get("requestParameters",{}).get("policyArn")},
            event=Event(
                action=event_name,
                category=category,
                outcome=outcome,
                dataset="cloudtrail"
            ),
            source=Source(
                ip=raw.get("sourceIPAddress")
            ),
            user=User(
                name=user_name,
                id=user_identity.get("principalId")
            ),
            cloud=CloudMetadata(
                provider="aws",
                region=raw.get("awsRegion", "us-east-1"),
                account_id=raw.get("recipientAccountId") or user_identity.get("accountId")
            ),
            raw_payload=raw
        )

class SyslogNormalizer:
    """Transforms raw Syslog dictionaries into ECS NormalizedLog."""

    SSH_FAILED_REGEX = re.compile(r"Failed password for (?:invalid user )?(?P<user>\w+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
    SSH_ACCEPTED_REGEX = re.compile(r"Accepted (?:password|publickey) for (?P<user>\w+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")

    @classmethod
    def normalize(cls, raw: dict) -> NormalizedLog:
        msg = raw.get("message", "")
        app = raw.get("app_name", "")
        client_ip = raw.get("client_ip")
        
        source_ip = client_ip
        target_user = None
        action = app or "syslog_event"
        outcome = "unknown"
        category = "system"

        # Check for authentication failures and logins
        if "authentication failure" in msg or "Failed password" in msg or "FAILED" in msg or "incorrect password" in msg or "Invalid user" in msg:
            category = "authentication"
            outcome = "failure"
            if "sshd" in app or "tty=ssh" in msg or "sshd:auth" in msg:
                action = "ssh_login"
            elif "sudo" in app or "sudo:auth" in msg:
                action = "sudo_command"
            elif "su" in app or "su:auth" in msg:
                action = "su_elevation"
            else:
                action = "user_login"
            
            failed_match = cls.SSH_FAILED_REGEX.search(msg)
            if failed_match:
                target_user = failed_match.group("user")
                source_ip = failed_match.group("ip")
        elif "Accepted" in msg:
            category = "authentication"
            action = "ssh_login"
            outcome = "success"
            accepted_match = cls.SSH_ACCEPTED_REGEX.search(msg)
            if accepted_match:
                target_user = accepted_match.group("user")
                source_ip = accepted_match.group("ip")
        elif ("sudo" in app or "sudo" in msg) and "COMMAND=" in msg:
            action = "sudo_command"
            outcome = "success"
        elif "new user:" in msg or app in ("useradd", "adduser"):
            action = "user_account_created"
            outcome = "success"

        if not target_user:
            m_user = re.search(r"(?:for (?:invalid user )?|user=|name=)(\w+)", msg)
            if m_user:
                target_user = m_user.group(1)

        if not source_ip:
            m_ip = re.search(r"(?:from |rhost=)(\d{1,3}(?:\.\d{1,3}){3})", msg)
            if m_ip:
                source_ip = m_ip.group(1)
            else:
                source_ip = "127.0.0.1"

        return NormalizedLog(
            event=Event(
                action=action,
                category=category,
                outcome=outcome,
                dataset="syslog"
            ),
            source=Source(ip=source_ip),
            user=User(name=target_user) if target_user else None,
            raw_payload=raw
        )

class UnifiedNormalizer:
    """Router that automatically selects appropriate normalizer based on payload format."""

    @staticmethod
    def normalize(raw: dict) -> NormalizedLog:
        if raw.get("dataset") == "s3_access" or ("aws" in raw and "s3" in raw.get("aws", {})):
            # S3 Access log
            return NormalizedLog(
                event=Event(
                    action=raw.get("event", {}).get("action", "s3_access"),
                    category="storage",
                    outcome=raw.get("event", {}).get("outcome", "success"),
                    dataset="s3_access"
                ),
                source=Source(ip=raw.get("source", {}).get("ip")),
                user=User(name=raw.get("user", {}).get("name")),
                cloud=CloudMetadata(provider="aws", region="us-east-1"),
                raw_payload=raw
            )
        elif raw.get("dataset") == "syslog" or "hostname" in raw or "facility" in raw:
            return SyslogNormalizer.normalize(raw)
        else:
            return CloudTrailNormalizer.normalize(raw)

if __name__ == "__main__":
    # Test 1: CloudTrail
    raw_cloudtrail = {
        "eventName": "ConsoleLogin",
        "sourceIPAddress": "198.51.100.99",
        "errorMessage": "Failed authentication",
        "userIdentity": {"userName": "root"}
    }
    norm_ct = UnifiedNormalizer.normalize(raw_cloudtrail)
    print(f"[OK] CloudTrail -> ECS: {norm_ct.event.action} | User: {norm_ct.user.name} | Outcome: {norm_ct.event.outcome}")

    # Test 2: Syslog SSH Failure
    raw_syslog = {
        "dataset": "syslog",
        "app_name": "sshd",
        "client_ip": "10.0.0.1",
        "message": "Failed password for invalid user admin from 203.0.113.50 port 44122 ssh2"
    }
    norm_sys = UnifiedNormalizer.normalize(raw_syslog)
    print(f"[OK] Syslog -> ECS: {norm_sys.event.action} | User: {norm_sys.user.name} | IP: {norm_sys.source.ip} | Outcome: {norm_sys.event.outcome}")
