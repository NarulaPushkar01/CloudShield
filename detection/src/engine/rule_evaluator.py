"""
Enhanced Rule Evaluator (rule_evaluator.py)
Evaluates logs against detection rules, tracks thresholds, and generates SIEM Alerts.
"""

import sys
import os
import time
import uuid
import hashlib
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from shared.schemas.ecs_schema import NormalizedLog
from shared.models.alert import Alert


class RuleEvaluator:
    """
    Stateful evaluation engine for single-event and threshold-based MITRE ATT&CK rules.
    """

    def __init__(self):
        self.threshold_cache = {}
        self.last_fired = {}
        self.seen_events = {}

    @staticmethod
    def field(document, path):
        value = document
        for part in path.split('.'):
            if not isinstance(value, dict):
                return None
            value = value.get(part)
        return value

    def evaluate_condition(self, log_dict, condition):
        if hasattr(log_dict, 'model_dump'):
            log_dict = log_dict.model_dump(mode='json')
        aliases = {'dataset': 'event.dataset', 'action': 'event.action', 'outcome': 'event.outcome'}
        for key, expected in condition.items():
            actual = self.field(log_dict, aliases.get(key, key))
            if key == 'dataset' and actual is None:
                actual = log_dict.get('dataset')
            if isinstance(expected, dict):
                # Unknown operators fail closed rather than silently broadening a rule.
                if set(expected) - {'in', 'gte'}:
                    return False
                if 'in' in expected and actual not in expected['in']:
                    return False
                if 'gte' in expected:
                    if isinstance(actual, bool) or not isinstance(actual, (int, float)) or actual < expected['gte']:
                        return False
            elif actual != expected:
                return False
        return True

    def check_threshold(self, log_dict, rule):
        threshold = rule.get('threshold', {})
        count = threshold.get('count', 1)
        window = threshold.get('time_window_seconds', 60)
        value = self.field(log_dict, threshold.get('field', 'source.ip'))
        if value is None:
            value = self.field(log_dict, 'source.ip') or self.field(log_dict, 'user.name') or self.field(log_dict, 'host.name') or 'local'
        if value is None:
            return False
        stamp = log_dict.get('@timestamp') or log_dict.get('timestamp')
        try:
            event_time = datetime.fromisoformat(stamp.replace('Z', '+00:00')).timestamp()
        except (TypeError, ValueError, AttributeError):
            return False
        # Correlation is isolated by trusted scope. Event IDs suppress replay duplicates.
        scope = (log_dict.get('tenant_id', ''), log_dict.get('environment_id', ''))
        key = (*scope, rule.get('id'), str(value))
        watermark = max(event_time, max((t for t, _ in self.threshold_cache.get(key, [])), default=event_time))
        current = [(t, eid) for t, eid in self.threshold_cache.get(key, []) if watermark - window <= t]
        eid = self.field(log_dict, 'event.id') or log_dict.get('id')
        if eid and any(previous == eid for _, previous in current):
            return False
        if event_time < watermark - window:
            return False
        current.append((event_time, eid))
        self.threshold_cache[key] = current
        # Remove expired identities and bound retained grouping keys.
        if len(self.threshold_cache) > 10000:
            oldest = min(self.threshold_cache, key=lambda k: max(t for t, _ in self.threshold_cache[k]))
            self.threshold_cache.pop(oldest, None)
            self.last_fired.pop(oldest, None)
        if len(current) < count:
            return False
        last = self.last_fired.get(key)
        if last is not None and event_time - last < window:
            return False
        self.last_fired[key] = event_time
        return True

    def process_log(self, log: Any, rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Evaluates a log event against all rules.
        Returns generated Alert dicts if any rules matched.
        """
        if hasattr(log, "model_dump"):
            log_dict = log.model_dump(mode="json")
        else:
            log_dict = log

        generated_alerts = []

        for rule in rules:
            if self.evaluate_condition(log_dict, rule.get("condition", {})):
                if self.check_threshold(log_dict, rule):
                    alert = self._create_alert(log_dict, rule)
                    scope = (log_dict.get("tenant_id", ""), log_dict.get("environment_id", ""))
                    val = str(self.field(log_dict, rule.get("threshold", {}).get("field", "source.ip")) or self.field(log_dict, 'user.name') or self.field(log_dict, 'host.name') or 'local')
                    key = (*scope, rule.get("id"), val)
                    alert["evidence"]["log_ids"] = [eid for _, eid in self.threshold_cache.get(key, []) if eid]
                    alert["evidence"]["matched_event_count"] = len(self.threshold_cache.get(key, []))
                    generated_alerts.append(alert)

        return generated_alerts

    def _create_alert(self, log_dict: Dict[str, Any], rule: Dict[str, Any]) -> Dict[str, Any]:
        """Constructs an Alert dictionary from the triggered rule and log context."""
        event_id = self.field(log_dict, "event.id") or log_dict.get("id")
        identity = f"{log_dict.get('tenant_id')}:{log_dict.get('environment_id')}:{rule.get('id')}:{event_id}"
        alert_id = "ALT-" + (hashlib.sha256(identity.encode()).hexdigest()[:16].upper() if event_id else uuid.uuid4().hex[:16].upper())
        src_ip = log_dict.get("source", {}).get("ip") if isinstance(log_dict.get("source"), dict) else None
        target_user = log_dict.get("user", {}).get("name") if isinstance(log_dict.get("user"), dict) else None
        host_name = log_dict.get("host", {}).get("name") if isinstance(log_dict.get("host"), dict) else None

        severity = rule.get("severity", "MEDIUM")
        risk_score = {"CRITICAL": 90, "HIGH": 75, "MEDIUM": 50, "LOW": 25}.get(severity, 50)

        return {
            "alert_id": alert_id,
            "rule_id": rule.get("id"),
            "rule_name": rule.get("name"),
            "severity": severity,
            "risk_score": risk_score,
            "mitre_tactic": rule.get("mitre_tactic", "Unknown"),
            "mitre_technique": rule.get("mitre_technique", "T0000"),
            "description": rule.get("description", "SIEM detection rule matched"),
            "source_ip": src_ip,
            "target_user": target_user,
            "target_resource": log_dict.get("asset_id") or host_name or self.field(log_dict,"aws.s3.bucket"),
            "asset_id": log_dict.get("asset_id"),
            "tenant_id": log_dict.get("tenant_id"),
            "environment_id": log_dict.get("environment_id"),
            "risk_source": "rule_severity",
            "risk_explanation": "Severity baseline: CRITICAL 90, HIGH 75, MEDIUM 50, LOW 25. Not an attack probability.",
            "timestamp": log_dict.get("@timestamp") or log_dict.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "evidence": {
                "dataset": log_dict.get("dataset") or log_dict.get("event", {}).get("dataset"),
                "log_ids": [log_dict.get("id") or log_dict.get("event", {}).get("id")],
                "condition": rule.get("condition", {}),
                "action": log_dict.get("event", {}).get("action"),
                "outcome": log_dict.get("event", {}).get("outcome"),
            },
            "status": "NEW"
        }
