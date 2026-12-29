from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

class Alert(BaseModel):
    """Standard SIEM Alert Model"""
    alert_id: str
    rule_id: str
    rule_name: str
    severity: str = "HIGH"  # CRITICAL, HIGH, MEDIUM, LOW
    mitre_tactic: str      # e.g., Initial Access, Privilege Escalation
    mitre_technique: str   # e.g., T1110, T1078
    source_ip: Optional[str] = None
    target_user: Optional[str] = None
    target_resource: Optional[str] = None
    description: str
    risk_score: int = Field(default=75, ge=0, le=100)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    evidence: Optional[Dict[str, Any]] = None
    blast_radius: Optional[Dict[str, Any]] = None
    status: str = "NEW"    # NEW, INVESTIGATING, CONTAINED, RESOLVED
