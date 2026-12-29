from datetime import datetime, timezone
from typing import Optional, Dict, Any
from pydantic import BaseModel, Field

class CloudMetadata(BaseModel):
    provider: str = "aws"
    region: Optional[str] = "us-east-1"
    account_id: Optional[str] = None

class Source(BaseModel):
    ip: Optional[str] = None
    port: Optional[int] = None
    domain: Optional[str] = None

class Destination(BaseModel):
    ip: Optional[str] = None
    port: Optional[int] = None
    domain: Optional[str] = None

class User(BaseModel):
    name: Optional[str] = None
    id: Optional[str] = None
    role: Optional[str] = None

class Event(BaseModel):
    action: str
    category: str = "authentication"  # authentication, network, iam, config
    outcome: str = "unknown"          # success, failure, unknown
    dataset: str = "cloudtrail"       # cloudtrail, syslog, vpc_flow

class NormalizedLog(BaseModel):
    """Standard log schema based on Elastic Common Schema (ECS)"""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    event: Event
    source: Optional[Source] = None
    destination: Optional[Destination] = None
    user: Optional[User] = None
    cloud: Optional[CloudMetadata] = None
    aws: Optional[Dict[str, Any]] = None
    host: Optional[Dict[str, Any]] = None
    network: Optional[Dict[str, Any]] = None
    raw_payload: Optional[Dict[str, Any]] = None
