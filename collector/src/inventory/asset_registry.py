"""
Asset Registry (asset_registry.py)
Stores and manages enterprise cloud asset definitions and environments.

Enables:
  - Multi-environment separation (Production, Staging, Development)
  - Criticality ratings (CRITICAL, HIGH, MEDIUM, LOW)
  - Asset tag / owner lookups
  - Fast asset indexation by IP, Instance ID, or ARN for SIEM alert enrichment
"""

import os
import sys
import json
from typing import Dict, Any, List, Optional
from datetime import datetime

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


class Asset:
    """Represents an individual infrastructure or cloud asset."""
    
    def __init__(
        self,
        asset_id: str,
        name: str,
        asset_type: str,          # compute, database, storage, iam, network
        environment: str = "prod", # prod, staging, dev
        criticality: str = "MEDIUM", # CRITICAL, HIGH, MEDIUM, LOW
        ip_addresses: Optional[List[str]] = None,
        arn: Optional[str] = None,
        owner: Optional[str] = None,
        tags: Optional[Dict[str, str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        self.asset_id = asset_id
        self.name = name
        self.asset_type = asset_type
        self.environment = environment
        self.criticality = criticality
        self.ip_addresses = ip_addresses or []
        self.arn = arn or f"arn:aws:{asset_type}:us-east-1:123456789012:{asset_id}"
        self.owner = owner or "DevSecOps Team"
        self.tags = tags or {}
        self.metadata = metadata or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "name": self.name,
            "type": self.asset_type,
            "environment": self.environment,
            "criticality": self.criticality,
            "ip_addresses": self.ip_addresses,
            "arn": self.arn,
            "owner": self.owner,
            "tags": self.tags,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Asset":
        return cls(
            asset_id=data["asset_id"],
            name=data["name"],
            asset_type=data.get("type") or data.get("asset_type", "compute"),
            environment=data.get("environment", "prod"),
            criticality=data.get("criticality", "MEDIUM"),
            ip_addresses=data.get("ip_addresses", []),
            arn=data.get("arn"),
            owner=data.get("owner"),
            tags=data.get("tags", {}),
            metadata=data.get("metadata", {}),
        )


class AssetRegistry:
    """
    Central repository for cloud assets across all environments.
    """

    def __init__(self, persistence_file: Optional[str] = None):
        self.persistence_file = persistence_file or os.path.join(
            PROJECT_ROOT, "shared", "mock_data", "asset_registry.json"
        )
        self.assets: Dict[str, Asset] = {}
        self.ip_index: Dict[str, str] = {} # IP -> asset_id
        self._load()

    def register_asset(self, asset: Asset):
        """Add or update an asset in the registry."""
        self.assets[asset.asset_id] = asset
        for ip in asset.ip_addresses:
            self.ip_index[ip] = asset.asset_id

    def get_asset(self, asset_id: str) -> Optional[Asset]:
        return self.assets.get(asset_id)

    def find_by_ip(self, ip: str) -> Optional[Asset]:
        asset_id = self.ip_index.get(ip)
        return self.assets.get(asset_id) if asset_id else None

    def list_by_environment(self, environment: str) -> List[Asset]:
        return [a for a in self.assets.values() if a.environment.lower() == environment.lower()]

    def list_by_type(self, asset_type: str) -> List[Asset]:
        return [a for a in self.assets.values() if a.asset_type.lower() == asset_type.lower()]

    def list_all(self) -> List[Asset]:
        return list(self.assets.values())

    def save(self):
        """Persist registry to disk."""
        os.makedirs(os.path.dirname(self.persistence_file), exist_ok=True)
        data = {
            "last_updated": datetime.utcnow().isoformat() + "Z",
            "total_assets": len(self.assets),
            "assets": [a.to_dict() for a in self.assets.values()]
        }
        with open(self.persistence_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        print(f"[OK] AssetRegistry saved {len(self.assets)} assets to: {self.persistence_file}")

    def _load(self):
        """Load persisted assets if file exists."""
        if os.path.exists(self.persistence_file):
            try:
                with open(self.persistence_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item in data.get("assets", []):
                        asset = Asset.from_dict(item)
                        self.register_asset(asset)
            except Exception as e:
                print(f"[WARN] Failed to load registry: {e}")


if __name__ == "__main__":
    registry = AssetRegistry()

    # Seed initial test assets
    a1 = Asset(
        asset_id="i-01a2b3c4d5e6f7g8",
        name="Prod-Payment-WebServer",
        asset_type="compute",
        environment="prod",
        criticality="HIGH",
        ip_addresses=["10.0.1.15", "54.210.10.15"],
        owner="Pushkar Narula",
        tags={"Role": "Payment Gateway", "Tier": "Frontend"}
    )
    a2 = Asset(
        asset_id="rds-customer-postgres",
        name="Production-Customer-Database",
        asset_type="database",
        environment="prod",
        criticality="CRITICAL",
        ip_addresses=["10.0.2.80"],
        owner="Database Team",
        tags={"DataSensitivity": "High", "PCI-DSS": "True"}
    )
    registry.register_asset(a1)
    registry.register_asset(a2)
    registry.save()

    print(f"Registry has {len(registry.list_all())} assets.")
    found = registry.find_by_ip("10.0.1.15")
    if found:
        print(f"Lookup 10.0.1.15 -> {found.name} (Criticality: {found.criticality})")
