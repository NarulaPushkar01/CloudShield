"""
Asset Graph Builder (graph_builder.py) - Week 4 Enhanced
Constructs an enterprise network topology and asset dependency graph using NetworkX.

Key Relationships Mapped:
  - [Compute] -> [Database]          via queries_db (port 5432 / 3306)
  - [Compute] -> [Storage]           via reads_storage / accesses_bucket (S3)
  - [Compute] -> [IAM]               via assumes_role (Instance Profile)
  - [Compute] -> [Compute]           via routes_traffic / ssh_management
  - [Compute] -> [Secrets]           via reads_secret (Secrets Manager)
  - [Secrets] -> [Database]          via authenticates_with
  - [IAM]     -> [KMS]               via decrypts_with
  - [KMS]     -> [Storage]           via protects
  - [IAM]     -> [IAM]               via privilege_escalation_path
  - [Asset]   -> [Subnet]            via in_subnet

Advanced Security Analytics:
  - Attack Path Finding (from Internet-facing assets to Crown Jewels)
  - Critical Choke Point Analysis (assets that sever the most attack paths)
  - Asset Exposure & Blast Radius Scoring (0 - 100)
"""

import os
import sys
import json
from typing import Dict, Any, List, Optional, Set
import networkx as nx

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from collector.src.inventory.aws_scanner import AWSScanner
except ImportError:
    from aws_scanner import AWSScanner


class AssetGraphBuilder:
    """
    Transforms cloud asset inventory into a directed NetworkX graph
    and computes attack pathways & exposure metrics.
    """

    def __init__(self):
        self.graph = nx.DiGraph()

    def build_from_inventory(self, inventory: Dict[str, Any]) -> nx.DiGraph:
        """Construct full topology graph from inventory dictionary."""
        self.graph.clear()

        # 1. Add Compute Nodes (EC2)
        for c in inventory.get("compute", []):
            self.graph.add_node(
                c["id"],
                name=c["name"],
                type="compute",
                criticality=c.get("criticality", "MEDIUM"),
                environment=c.get("environment", "prod"),
                private_ip=c.get("private_ip"),
                public_ip=c.get("public_ip"),
                is_internet_facing=c.get("public_ip") is not None,
                iam_role=c.get("iam_role")
            )
            # Link to IAM Role if specified
            if c.get("iam_role"):
                role_id = f"role-{c['iam_role'].lower()}"
                self.graph.add_edge(c["id"], role_id, relation="assumes_role", weight=1.0)
            if c.get("subnet_id"):
                self.graph.add_edge(c["id"], c["subnet_id"], relation="in_subnet", weight=0.5)

        # 2. Add Database Nodes (RDS)
        for db in inventory.get("databases", []):
            self.graph.add_node(
                db["id"],
                name=db["name"],
                type="database",
                criticality=db.get("criticality", "CRITICAL"),
                environment=db.get("environment", "prod"),
                private_ip=db.get("private_ip"),
                port=db.get("port", 5432),
                engine=db.get("engine"),
                is_internet_facing=False
            )
            if db.get("subnet_id"):
                self.graph.add_edge(db["id"], db["subnet_id"], relation="in_subnet", weight=0.5)

        # 3. Add Storage Nodes (S3)
        for s3 in inventory.get("storage", []):
            self.graph.add_node(
                s3["id"],
                name=s3["name"],
                type="storage",
                criticality=s3.get("criticality", "HIGH"),
                environment=s3.get("environment", "prod"),
                arn=s3.get("arn"),
                is_internet_facing=not s3.get("public_access_blocked", True)
            )

        # 4. Add IAM Role Nodes
        for iam in inventory.get("iam", []):
            self.graph.add_node(
                iam["id"],
                name=iam["name"],
                type="iam",
                criticality=iam.get("criticality", "HIGH"),
                environment=iam.get("environment", "prod"),
                policies=iam.get("policies", []),
                is_internet_facing=False
            )

        # 5. Add Security Services (KMS & Secrets Manager)
        for sec in inventory.get("security_services", []):
            self.graph.add_node(
                sec["id"],
                name=sec["name"],
                type="security",
                criticality=sec.get("criticality", "CRITICAL"),
                environment=sec.get("environment", "prod"),
                arn=sec.get("arn"),
                is_internet_facing=False
            )

        # 6. Add Network Nodes (VPC & Subnets)
        for net in inventory.get("networks", []):
            self.graph.add_node(
                net["id"],
                name=net["name"],
                type="network",
                criticality=net.get("criticality", "MEDIUM"),
                environment=net.get("environment", "prod"),
                cidr=net.get("cidr"),
                is_internet_facing="public" in net["id"]
            )

        # 7. Add Explicit Network / Access Edges
        for rule in inventory.get("network_rules", []):
            src = rule["from"]
            dst = rule["to"]
            relation = rule.get("relation", "connects_to")
            port = rule.get("port")
            protocol = rule.get("protocol")

            # Add nodes dynamically if not present
            if not self.graph.has_node(src):
                self.graph.add_node(src, name=src, type="unknown", criticality="MEDIUM")
            if not self.graph.has_node(dst):
                self.graph.add_node(dst, name=dst, type="unknown", criticality="MEDIUM")

            self.graph.add_edge(
                src, dst,
                relation=relation,
                port=port,
                protocol=protocol,
                weight=1.0
            )

        return self.graph

    # ── Attack Path & Exposure Analytics (Week 4 Core) ───────────

    def get_internet_facing_nodes(self) -> List[str]:
        """Finds all assets directly accessible from the public Internet."""
        return [
            n for n, d in self.graph.nodes(data=True)
            if d.get("is_internet_facing") is True or d.get("public_ip") is not None
        ]

    def get_crown_jewels(self) -> List[str]:
        """Finds all mission-critical assets (CRITICAL database, PII vaults, Admin roles)."""
        return [
            n for n, d in self.graph.nodes(data=True)
            if d.get("criticality") == "CRITICAL"
        ]

    def find_attack_paths(self, source: str, target: str, max_depth: int = 5) -> List[List[str]]:
        """
        Calculates all viable multi-hop attack pathways between entry point and target.
        """
        if not self.graph.has_node(source) or not self.graph.has_node(target):
            return []

        try:
            paths = list(nx.all_simple_paths(self.graph, source, target, cutoff=max_depth))
            return paths
        except Exception:
            return []

    def find_all_attack_paths_to_crown_jewels(self) -> List[Dict[str, Any]]:
        """
        Scans all internet-facing entry points to critical high-value databases and vaults.
        Returns detailed path narratives and hop-by-hop relationships.
        """
        entry_points = self.get_internet_facing_nodes()
        crown_jewels = self.get_crown_jewels()

        attack_paths = []
        for entry in entry_points:
            for target in crown_jewels:
                raw_paths = self.find_attack_paths(entry, target)
                for path in raw_paths:
                    hops = []
                    for i in range(len(path) - 1):
                        u, v = path[i], path[i + 1]
                        edge_data = self.graph.get_edge_data(u, v) or {}
                        hops.append({
                            "from": u,
                            "from_name": self.graph.nodes[u].get("name", u),
                            "to": v,
                            "to_name": self.graph.nodes[v].get("name", v),
                            "relation": edge_data.get("relation", "connects_to"),
                            "port": edge_data.get("port")
                        })

                    attack_paths.append({
                        "entry_point": entry,
                        "entry_name": self.graph.nodes[entry].get("name", entry),
                        "target": target,
                        "target_name": self.graph.nodes[target].get("name", target),
                        "hop_count": len(path) - 1,
                        "path": path,
                        "hops": hops,
                        "risk_level": "CRITICAL" if len(path) <= 3 else "HIGH"
                    })

        return attack_paths

    def calculate_choke_points(self) -> List[Dict[str, Any]]:
        """
        Identifies high-centrality intermediate nodes (Choke Points).
        Severing connections at these nodes breaks the highest number of attack paths!
        """
        paths = self.find_all_attack_paths_to_crown_jewels()
        node_counts: Dict[str, int] = {}

        for p in paths:
            # Exclude start and target, count intermediate hops
            intermediates = p["path"][1:-1]
            for n in intermediates:
                node_counts[n] = node_counts.get(n, 0) + 1

        choke_points = []
        for node_id, count in sorted(node_counts.items(), key=lambda x: x[1], reverse=True):
            node_data = self.graph.nodes[node_id]
            choke_points.append({
                "asset_id": node_id,
                "asset_name": node_data.get("name", node_id),
                "asset_type": node_data.get("type", "unknown"),
                "criticality": node_data.get("criticality", "MEDIUM"),
                "intercepted_attack_paths": count,
                "recommendation": f"Enforce strict firewall rules or isolate {node_data.get('name', node_id)} to cut {count} attack path(s)."
            })

        return choke_points

    def calculate_exposure_score(self, node_id: str) -> int:
        """
        Calculates Exposure Score (0-100) based on reachability and downstream critical assets.
        """
        if node_id not in self.graph:
            return 0

        score = 20
        # If internet-facing, add 30
        if self.graph.nodes[node_id].get("is_internet_facing"):
            score += 30

        downstream = list(nx.descendants(self.graph, node_id))
        critical_downstream = sum(
            1 for n in downstream if self.graph.nodes[n].get("criticality") == "CRITICAL"
        )
        score += min(50, critical_downstream * 15)
        return min(100, score)

    def get_summary(self) -> Dict[str, Any]:
        """Returns topological statistics for reporting and health checks."""
        type_counts = {}
        for _, data in self.graph.nodes(data=True):
            t = data.get("type", "unknown")
            type_counts[t] = type_counts.get(t, 0) + 1

        paths = self.find_all_attack_paths_to_crown_jewels()
        chokes = self.calculate_choke_points()

        return {
            "total_nodes": self.graph.number_of_nodes(),
            "total_edges": self.graph.number_of_edges(),
            "asset_breakdown": type_counts,
            "density": round(nx.density(self.graph), 4) if self.graph.number_of_nodes() > 1 else 0.0,
            "attack_paths_count": len(paths),
            "top_choke_point": chokes[0]["asset_name"] if chokes else "None",
            "is_directed": self.graph.is_directed()
        }


if __name__ == "__main__":
    scanner = AWSScanner()
    inv = scanner.scan()

    builder = AssetGraphBuilder()
    g = builder.build_from_inventory(inv)
    summary = builder.get_summary()

    print("\n[OK] Asset Topology Graph (Week 4 Enriched):")
    print(f"  Nodes: {summary['total_nodes']} | Edges: {summary['total_edges']}")
    print(f"  Asset Breakdown: {summary['asset_breakdown']}")

    print("\n[ATTACK PATHS TO CROWN JEWELS]")
    paths = builder.find_all_attack_paths_to_crown_jewels()
    print(f"  Discovered {len(paths)} attack pathways:")
    for p in paths[:3]:
        print(f"  - [{p['risk_level']}] {p['entry_name']} -> ... -> {p['target_name']} ({p['hop_count']} hops)")
        print(f"    Path: {' -> '.join(p['path'])}")

    print("\n[CHOKE POINTS (Prime Candidates for SOAR Isolation)]")
    chokes = builder.calculate_choke_points()
    for cp in chokes[:2]:
        print(f"  * {cp['asset_name']} ({cp['asset_id']}) cuts {cp['intercepted_attack_paths']} attack paths!")
