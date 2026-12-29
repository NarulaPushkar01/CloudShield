"""
Blast Radius Engine (blast_engine.py)
Core traversal and risk computation engine for compromised cloud assets.

Performs:
  1. Downstream Impact Traversal: Finds all assets reachable from compromised host
  2. Upstream Threat Vector Traversal: Finds how the attacker gained initial access
  3. Cumulative Blast Radius Risk Score (0 - 100)
  4. Isolation Priority & Impact Severity categorization
"""

import os
import sys
import json
from typing import Dict, Any, List, Optional
import networkx as nx

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


class BlastRadiusEngine:
    """
    Traverses the cloud dependency graph to calculate impact metrics
    and prioritized containment recommendations.
    """

    def __init__(self, graph_json_path: Optional[str] = None):
        self.graph = nx.DiGraph()
        default_path = os.path.join(PROJECT_ROOT, "shared", "mock_data", "asset_graph.json")
        self.graph_path = graph_json_path or default_path
        self._load_graph()

    def _load_graph(self):
        """Loads graph from Member 1's exported JSON file."""
        if os.path.exists(self.graph_path):
            try:
                with open(self.graph_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.graph = nx.node_link_graph(data)
                return
            except Exception as e:
                print(f"[WARN] BlastRadiusEngine failed to load graph ({e}).")

    def analyze(self, asset_id: str) -> Dict[str, Any]:
        """
        Calculates complete blast radius analysis for the given asset.
        """
        if asset_id not in self.graph:
            return {
                "error": f"Asset '{asset_id}' not found in topology graph.",
                "valid_sample_assets": list(self.graph.nodes())[:5]
            }

        asset_data = self.graph.nodes[asset_id]
        downstream_nodes = list(nx.descendants(self.graph, asset_id))
        upstream_nodes = list(nx.ancestors(self.graph, asset_id))

        # Categorize threatened assets
        threatened_assets = []
        critical_count = 0
        high_count = 0

        for nid in downstream_nodes:
            ndata = self.graph.nodes[nid]
            crit = ndata.get("criticality", "MEDIUM")
            if crit == "CRITICAL":
                critical_count += 1
            elif crit == "HIGH":
                high_count += 1

            # Find shortest path from compromised node to this asset
            try:
                path = nx.shortest_path(self.graph, asset_id, nid)
            except Exception:
                path = []

            threatened_assets.append({
                "asset_id": nid,
                "name": ndata.get("name", nid),
                "type": ndata.get("type", "unknown"),
                "criticality": crit,
                "environment": ndata.get("environment", "prod"),
                "distance": len(path) - 1,
                "attack_path": path
            })

        # Sort threatened assets by criticality and distance
        threatened_assets.sort(
            key=lambda x: (0 if x["criticality"] == "CRITICAL" else (1 if x["criticality"] == "HIGH" else 2), x["distance"])
        )

        # Calculate Cumulative Blast Score (0 - 100)
        base_score = 30 if asset_data.get("criticality") == "HIGH" else (50 if asset_data.get("criticality") == "CRITICAL" else 15)
        blast_score = min(100, base_score + (critical_count * 20) + (high_count * 10) + len(downstream_nodes) * 2)

        # Determine containment actions
        recommended_actions = []
        if asset_data.get("type") == "compute":
            recommended_actions.append(f"Execute SOAR playbook: isolate_host('{asset_id}') to sever security group egress.")
        if asset_data.get("iam_role"):
            recommended_actions.append(f"Execute SOAR playbook: revoke_iam_session('{asset_data['iam_role']}') to invalidate stolen STS credentials.")
        if critical_count > 0:
            recommended_actions.append("Rotate database master credentials in AWS Secrets Manager immediately.")

        return {
            "compromised_asset": {
                "id": asset_id,
                "name": asset_data.get("name", asset_id),
                "type": asset_data.get("type", "unknown"),
                "criticality": asset_data.get("criticality", "MEDIUM"),
                "ip": asset_data.get("private_ip") or asset_data.get("public_ip"),
                "is_internet_facing": asset_data.get("is_internet_facing", False),
            },
            "blast_radius_metrics": {
                "blast_score": blast_score,
                "severity": "CRITICAL" if blast_score >= 80 else ("HIGH" if blast_score >= 50 else "MEDIUM"),
                "total_impacted_assets": len(downstream_nodes),
                "critical_assets_threatened": critical_count,
                "high_assets_threatened": high_count,
                "upstream_vectors_count": len(upstream_nodes),
            },
            "threatened_assets": threatened_assets,
            "upstream_vectors": [
                {"id": u, "name": self.graph.nodes[u].get("name", u), "type": self.graph.nodes[u].get("type")}
                for u in upstream_nodes
            ],
            "recommended_soar_playbooks": recommended_actions
        }


if __name__ == "__main__":
    engine = BlastRadiusEngine()
    test_id = "i-0a1b2c3d4e5f0001"
    analysis = engine.analyze(test_id)
    print("\n[OK] Blast Radius Engine Result:")
    print(f"  Target: {analysis['compromised_asset']['name']} ({test_id})")
    print(f"  Blast Score: {analysis['blast_radius_metrics']['blast_score']}/100 ({analysis['blast_radius_metrics']['severity']})")
    print(f"  Impacted Assets: {analysis['blast_radius_metrics']['total_impacted_assets']} ({analysis['blast_radius_metrics']['critical_assets_threatened']} CRITICAL)")
    print(f"  Recommendations: {len(analysis['recommended_soar_playbooks'])}")
