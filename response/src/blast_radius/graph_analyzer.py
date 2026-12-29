import os
import sys
import json
import networkx as nx
from typing import Dict, Any, List, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

class BlastRadiusAnalyzer:
    """
    Builds asset dependency graph and calculates blast radius of compromised host.
    Integrates directly with Member 1's Asset Inventory & Graph Exporter.
    """
    
    def __init__(self, graph_json_path: Optional[str] = None):
        self.graph = nx.DiGraph()
        default_path = os.path.join(PROJECT_ROOT, "shared", "mock_data", "asset_graph.json")
        self.graph_path = graph_json_path or default_path
        self._load_or_build()

    def _load_or_build(self):
        """Loads Member 1's exported asset graph or falls back to sample topology."""
        if os.path.exists(self.graph_path):
            try:
                with open(self.graph_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.graph = nx.node_link_graph(data)
                print(f"[INFO] BlastRadiusAnalyzer: Loaded Member 1's asset graph ({self.graph.number_of_nodes()} nodes, {self.graph.number_of_edges()} edges)")
                return
            except Exception as e:
                print(f"[WARN] Failed to load asset graph: {e}")

        # Fallback sample topology
        self.build_sample_topology()

    def build_sample_topology(self):
        # Nodes: EC2, Database, S3 Bucket, IAM Role
        self.graph.add_node("i-0a1b2c3d4e5f0001", name="Prod-Web-Server-01", type="compute", criticality="HIGH")
        self.graph.add_node("rds-customer-pii-postgres", name="Production-Customer-DB", type="database", criticality="CRITICAL")
        self.graph.add_node("production-customer-pii-vault", name="Customer-PII-S3-Vault", type="storage", criticality="CRITICAL")
        self.graph.add_node("role-backend-worker", name="BackendWorkerRole", type="iam", criticality="HIGH")

        # Edges (Access paths)
        self.graph.add_edge("i-0a1b2c3d4e5f0001", "rds-customer-pii-postgres", relation="connects_to")
        self.graph.add_edge("i-0a1b2c3d4e5f0001", "role-backend-worker", relation="assumes_role")
        self.graph.add_edge("role-backend-worker", "production-customer-pii-vault", relation="full_access")

    def calculate_blast_radius(self, compromised_node: str) -> Dict[str, Any]:
        if compromised_node not in self.graph:
            return {"error": f"Node {compromised_node} not found in topology"}

        # Upstream & Downstream traversal
        downstream = list(nx.descendants(self.graph, compromised_node))
        upstream = list(nx.ancestors(self.graph, compromised_node))

        critical_count = sum(
            1 for n in downstream
            if self.graph.nodes[n].get("criticality") == "CRITICAL" or self.graph.nodes[n].get("critical") is True
        )

        return {
            "compromised_node": compromised_node,
            "compromised_asset_name": self.graph.nodes[compromised_node].get("name", compromised_node),
            "compromised_asset_type": self.graph.nodes[compromised_node].get("type", "unknown"),
            "impacted_assets_count": len(downstream),
            "threatened_assets": downstream,
            "upstream_assets": upstream,
            "critical_assets_at_risk": critical_count,
            "risk_assessment": "CRITICAL" if critical_count > 0 else "HIGH"
        }

if __name__ == "__main__":
    analyzer = BlastRadiusAnalyzer()
    test_node = "i-0a1b2c3d4e5f0001" if "i-0a1b2c3d4e5f0001" in analyzer.graph else list(analyzer.graph.nodes())[0]
    report = analyzer.calculate_blast_radius(test_node)
    print("\n[OK] Blast Radius Analysis Complete:")
    for k, v in report.items():
        print(f"  {k}: {v}")
