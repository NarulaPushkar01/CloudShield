"""
Asset Graph Exporter (graph_exporter.py) - Week 4 Enhanced
Exports the NetworkX Asset Dependency Graph and Attack Analytics.

Exports:
  1. Standard Node-Link JSON (For Member 3 Blast Radius traversal & AI narrative)
  2. React Flow Graph JSON (For Member 4 Web Dashboard: positioned in architectural tiers)
  3. Attack Pathways JSON (All paths from Internet-facing nodes to Crown Jewels)
  4. Choke Points JSON (Assets where containment/firewalls sever the most attack paths)
"""

import os
import sys
import json
from typing import Dict, Any, List
import networkx as nx

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from collector.src.inventory.aws_scanner import AWSScanner
    from collector.src.inventory.graph_builder import AssetGraphBuilder
except ImportError:
    from aws_scanner import AWSScanner
    from graph_builder import AssetGraphBuilder


# Node color palette by Criticality (for React Flow UI)
CRITICALITY_COLOR_MAP = {
    "CRITICAL": {"bg": "#991b1b", "border": "#ef4444", "text": "#ffffff", "badge": "CRITICAL"}, # Deep Red
    "HIGH":     {"bg": "#b45309", "border": "#f59e0b", "text": "#ffffff", "badge": "HIGH"},     # Amber
    "MEDIUM":   {"bg": "#1d4ed8", "border": "#3b82f6", "text": "#ffffff", "badge": "MEDIUM"},   # Blue
    "LOW":      {"bg": "#334155", "border": "#64748b", "text": "#ffffff", "badge": "LOW"},      # Slate
}

# Architectural Tier X-coordinates
TIER_X_MAP = {
    "public": 100,      # DMZ / Internet-facing
    "compute": 380,     # Application Backend
    "database": 680,    # Data Stores
    "storage": 680,     # Cloud Buckets
    "security": 980,    # KMS & Secrets Manager
    "iam": 980,         # IAM Roles
    "network": 240,     # Subnets / VPC
}


class GraphExporter:
    """
    Exports NetworkX topology graphs and security analytics into consumable formats.
    """

    def __init__(self, builder: AssetGraphBuilder):
        self.builder = builder
        self.graph = builder.graph

    def export_node_link_json(self, output_path: str = None) -> Dict[str, Any]:
        """
        Exports standard NetworkX node-link structure.
        Directly consumable by Member 3's blast radius engine.
        """
        data = nx.node_link_data(self.graph)
        if output_path:
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            print(f"[OK] Exported Node-Link Graph to: {output_path}")
        return data

    def export_react_flow_json(self, output_path: str = None) -> Dict[str, Any]:
        """
        Exports React Flow JSON with architectural tier coordinates and visual styles.
        Ready for Member 4's React UI `<ReactFlow nodes={...} edges={...} />`.
        """
        nodes = []
        edges = []

        tier_y_tracker = {
            "public": 60, "compute": 60, "database": 60,
            "storage": 280, "security": 60, "iam": 280, "network": 60
        }

        for node_id, data in self.graph.nodes(data=True):
            asset_type = data.get("type", "compute")
            crit = data.get("criticality", "MEDIUM")
            colors = CRITICALITY_COLOR_MAP.get(crit, CRITICALITY_COLOR_MAP["MEDIUM"])

            # Place internet-facing compute into Public tier
            if asset_type == "compute" and data.get("is_internet_facing"):
                tier = "public"
            else:
                tier = asset_type if asset_type in TIER_X_MAP else "compute"

            x_pos = TIER_X_MAP.get(tier, 380)
            y_pos = tier_y_tracker.get(tier, 60)
            tier_y_tracker[tier] = y_pos + 120 # vertical spacing

            # Exposure score
            exposure = self.builder.calculate_exposure_score(node_id)

            nodes.append({
                "id": node_id,
                "type": "customAssetNode",
                "position": {"x": x_pos, "y": y_pos},
                "data": {
                    "label": data.get("name", node_id),
                    "asset_id": node_id,
                    "asset_type": asset_type,
                    "criticality": crit,
                    "environment": data.get("environment", "prod"),
                    "ip": data.get("private_ip") or data.get("public_ip"),
                    "is_internet_facing": data.get("is_internet_facing", False),
                    "exposure_score": exposure,
                },
                "style": {
                    "background": colors["bg"],
                    "color": colors["text"],
                    "border": f"2px solid {colors['border']}",
                    "borderRadius": "8px",
                    "padding": "12px",
                    "fontWeight": "600",
                    "fontSize": "12px",
                    "width": 200,
                    "boxShadow": "0 4px 6px -1px rgba(0, 0, 0, 0.2)"
                }
            })

        # Edges
        for idx, (src, dst, data) in enumerate(self.graph.edges(data=True), start=1):
            relation = data.get("relation", "connects_to")
            port = data.get("port")
            label = f"{relation}:{port}" if port else relation

            is_danger = "exfiltrate" in relation or "escalat" in relation
            edges.append({
                "id": f"e-{src}-{dst}-{idx}",
                "source": src,
                "target": dst,
                "label": label,
                "animated": is_danger or relation in ("queries_db", "routes_traffic"),
                "style": {
                    "stroke": "#ef4444" if is_danger else "#94a3b8",
                    "strokeWidth": 2.5 if is_danger else 1.5
                }
            })

        result = {
            "nodes": nodes,
            "edges": edges,
            "node_count": len(nodes),
            "edge_count": len(edges)
        }

        if output_path:
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            print(f"[OK] Exported React Flow Graph to: {output_path}")

        return result

    def export_attack_analytics(self, output_dir: str = None) -> Dict[str, Any]:
        """Exports Attack Paths and Choke Points to disk."""
        out_dir = output_dir or os.path.join(PROJECT_ROOT, "shared", "mock_data")
        paths = self.builder.find_all_attack_paths_to_crown_jewels()
        chokes = self.builder.calculate_choke_points()

        paths_file = os.path.join(out_dir, "attack_paths.json")
        with open(paths_file, "w", encoding="utf-8") as f:
            json.dump({"total_paths": len(paths), "paths": paths}, f, indent=2)

        chokes_file = os.path.join(out_dir, "choke_points.json")
        with open(chokes_file, "w", encoding="utf-8") as f:
            json.dump({"total_choke_points": len(chokes), "choke_points": chokes}, f, indent=2)

        print(f"[OK] Exported Attack Analytics: {len(paths)} attack paths, {len(chokes)} choke points.")
        return {"attack_paths": paths, "choke_points": chokes}


def export_complete_topology(output_dir: str = None) -> Dict[str, Any]:
    """One-stop helper to scan, build, and export all topology and analytics files."""
    out_dir = output_dir or os.path.join(PROJECT_ROOT, "shared", "mock_data")
    scanner = AWSScanner()
    inv = scanner.scan()

    builder = AssetGraphBuilder()
    graph = builder.build_from_inventory(inv)

    exporter = GraphExporter(builder)
    node_link = exporter.export_node_link_json(os.path.join(out_dir, "asset_graph.json"))
    react_flow = exporter.export_react_flow_json(os.path.join(out_dir, "react_flow_graph.json"))
    analytics = exporter.export_attack_analytics(out_dir)

    # Also save raw inventory
    with open(os.path.join(out_dir, "aws_inventory.json"), "w", encoding="utf-8") as f:
        json.dump(inv, f, indent=2)

    return {
        "summary": builder.get_summary(),
        "node_link": node_link,
        "react_flow": react_flow,
        "attack_paths": analytics["attack_paths"],
        "choke_points": analytics["choke_points"]
    }


if __name__ == "__main__":
    result = export_complete_topology()
    summary = result["summary"]
    print(f"\n[DONE] Full Week 4 Topology Pipeline Completed:")
    print(f"  Nodes: {summary['total_nodes']} | Edges: {summary['total_edges']}")
    print(f"  Attack Pathways: {summary['attack_paths_count']}")
    print(f"  Top Choke Point: {summary['top_choke_point']}")
    print(f"  Files generated in: shared/mock_data/")
