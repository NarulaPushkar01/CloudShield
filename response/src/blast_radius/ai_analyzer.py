"""
AI Blast Radius Analyzer (ai_analyzer.py)
Synthesizes topological blast radius traversal data into an executive incident narrative.

Features:
  - Google Gemini API integration (when GEMINI_API_KEY is present)
  - Intelligent SOC-Grade Deterministic Fallback Engine (runs offline & in demos)
  - Produces: Executive Summary, Lateral Attack Trajectory, Critical Threat Matrix, and Actionable SOAR Remediation
"""

import os
import sys
import json
from typing import Dict, Any, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from response.src.blast_radius.blast_engine import BlastRadiusEngine
except ImportError:
    from blast_engine import BlastRadiusEngine


class AIBlastAnalyzer:
    """
    Generates AI security briefings from blast radius analysis.
    """

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")

    def generate_narrative(self, blast_data: Dict[str, Any]) -> str:
        """
        Generates markdown narrative using Gemini if configured,
        or deterministic SOC template engine.
        """
        if "error" in blast_data:
            return f"**Error in Blast Radius:** {blast_data['error']}"

        if self.api_key and not self.api_key.startswith("your_"):
            try:
                return self._call_gemini(blast_data)
            except Exception as e:
                print(f"[WARN] Gemini API call failed ({e}). Falling back to deterministic SOC engine.")

        return self._generate_deterministic_narrative(blast_data)

    def _call_gemini(self, blast_data: Dict[str, Any]) -> str:
        """Invokes Google Gemini API to write the analysis."""
        import requests
        prompt = f"""
You are the Lead Cloud Incident Response AI for CloudShield SIEM.
Analyze the following topological blast radius data for a compromised asset:
{json.dumps(blast_data, indent=2)}

Generate a professional, high-urgency SOC Incident Briefing with:
1. Executive Incident Summary
2. Lateral Movement Trajectory
3. Critical Assets in Danger (Table)
4. Recommended Immediate SOAR Actions
"""
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-pro:generateContent?key={self.api_key}"
        payload = {"contents": [{"parts": [{"text": prompt}]}]}
        res = requests.post(url, json=payload, timeout=10)
        if res.status_code == 200:
            return res.json()["candidates"][0]["content"]["parts"][0]["text"]
        else:
            raise Exception(f"Gemini API returned status {res.status_code}: {res.text}")

    def _generate_deterministic_narrative(self, data: Dict[str, Any]) -> str:
        """Generates a rich, professional SOC-grade report offline."""
        asset = data["compromised_asset"]
        metrics = data["blast_radius_metrics"]
        threatened = data["threatened_assets"]
        soar_actions = data["recommended_soar_playbooks"]

        critical_list = [t for t in threatened if t["criticality"] == "CRITICAL"]

        narrative = f"""### [CRITICAL] CloudShield AI Blast Radius Briefing
**Threat Assessment Level:** `{metrics['severity']}` (Blast Score: **{metrics['blast_score']} / 100**)

---

#### 1. Executive Incident Summary
An active security compromise was detected on asset **`{asset['name']}`** (`{asset['id']}`). 
As an asset with `{asset['criticality']}` baseline criticality and direct internal connectivity, the adversary currently possesses an immediate lateral pivot pathway across **{metrics['total_impacted_assets']} downstream infrastructure components**. 
Among these, **{metrics['critical_assets_threatened']} mission-critical database/storage vaults** are at risk of data tampering or unauthorized exfiltration.

---

#### 2. Lateral Movement & Threat Trajectory
- **Compromised Origin:** `{asset['name']}` ({asset['ip'] or 'VPC Internal'})
- **Immediate Downstream Pivots:**
"""
        for t in threatened[:4]:
            path_str = " -> ".join(t.get("attack_path", [asset["id"], t["asset_id"]]))
            narrative += f"  - **{t['name']}** (`{t['criticality']}` {t['type']}): Distance = {t['distance']} hop(s) | *Path: `{path_str}`*\n"

        if critical_list:
            narrative += f"\n#### 3. High-Value Crown Jewels at Risk\n"
            narrative += "| Asset Name | Type | Criticality | Distance from Intrusion |\n"
            narrative += "|:---|:---|:---:|:---:|\n"
            for c in critical_list:
                narrative += f"| **{c['name']}** | `{c['type']}` | **{c['criticality']}** | {c['distance']} hop(s) |\n"

        narrative += f"""
---

#### 4. Automated SOAR Remediation Playbooks
To halt this attack vector and sever lateral pivot avenues, execute the following containment actions:
"""
        for idx, act in enumerate(soar_actions, start=1):
            narrative += f"{idx}. **{act}**\n"

        narrative += f"\n> *Report synthesized by CloudShield Blast Radius Engine & AI Analyzer.*"
        return narrative


if __name__ == "__main__":
    engine = BlastRadiusEngine()
    analyzer = AIBlastAnalyzer()

    analysis = engine.analyze("i-0a1b2c3d4e5f0001")
    report = analyzer.generate_narrative(analysis)
    print("\n" + "=" * 60)
    print(report)
    print("=" * 60)
