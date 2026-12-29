import requests
import json
from typing import Dict, Any

class WebhookNotifier:
    """Sends alert notification to Discord or Slack"""
    
    @staticmethod
    def send_discord_alert(webhook_url: str, alert: Dict[str, Any]) -> bool:
        if not webhook_url or "discord.com" not in webhook_url:
            print("[SIMULATION] Discord Webhook URL not set. Alert simulated:")
            print(f"ALERT: [{alert.get('severity')}] {alert.get('rule_name')}")
            return True
            
        payload = {
            "content": f"CloudShield SIEM Alert: {alert.get('severity')}",
            "embeds": [{
                "title": alert.get("rule_name"),
                "description": alert.get("description"),
                "color": 15158332 if alert.get("severity") == "CRITICAL" else 15105570,
                "fields": [
                    {"name": "Source IP", "value": alert.get("source_ip", "N/A"), "inline": True},
                    {"name": "MITRE Tactic", "value": alert.get("mitre_tactic", "N/A"), "inline": True},
                    {"name": "Risk Score", "value": str(alert.get("risk_score", 0)), "inline": True}
                ]
            }]
        }
        resp = requests.post(webhook_url, json=payload, headers={"Content-Type": "application/json"})
        return resp.status_code == 204

if __name__ == "__main__":
    sample_alert = {
        "rule_name": "Multiple Failed AWS Console Logins",
        "severity": "HIGH",
        "description": "Brute force attack detected on account Alice",
        "source_ip": "198.51.100.25",
        "mitre_tactic": "Credential Access",
        "risk_score": 85
    }
    WebhookNotifier.send_discord_alert("", sample_alert)
    print("[OK] Webhook Notifier test completed.")
