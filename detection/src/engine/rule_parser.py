import yaml
import os
from typing import Dict, Any, List

class RuleParser:
    """Loads detection rules from YAML files"""
    
    @staticmethod
    def load_rule(file_path: str) -> Dict[str, Any]:
        with open(file_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)

    @staticmethod
    def load_all_rules(directory: str) -> List[Dict[str, Any]]:
        rules = []
        if os.path.exists(directory):
            for file in os.listdir(directory):
                if file.endswith((".yml", ".yaml")):
                    rules.append(RuleParser.load_rule(os.path.join(directory, file)))
        return rules

if __name__ == "__main__":
    rules_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "rules"))
    loaded = RuleParser.load_all_rules(rules_dir)
    print(f"[OK] Loaded {len(loaded)} detection rule(s):")
    for r in loaded:
        print(f" - [{r.get('id')}] {r.get('name')} (Severity: {r.get('severity')})")
