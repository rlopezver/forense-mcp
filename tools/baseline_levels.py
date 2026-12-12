"""Split the rule baseline into real alerts (low and above) and informational event labels, per key fact."""
import json
import sys
from pathlib import Path

r = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
INFO = {"info", "informational"}
for name, x in r.items():
    print(f"== {name}: levels in window {x['levels_in_window']}")
    alerts: dict[tuple, set] = {}
    for tool, rule, level, facts in x["rules_on_key_records"]:
        if level.lower() not in INFO:
            alerts.setdefault((tool, rule, level), set()).update(facts)
    for (tool, rule, level), facts in sorted(alerts.items(), key=lambda kv: (kv[0][2], kv[0][0])):
        print(f"   {tool:8} {level:7} {rule[:72]:72} -> {sorted(facts)}")
    info = {f for _, _, level, facts in x["rules_on_key_records"] if level.lower() in INFO for f in facts}
    hard = {f for _, _, level, facts in x["rules_on_key_records"] if level.lower() not in INFO for f in facts}
    print(f"   flagged only by informational rules: {sorted(info - hard)}")
    print(f"   required facts with a low+ alert: {sorted(f for f in hard if f in x['required_flagged'])} "
          f"of {x['required_total']}")
