"""Offline fixture oracle. Does not execute YARA-L."""
import json
from datetime import datetime
from pathlib import Path

root = Path(__file__).parent


def hits(events):
    blocks = {}
    alerts = []
    for event in events:
        meta = event["metadata"]
        if meta["eventType"] != "USER_LOGIN":
            continue
        key = (event["target"]["user"]["userid"], event["principal"]["ip"][0], meta["productName"])
        if not all(key):
            continue
        t = datetime.fromisoformat(meta["eventTimestamp"].replace("Z", "+00:00"))
        action = event["securityResult"][0]["action"][0]
        if action == "BLOCK":
            blocks.setdefault(key, []).append(t)
        elif action == "ALLOW":
            count = sum(0 < (t - b).total_seconds() < 600 for b in blocks.get(key, []))
            if count >= 5:
                alerts.append(count)
    return alerts


def load(name):
    return json.loads((root / name).read_text(encoding="utf8"))


assert hits(load("positive.json")) == [5]
assert hits(load("negative.json")) == []
assert hits(load("positive.json")[1:]) == []
for path, field, value in [
    ("principal", "ip", ["192.0.2.9"]),
    ("metadata", "productName", "OtherIdP"),
    ("metadata", "eventTimestamp", "2026-01-01T12:20:00Z"),
]:
    batch = load("positive.json")
    batch[-1][path][field] = value
    assert hits(batch) == []
batch = load("positive.json")
batch[-1]["target"]["user"]["userid"] = "bob"
assert hits(batch) == []
print("Seven fixture checks passed")
