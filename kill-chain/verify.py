"""Offline tests for this pack. Run with Python 3.11+, PyYAML and pySigma."""
from pathlib import Path
import csv
import json
import re
import yaml
from sigma.collection import SigmaCollection

base = Path(__file__).resolve().parent
fixtures = json.loads((base / "fixtures.json").read_text(encoding="utf8"))
with (base / "inventory.csv").open(encoding="utf8") as f:
    rows = list(csv.DictReader(f))
assert set(fixtures) == {r["rule"] for r in rows}
with (base.parent / "attack" / "rule-names.csv").open(encoding="utf8") as f:
    deployed = {r["Family"]: r["Google SecOps rule"] for r in csv.DictReader(f)}
ids = set()
counts = {"predicates": 0, "correlations": 0, "endpoint pairs": 0}
for row in rows:
    name = row["rule"]
    paths = {k: base / row[k] for k in ("sigma", "yaral", "cql", "s1ql") if row[k]}
    assert all(p.is_file() for p in paths.values()), name
    text = paths["sigma"].read_text(encoding="utf8")
    collection = SigmaCollection.from_yaml(text)
    docs = list(yaml.safe_load_all(text))
    for doc in docs:
        assert doc["id"] not in ids, name
        ids.add(doc["id"])
        assert doc["level"] == row["severity"] and doc["falsepositives"], name
        assert doc["tuning"] and doc["severity_reason"], name
    sel = docs[0]["detection"]["selection"]
    assert sel == json.loads(row["selection"]), name
    y = paths["yaral"].read_text(encoding="utf8")
    assert "rule " + deployed[name] + " {" in y and docs[0]["attack_technique"] in y, name
    assert ("cql" in paths) == ("s1ql" in paths) == (sel.get("metadata.event_type") == "PROCESS_LAUNCH"), name
    if "cql" in paths:
        counts["endpoint pairs"] += 1
        assert "#event_simpleName=ProcessRollup2" in paths["cql"].read_text()
        assert "Process Creation" in paths["s1ql"].read_text()
    for k, v in sel.items():
        field = k.split("|")[0]
        value = fixtures[name][field]
        counts["predicates"] += 1
        if k.endswith("|re|i"):
            pattern = re.compile(v, re.I)
            assert pattern.search(value) and not pattern.search(""), (name, field)
            expected = "/" + v.replace("/", "\\/") + "/ nocase"
        else:
            assert value == v and value != "", name
            expected = json.dumps(v)
        assert "$e." + field + " = " + expected in y, (name, field)
    if len(docs) == 2:
        counts["correlations"] += 1
        spec = docs[1]["correlation"]
        n = spec["condition"]["gte"]
        assert spec["rules"] == [docs[0]["name"]] and spec["type"] == "value_count", name
        assert " over " + spec["timespan"] in y and "$observed >= " + str(n) in y, name
        assert "count_distinct($e." + spec["condition"]["field"] + ")" in y, name
        for ix, field in enumerate(spec["group-by"], 1):
            assert f"$e.{field} = $pivot{ix}" in y, name
    else:
        assert len(docs) == 1 and "$observed >=" not in y, name
for link in re.findall(r"\]\(([^)]+)\)", (base / "README.md").read_text(encoding="utf8")):
    if not link.startswith("https://"):
        assert (base / link).is_file(), link
print(len(rows), "families checked", counts)
