"""Generate deterministic YAML indexes. Release controls use the strict JSON subset of YAML."""
import argparse
import csv
import ipaddress
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STAGES = ("development", "staging", "production")
MODES = ("disabled", "detect", "alert")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            require(key not in out, f"Duplicate key: {key}")
            out[key] = value
        return out
    return json.loads(path.read_text(encoding="utf8"), object_pairs_hook=unique)


def index():
    with (ROOT / "attack/rule-names.csv").open(encoding="utf8") as f:
        names = {r["Family"]: r["Google SecOps rule"] for r in csv.DictReader(f)}
    rules, lists = {}, {}
    for path in sorted((ROOT / "google-secops-yaral").rglob("*.yaral")):
        key = path.stem
        body = "\n".join(line for line in path.read_text(encoding="utf8").splitlines()
                         if not line.lstrip().startswith("//"))
        ids = re.findall(r"(?m)^\s*rule\s+(\w+)\s*\{", body)
        require(key not in rules and key in names and ids == [names[key]], str(path))
        refs = set()
        for kind, name in re.findall(r"\bin\s+(?:(cidr|regex)\s+)?%(\w+)", body):
            syntax = kind.upper() or "STRING"
            require(lists.setdefault(name, {"type": syntax})["type"] == syntax, name)
            refs.add(name)
        require(set(re.findall(r"%([a-zA-Z]\w*)", body)) == refs, f"Unparsed list in {key}")
        rules[key] = dict(path=path.relative_to(ROOT).as_posix(), rule=ids[0], lists=sorted(refs))
    require(set(rules) == set(names) and len(set(names.values())) == len(names), "Catalog mismatch")
    return rules, lists


def check_stages(rules, directory=HERE / "environments"):
    stages = {}
    for stage in STAGES:
        items = read_json(directory / (stage + ".yaml"))
        require(isinstance(items, dict), stage)
        if "*" in items:
            require(items.pop("*") == "disabled", "Bulk enrollment must start disabled")
            items = {**dict.fromkeys(rules, "disabled"), **items}
        for key, mode in items.items():
            require(key in rules and mode in MODES, f"Invalid promotion {stage}/{key}")
            if stages:
                prev = stages[STAGES[len(stages) - 1]]
                require(key in prev and MODES.index(prev[key]) >= MODES.index(mode),
                        f"Promote {key} through the preceding environment first")
        stages[stage] = items
    return stages


def check_values(lists, needed, values):
    require(isinstance(values, dict) and set(values) == needed, "Supply exactly the required lists")
    for key, entries in values.items():
        require(isinstance(entries, list) and entries and
                all(isinstance(v, str) and v and v == v.strip() and "\n" not in v and "\r" not in v
                    for v in entries) and len(entries) == len(set(entries)), f"Invalid entries: {key}")
        if lists[key]["type"] == "CIDR":
            for value in entries:
                try:
                    require("/" in value, "CIDR prefix missing")
                    ipaddress.ip_network(value)
                except ValueError:
                    raise ValueError(f"Invalid CIDR in {key}") from None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--release", choices=STAGES)
    args = parser.parse_args()
    rules, lists = index()
    for filename, items in [("secops_rules", rules), ("secops_reference_lists", lists)]:
        path = HERE / (filename + ".yaml")
        text = "".join(f"{k}: {json.dumps(v, sort_keys=True)}\n" for k, v in sorted(items.items()))
        if args.write:
            path.write_text(text, encoding="utf8", newline="\n")
        require(path.read_text(encoding="utf8") == text, f"Stale {path.name}, run catalog.py --write")
    stages = check_stages(rules)
    if args.release:
        selected = stages[args.release]
        require(selected, "No families enrolled. Review the environment manifest first.")
        needed = {v for k in selected for v in rules[k]["lists"]}
        values = read_json(HERE / "private.json") if needed else {}
        check_values(lists, needed, values)
        (HERE / "release.tfvars.json").write_text(json.dumps(
            dict(environment=args.release, selection=selected, list_values=values)), encoding="utf8")
    print(len(rules), "families,", len(lists), "lists,", sum(bool(r["lists"]) for r in rules.values()),
          "dependent rules,", {s: len(v) for s, v in stages.items()})


if __name__ == "__main__":
    main()
