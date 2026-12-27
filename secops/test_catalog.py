"""Plan every family against Terraform's mock provider without touching tenant data."""
import json
import os
import subprocess
import tempfile
from pathlib import Path
from catalog import HERE, MODES, check_values, index

rules, lists = index()
samples = {name: ["192.0.2.0/24" if v["type"] == "CIDR" else "example.invalid"]
           for name, v in lists.items()}
check_values(lists, set(lists), samples)
for invalid in [{}, {**samples, "internal_source_networks": ["not-a-cidr"]},
                {**samples, "internal_target_networks": []}]:
    try:
        check_values(lists, set(lists), invalid)
    except ValueError:
        continue
    raise AssertionError("Invalid reference list accepted")

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "synthetic.tfvars.json"
    path.write_text(json.dumps(dict(
        project="secops-example", location="us", instance="00000000-0000-4000-8000-000000000001",
        environment="development", list_values=samples,
        selection={k: MODES[i % 3] for i, k in enumerate(sorted(rules))}
    )), encoding="utf8")
    subprocess.run([os.environ.get("TERRAFORM_BIN", "terraform"), "test", "-no-color",
                    "-var-file=" + str(path)], cwd=HERE, check=True)
