import json
import tempfile
from pathlib import Path
from catalog import STAGES, check_stages, index
from copy import deepcopy
from release import verify

plan = dict(variables={"environment": {"value": "development"}},
            resource_changes=[dict(address="google_chronicle_rule.family", type="google_chronicle_rule",
                                   change=dict(actions=["create"], after={"text": "v1"}))])
args = ("commit", "development", "bucket")
digest = verify(plan, *args, "")
assert verify(plan, *args, digest) == digest
for field, value in [("actions", ["delete"]), ("actions", ["delete", "create"]),
                     ("after", {"text": "v2"})]:
    changed = deepcopy(plan)
    changed["resource_changes"][0]["change"][field] = value
    try:
        verify(changed, *args, digest)
    except ValueError:
        continue
    raise AssertionError("Unsafe plan passed")
for other in [("new", "development", "bucket"), ("commit", "production", "bucket"),
              ("commit", "development", "other")]:
    try:
        verify(plan, *other, digest)
    except ValueError:
        continue
    raise AssertionError("Approval reused")
rules, _ = index()
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for stage in STAGES:
        (root / (stage + ".yaml")).write_text('{"*":"disabled"}')
    assert all(len(items) == len(rules) for items in check_stages(rules, root).values())
    for bad in [json.dumps({next(iter(rules)): "alert"}), '{"*":"detect"}',
                '{"missing":"disabled"}', '{"*":"disabled","*":"disabled"}']:
        (root / "production.yaml").write_text(bad)
        try:
            check_stages(rules, root)
        except ValueError:
            continue
        raise AssertionError("Invalid promotion accepted")
print("Release guard checks passed")
