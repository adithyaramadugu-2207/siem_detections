"""Review a saved plan without logging private list entries or rule text."""
import hashlib
import json
import os
import sys

ALLOWED = {"google_chronicle_rule", "google_chronicle_reference_list",
           "google_chronicle_rule_deployment"}


def fingerprint(plan, commit, target, bucket):
    if plan.get("errored") or not plan.get("complete", True):
        raise ValueError("Incomplete plan")
    changes = sorted(plan["resource_changes"], key=lambda r: r["address"])
    if not changes or plan["variables"]["environment"]["value"] != target:
        raise ValueError("Missing resources or tenant mismatch")
    for item in changes:
        if item["type"] not in ALLOWED or item["change"]["actions"] not in (
                ["no-op"], ["create"], ["update"]):
            raise ValueError("Unsupported resource, deletion or replacement")
    payload = [commit, target, bucket, plan["variables"], changes]
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def verify(plan, commit, target, bucket, approval):
    digest = fingerprint(plan, commit, target, bucket)
    if approval and approval != digest:
        raise ValueError("Plan changed. Review a fresh plan before applying.")
    return digest


if __name__ == "__main__":
    plan = json.load(sys.stdin)
    digest = verify(plan, os.environ["GITHUB_SHA"], os.environ["TARGET"],
                    os.environ["STATE_BUCKET"], os.environ.get("APPROVED", ""))
    for resource in plan["resource_changes"]:
        change = resource["change"]
        if change["actions"] != ["no-op"]:
            print(resource["address"], change["actions"][0])
    print("Reviewed plan digest:", digest)
