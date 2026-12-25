"""Optional routing helper for matches that already passed the base detection."""
import csv
import json
import math
import re
import sys
from pathlib import Path


def parse(expression):
    if not expression:
        return ()
    result = []
    for term in expression.split(' and '):
        m = re.fullmatch(r'\$(\w+) (>=|=) (\d+)', term)
        if not m:
            raise ValueError(f'Invalid priority comparison {term!r}')
        result.append((m[1], m[2], int(m[3])))
    return tuple(result)


with Path(__file__).with_name('tuning.csv').open(encoding='utf8') as stream:
    POLICY = {row['Family']: row for row in csv.DictReader(stream)}
TESTS = {k: parse(row['Escalation condition']) for k, row in POLICY.items()}


def priority(family, metrics):
    """Accept numeric aggregates for one rule, tenant, group and event window."""
    policy = POLICY[family]
    base = int(policy['Base score'])
    if not TESTS[family]:
        return base
    for key, op, minimum in TESTS[family]:
        value = metrics.get(key)
        if type(value) not in (int, float) or not math.isfinite(value):
            return base
        if value < minimum or (op == '=' and value != minimum):
            return base
    return int(policy['Escalated score'])


if __name__ == '__main__':
    for line in sys.stdin:
        record = json.loads(line)
        record['triage_score'] = priority(record['family'], record.get('metrics', {}))
        print(json.dumps(record))
