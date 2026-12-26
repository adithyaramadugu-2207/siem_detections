"""Reference reducer for matched Sigma input roles. See platform-audit.md."""
from collections import Counter, defaultdict, deque
from pathlib import Path
from statistics import pstdev
import argparse
import json
import sys

PLANS = json.loads(Path(__file__).with_name('window-plans.json').read_text(encoding='utf8'))
INPUTS = {key + '_' + role: (key, role) for key, plan in PLANS.items() for role in plan['keys']}


def measure(rows, method, field, unit):
    if method == 'count':
        return len(rows)
    values = [row[field] for row in rows if row.get(field) not in (None, '')]
    if unit:
        divisor, base = (3600, 24) if unit == 'hour' else (60, 60)
        values = [v // divisor % base for v in values]
    if method == 'count_distinct':
        return len(set(values))
    if not values:
        return None
    return {'avg': lambda v: sum(v)/len(v), 'sum': sum, 'max': max, 'stddev': pstdev}[method](values)


def compare(plan, hits):
    # Restrict eligible records before computing metrics. A chain must use
    # the same middle event on both edges.
    checks = plan.get('compare', [])
    for left, lf, op, right, rf in checks + checks[::-1]:
        def values(role, field):
            return {r[field] for r in hits[role] if r.get(field) not in ('', None)}
        ls, rs = values(left, lf), values(right, rf)
        if not ls or not rs:
            return False
        if op == '>':
            lower, upper = min(rs), max(ls)
            hits[left] = [r for r in hits[left] if r.get(lf) is not None and r[lf] > lower]
            hits[right] = [r for r in hits[right] if r.get(rf) is not None and r[rf] < upper]
        elif op == '!=':
            hits[left] = [r for r in hits[left] if r.get(lf) in ls and (len(rs) > 1 or r[lf] not in rs)]
            hits[right] = [r for r in hits[right] if r.get(rf) in rs and (len(ls) > 1 or r[rf] not in ls)]
        else:
            raise ValueError(op)
    return all(hits.values())


def summary(key, group, now, hits):
    plan = PLANS[key]
    omitted = plan.get('absent', [])
    eligible = {role: hits[role] for role in plan['keys'] if role not in omitted}
    if not all(eligible.values()) or not compare(plan, eligible):
        return
    result = dict(family=key, complete=True, group=list(group), event_time=now)
    for alias, (role, method, field, unit) in plan['metrics'].items():
        value = measure(eligible[role], method, field, unit)
        if value is None:
            return
        result[alias] = value
    yield result


def duration(span):
    return int(span[:-1]) * {'m': 60, 'h': 3600, 's': 1}[span[-1]]


SECONDS = {key: duration(plan['window']) for key, plan in PLANS.items()}
# Only unfiltered single-role counts can use the whole bucket directly.
INDEXED = {
    key for key, plan in PLANS.items()
    if len(plan['keys']) == 1
    and not any(plan.get(k) for k in ('anchor', 'compare', 'partition', 'absent'))
    and all(method in ('count', 'count_distinct') for _, method, _, _ in plan['metrics'].values())
}


def update_counts(metrics, counts, row, delta):
    for alias, (_, method, field, unit) in metrics.items():
        if method == 'count':
            continue
        value = row.get(field)
        if value in (None, ''):
            continue
        if unit:
            value = value // 3600 % 24 if unit == 'hour' else value // 60 % 60
        counter = counts[alias]
        counter[value] += delta
        if not counter[value]:
            del counter[value]


def reduce_hits(records, watermark=None):
    """Process one tenant in timestamp order. Final watermark certifies complete input."""
    state = defaultdict(lambda: defaultdict(deque))
    queues = defaultdict(deque)
    indexes = defaultdict(lambda: defaultdict(Counter))
    last = -1

    def expire(now):
        for seconds, queue in queues.items():
            while queue and queue[0][0] + seconds < now:
                t, scope, role = queue.popleft()
                key, group = scope
                plan = PLANS[key]
                hits = state[scope]
                row = hits[role].popleft()
                if key in INDEXED:
                    update_counts(plan['metrics'], indexes[scope], row, -1)
                missing = plan.get('absent', [])
                if missing and role not in missing and not row.get('_idp_seen') and not any(hits[x] and hits[x][0]['metadata.event_timestamp.seconds'] == t for x in missing):
                    extra = tuple(row[f] for f in plan.get('partition', {}).get(role, []))
                    yield from summary(key, group + extra, t + seconds, {role: [row]})
                if not any(hits.values()):
                    del state[scope]
                    indexes.pop(scope, None)

    for record in records:
        key, role = INPUTS[record['input']]
        plan = PLANS[key]
        row = record['event']
        now = row['metadata.event_timestamp.seconds']
        if type(now) is not int or now < last:
            raise ValueError('Input must be sorted by integer event seconds')
        last = now
        yield from expire(now)
        seconds = SECONDS[key]
        group = tuple(row[f] for f in plan['keys'][role])
        if not all(group):
            continue
        scope = key, group
        bucket = state[scope]
        missing = plan.get('absent', [])
        if missing and role not in missing:
            row = dict(row, _idp_seen=any(bucket[x] for x in missing))
        bucket[role].append(row)
        queues[seconds].append((now, scope, role))
        if key in INDEXED:
            counts = indexes[scope]
            update_counts(plan['metrics'], counts, row, 1)
            result = dict(family=key, complete=True, group=list(group), event_time=now)
            for alias, (_, method, _, _) in plan['metrics'].items():
                result[alias] = len(bucket[role]) if method == 'count' else len(counts[alias])
            yield result
            continue
        if plan.get('absent'):
            continue
        if not all(bucket[r] for r in plan['keys']):
            continue
        hits = {r:bucket[r] for r in plan['keys']}
        if 'anchor' in plan:
            anchor = plan['anchor']
            if role == anchor:
                continue
            start = hits[anchor][0]['metadata.event_timestamp.seconds']
            hits = {r:[x for x in rows if r == anchor or x['metadata.event_timestamp.seconds'] > start]
                    for r, rows in hits.items()}
        partitions = [(r, fields) for r, fields in plan.get('partition', {}).items() if fields]
        if partitions:
            part, fields = partitions[0]
            subsets = defaultdict(list)
            for item in hits[part]:
                subsets[tuple(item[f] for f in fields)].append(item)
            for extra, subset in subsets.items():
                yield from summary(key, group + extra, now, {**hits, part:subset})
        else:
            yield from summary(key, group, now, hits)
    if watermark is not None:
        if watermark < last:
            raise ValueError('Watermark precedes final event')
        yield from expire(watermark + 1)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--watermark', type=int, help='Last fully collected UTC epoch second')
    args = cli.parse_args()
    for alert in reduce_hits((json.loads(line) for line in sys.stdin if line.strip()), args.watermark):
        print(json.dumps(alert))
