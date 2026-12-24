"""Compare complete batches of independent transport observations. JSONL in and out."""
import json
import re
import sys


def valid_hash(value):
    return isinstance(value, str) and bool(re.fullmatch('[a-f0-9]{64}', value))


def compare(events):
    groups = {}
    for row in events:
        key = tuple(row.get(k) for k in ('Tenant', 'TransferId', 'ObjectId', 'Revision', 'Kind'))
        if not all(isinstance(v, str) and v.strip() for v in key):
            continue
        group = groups.setdefault(key, {})
        side = row.get('Side')
        if side not in ('send', 'receive') or side in group:
            group['ambiguous'] = True
        else:
            group[side] = row
    for key, group in groups.items():
        if set(group) != {'send', 'receive'}:
            continue
        tenant, transfer, obj, rev, kind = key
        a, b = group['send'], group['receive']
        if not all(r.get('Complete') is True and r.get('TransformPolicy') == 'none'
                   and type(r.get('Timestamp')) is int and valid_hash(r.get('Digest'))
                   and isinstance(r.get('Sensor'), str) and r['Sensor'].strip() for r in (a,b)):
            continue
        if (a['Sensor'].strip().lower() == b['Sensor'].strip().lower() or
                not 0 <= b['Timestamp'] - a['Timestamp'] <= 300 or a['Digest'] == b['Digest']):
            continue
        result = dict(EventType='BoundaryComparison', Tenant=tenant, TransferId=transfer,
                      ObjectId=obj, Revision=rev, Kind=kind, Timestamp=b['Timestamp'],
                      TransformPolicy='none', DigestChanged='true', Result=b.get('Result'))
        if kind == 'file' and b.get('Result') == 'accepted':
            if a.get('Immutable') is True and b.get('Immutable') is True:
                yield dict(result, Immutable='true')
        elif kind == 'html' and b.get('Result') == 'delivered':
            lists = a.get('Scripts'), b.get('Scripts'), b.get('MaliciousScripts')
            if not all(isinstance(v, list) and all(map(valid_hash, v)) for v in lists):
                continue
            added = (set(lists[1]) - set(lists[0])) & set(lists[2])
            if added:
                yield dict(result, NewMaliciousScript='true', ScriptHashes=sorted(added))


if __name__ == '__main__':
    for result in compare(json.loads(line) for line in sys.stdin if line.strip()):
        print(json.dumps(result))
