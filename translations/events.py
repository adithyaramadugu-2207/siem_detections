"""Normalize a single tenant's flattened events or finish a candidate query export."""
import argparse
import csv
from itertools import tee
from collections import defaultdict, deque
import json
import re
from functools import lru_cache
import sys

from common import ROOT, catalog, column, load, matches, roles, source

sys.path.append(str(ROOT / 'attack'))
from correlation_windows import PLANS, reduce_hits

TIME = 'metadata.event_timestamp.seconds'
ID = 'metadata.id'


def columns(docs):
    for doc in roles(docs):
        for selection in doc['detection'].values():
            if isinstance(selection, dict):
                for name, value in selection.items():
                    yield name.split('|')[0]
                    if name.endswith('|fieldref'):
                        yield value


@lru_cache(maxsize=1)
def numeric_fields():
    with (ROOT / 'translations/fields.csv').open(encoding='utf8') as stream:
        return {r['Input field'] for r in csv.DictReader(stream) if r['QRadar type'] == 'numeric'}


def canonical(event):
    """Use identical typed values in projected properties, JSON and offline replay."""
    result = dict(event)
    for field in event.keys() & numeric_fields():
        value = event[field]
        if value is None or value == '':
            result.pop(field)
        elif isinstance(value, str) and re.fullmatch(r'[+-]?[0-9]+', value):
            result[field] = int(value)
        elif type(value) not in (int, float):
            raise ValueError('Invalid numeric field: ' + field)
    for field, value in event.items():
        if field.startswith('ref.'):
            if isinstance(value, str) and value.lower() in ('true', 'false'):
                result[field] = value.lower() == 'true'
            elif type(value) is not bool:
                result.pop(field, None)
    return result


def normalize(tag, event, keys):
    """Return an ingest row. Map event time to the destination's native timestamp."""
    if not event.get(ID) or type(event.get(TIME)) is not int:
        raise ValueError('Event ID and integer epoch seconds are required')
    event = canonical(event)
    kind = event.get('metadata.event_type')
    if event.get('principal.platform') == 'IPADOS':
        event['principal.platform'] = 'IOS'
    for key, path in (
        ('device_join.ip', 'target.ip' if kind in ('USER_LOGIN', 'NETWORK_HTTP') else 'principal.ip'),
        ('device_join.hostname', 'principal.hostname' if kind == 'NETWORK_CONNECTION' else 'target.hostname'),
    ):
        if key in keys:
            event.pop(key, None)
            if event.get(path):
                event[key] = event[path]
    result = {'d_source': tag, 'd_body': json.dumps(event, separators=(',', ':'))}
    for k in keys:
        v = event.get(k)
        if v is None:
            continue
        if type(v) not in (str, bool, float, int):
            raise ValueError('Expand arrays and objects before mapping ' + k)
        result[column(k)] = str(v).lower() if type(v) is bool else str(v)
    return result


def unpack(row):
    raw = row['d_body']
    return row['d_source'], canonical(json.loads(raw) if isinstance(raw, str) else raw)


def hits(docs, rows):
    seen = set()
    last = -1
    for tag, event in rows:
        now = event[TIME]
        if type(now) is not int or now < last or not event[ID]:
            raise ValueError('Need ordered integer epoch seconds and stable event IDs')
        last = now
        for doc in roles(docs):
            name = doc.get('name', 'selection')
            identity = (name, event[ID])
            if tag == source(doc) and identity not in seen and matches(doc, event):
                seen.add(identity)
                yield {'input': name, 'event': event}


def sequence(queue, names, ordered):
    # Never let a single record occupy two roles in the same sequence.
    def search(i, used, last):
        if i == len(names):
            return True
        for t, name, e in queue:
            if name == names[i] and e[ID] not in used and (not ordered or t > last):
                if search(i + 1, used | {e[ID]}, t):
                    return True
        return False
    return search(0, set(), -1)


def correlate(family, docs, rows, watermark=None):
    feed = hits(docs, rows)
    if len(docs) == 1:
        for hit in feed:
            yield {'family': family, 'event': hit['event']}
        return
    if family in PLANS:
        for result in reduce_hits(feed, watermark):
            if matches(docs[-1], result):
                yield result
        return
    corr = docs[-1]['correlation']
    kind, span = corr['type'], corr['timespan']
    seconds = int(span[:-1]) * {'s': 1, 'm': 60, 'h': 3600}[span[-1]]
    threshold = corr.get('condition', {})
    groups = defaultdict(deque)
    last = -1
    for hit in feed:
        role, event = hit['input'], hit['event']
        now = last = event[TIME]
        group = tuple(event.get(corr.get('aliases', {}).get(k, {}).get(role, k))
                      for k in corr['group-by'])
        if any(v in (None, '') for v in group):
            continue
        q = groups[group]
        while q and q[0][0] <= now - seconds:
            q.popleft()
        q.append((now, role, event))
        if 'lt' in threshold:
            continue
        if kind in ('temporal', 'temporal_ordered'):
            if not sequence(q, corr['rules'], kind == 'temporal_ordered'):
                continue
            value = len(corr['rules'])
        else:
            if kind == 'event_count':
                value = len(q)
            else:
                vals = [e[threshold['field']] for _, _, e in q
                        if e.get(threshold['field']) not in (None, '')]
                if kind == 'value_count':
                    value = len(set(vals))
                elif kind == 'value_sum':
                    value = sum(vals)
                else:
                    raise ValueError(kind)
            if 'gte' in threshold and value < threshold['gte']:
                continue
            if 'eq' in threshold and value != threshold['eq']:
                continue
        yield dict(family=family, group=group, event_time=now, metric=value)
    if 'lt' in threshold:
        if watermark is None or watermark < last:
            raise ValueError('Provide a complete end-of-window watermark')
        for group, q in groups.items():
            count = sum(t > watermark - seconds for t, _, _ in q)
            if 0 < count < threshold['lt']:
                yield dict(family=family, group=group, event_time=watermark, metric=count)


def dispatch(key, catalog_rows, lines, watermark=None):
    # A single export can serve every family sharing this collector.
    with (ROOT / 'translations/index.csv').open(encoding='utf8') as f:
        keys = [row['Family'] for row in csv.DictReader(f) if row['Collector'] == key]
    if not keys:
        keys = [key]
    for family, rows in zip(keys, tee(lines, len(keys))):
        yield from correlate(family, load(catalog_rows[family]), rows, watermark)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['normalize', 'finish'])
    parser.add_argument('family', nargs='?')
    parser.add_argument('--watermark', type=int)
    parser.add_argument('--cre', action='store_true', help='Project QRadar CRE role aliases during normalization')
    args = parser.parse_args()
    if args.cre and args.action != 'normalize':
        parser.error('--cre is for normalize only')
    catalog_rows = catalog()
    lines = (unpack(json.loads(line)) for line in sys.stdin if line.strip())
    if args.action == 'normalize':
        if args.cre:
            import cre
            with (ROOT / 'translations/native.csv').open(encoding='utf8') as stream:
                definitions = cre.enrichers(catalog_rows, csv.DictReader(stream))
        schema = defaultdict(set)
        from native import needed, plan_for
        for row in catalog_rows.values():
            docs = load(row)
            for doc in roles(docs):
                if len(docs) > 1:
                    schema[source(doc)].update(needed(plan_for(row['Family'], docs)))
                schema[source(doc)].update(columns([doc]))
        for tag, event in lines:
            if tag not in schema:
                raise ValueError('Unknown source ' + tag)
            row = normalize(tag, event, schema[tag])
            print(json.dumps(cre.enrich(row, definitions) if args.cre else row))
    else:
        if args.family not in catalog_rows:
            parser.error('Specify a family from the catalog')
        for result in dispatch(args.family, catalog_rows, lines, args.watermark):
            print(json.dumps(result))


if __name__ == '__main__':
    main()
