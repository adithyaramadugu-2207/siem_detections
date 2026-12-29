"""Regenerate only the five translated trees. Default to read-only parity checks."""
import argparse
from collections import Counter, defaultdict
import csv
import io
import json
from pathlib import Path

from common import ROOT, catalog, column, load, roles, source
from headers import annotate
import cre
from native import Native, needed, plan_for
from render import Filter
from mde import render
from events import columns, PLANS
from correlation_windows import INPUTS

TARGETS = {'spl': ('splunk-spl', 'spl'), 'sentinel': ('sentinel-kql', 'kql'),
           'elastic': ('elastic-eql', 'eql'), 'aql': ('qradar-aql', 'aql'),
           'mde': ('mde-kql', 'kql')}
SHARED = {frozenset(['blocked_logins_15_events_ten_accounts', 'blocked_logins_50_events_25_accounts']),
          frozenset(['cloud_ec2_vm_compute_instance_mass_launch', 'cloud_vm_creation_or_update_burst'])}
HERE = Path(__file__).resolve().parent


def table(rows):
    buf = io.StringIO()
    csv.writer(buf, lineterminator='\n').writerows(rows)
    return buf.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    stale = []
    expected = defaultdict(set)
    seen = defaultdict(dict)
    fields = defaultdict(set)
    numeric = set()
    index = [['Family', 'Mode', 'Input source keys', 'Collector', 'Window or final selection',
              *TARGETS, 'Defender scope']]
    families = catalog()
    counts = Counter()
    outputs = {}
    reducers = set()
    wizard = [['Family', 'Mode', 'Window', 'Recipe', 'Building blocks', 'Event rules', 'Collector', 'Replay reason']]
    native = [['Family', 'Target', 'Mode', 'Window', 'Native query', 'Fallback collector', 'Reason', 'CRE recipe']]
    for key, row in sorted(families.items()):
        docs = load(row)
        inputs = roles(docs)
        plan = docs[-1].get('correlation', {})
        mode = plan.get('type', 'single')
        if len(docs) > 1:
            reducers.add(key)
            native_plan = plan_for(key, docs)
            for f in needed(native_plan):
                for tag in {source(d) for d in inputs}:
                    fields[f].add(tag)
            names = [d['name'] for d in inputs]
            if key in PLANS:
                mode = 'compound'
                assert set(names) == {n for n, (k, _) in INPUTS.items() if k == key}
                plan = dict(window=PLANS[key]['window'], final=docs[-1]['detection'])
            else:
                assert names == plan['rules'] and plan['group-by'], key
        counts[mode] += 1
        sources = sorted({source(d) for d in inputs})
        for doc in inputs:
            for part in doc['detection'].values():
                if isinstance(part, dict):
                    for field, values in part.items():
                        if type(values[0] if isinstance(values, list) else values) is int:
                            numeric.add(field.split('|')[0])
            for field in columns([doc]):
                fields[field].add(source(doc))
        owner = key
        paths = []
        scope = ''
        for dialect, (folder, ext) in TARGETS.items():
            if dialect == 'mde' and not row['CQL']:
                paths.append('')
                continue
            path = Path(folder, row['Category'], key + '.' + ext)
            expected[dialect].add(path)
            if plan and dialect != 'mde':
                engine = Native(key, docs, dialect)
                out, status = engine.render(row)
                if not out:
                    assert dialect == 'aql'
                    target, spec = cre.recipe(row, engine, path.as_posix())
                    outputs[ROOT / target] = cre.serialize(spec)
                    wizard.append([key, spec['mode'], spec['window'], target.as_posix(),
                                   len(spec['building_blocks']), len(spec['event_rules']),
                                   path.as_posix(), ' '.join(spec['replay_reason'])])
                extra = Path('translations/native') / path
                if out:
                    outputs[ROOT / extra] = out
                native.append([key, dialect, status if out else 'reducer', native_plan['window'],
                               extra.as_posix() if out else '', path.as_posix(), '' if out else status,
                               '' if out else target.as_posix()])
            if dialect == 'mde':
                query, gaps = render(key, docs)
                scope = ', '.join(gaps) or 'native hunt'
            else:
                query = Filter(dialect).render(docs)
            previous = seen[dialect].setdefault(query, key)
            if previous != key:
                assert frozenset((previous, key)) in SHARED and plan and dialect != 'mde', (key, previous)
                owner = previous
            assert query and '\x00' not in query and '\r' not in query, key
            body = query + '\n'
            if dialect in ('sentinel', 'mde'):
                body = '// Family: ' + key + '\n' + body
                if dialect == 'sentinel' and plan:
                    body = '// Run events.py finish ' + key + '\n' + body
            outputs[ROOT / path] = annotate(row, dialect, body, bool(plan) and dialect != 'mde')
            paths.append(path.as_posix())
        index.append([key, mode, ', '.join(sources), owner, json.dumps(plan, sort_keys=True) if plan else '',
                      *paths, scope])
    assert set(PLANS) <= reducers
    assert len({column(k) for k in fields}) == len(fields), 'Normalization name collision'
    for d, (folder, ext) in TARGETS.items():
        files = {p.relative_to(ROOT) for p in (ROOT / folder).rglob('*.' + ext)}
        if files - expected[d]:
            raise ValueError(f'Unregistered files: {files - expected[d]}')
    outputs[HERE / 'cre.csv'] = table(wizard)
    for f in (ROOT / cre.BASE).rglob('*.yaml'):
        if f not in outputs:
            raise ValueError(f'Unexpected CRE recipe: {f}')
    outputs[HERE / 'native.csv'] = table(native)
    for f in (HERE / 'native').rglob('*'):
        if f.is_file() and f not in outputs:
            raise ValueError(f'Unexpected native file: {f}')
    outputs[HERE / 'index.csv'] = table(index)
    outputs[HERE / 'fields.csv'] = table([['Input field', 'Projected property', 'QRadar type', 'Input sources']] +
                                         [[k, column(k), 'numeric' if k in numeric else 'text', ', '.join(sorted(v))] for k, v in sorted(fields.items())])
    for p, content in outputs.items():
        if p.exists() and p.read_text(encoding='utf8') == content:
            continue
        if args.write:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding='utf8', newline='\n')
        else:
            stale.append(str(p.relative_to(ROOT)))
    if stale:
        raise SystemExit(f'{len(stale)} stale files: {stale[:6]}')
    print(sum(map(len, expected.values())), 'translations', dict(counts))
    print('Unique executable collectors:', {k: len(v) for k, v in seen.items()})


if __name__ == '__main__':
    main()
