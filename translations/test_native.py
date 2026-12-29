"""Independent checks of emitted native clauses and the fallback deployment matrix."""
import csv
from collections import Counter
from itertools import combinations, product
import re
import sqlite3

from common import ROOT, catalog, column, load
from events import PLANS, TIME
from correlation_windows import duration


def read(name):
    with (ROOT / 'translations' / name).open(encoding='utf8') as stream:
        return list(csv.DictReader(stream))


def compare_windows(text, dialect, seconds, inclusive, final):
    # Test the emitted numeric boundary, including cross-slot matches.
    if dialect == 'aql':
        width = int(re.search(r'starttime > NOW\(\) - (\d+)', text)[1]) // 1000 - 1
    else:
        if dialect == 'sentinel' and final:
            width = int(re.search(r'r0f0 > cutoff - (\d+)', text)[1]) - 1
        else:
            pattern = {'spl': r'r0f0>=window_end-(\d+)', 'elastic': r'r0f0 >= window_end - (\d+)',
                       'sentinel': r'(?:window_end - min_of\([^)]+\) <= |between \(window_end - )(\d+)'}[dialect]
            width = int(re.search(pattern, text)[1])
        if not final and dialect in ('spl', 'elastic'):
            assert 'slot0' in text and 'slot' in text and 'window_end' in text
    for end, age in product((seconds*3, seconds*3 + 1, seconds*4 - 1), (0, seconds-1, seconds, seconds+1)):
        included = age <= width and end // seconds in ((end-age)//seconds, (end-age)//seconds + 1)
        assert included == (age <= seconds if inclusive else age < seconds)


def thresholds(text, expected):
    # Evaluate the numeric comparisons from the query at and on both sides of each limit.
    clauses = re.findall(r'\bm(\d+) (>=|==|=|<|>) (\d+)\b', text)
    assert len(clauses) == len(expected), (clauses, expected)
    for i, op, literal in clauses:
        want, limit = expected[int(i)]
        for observed in (limit - 1, limit, limit + 1):
            result = sql.execute(f'SELECT ? {op} {literal}', (observed,)).fetchone()[0]
            assert result == {'>=': observed >= limit, '=': observed == limit,
                              '<': observed < limit, '>': observed > limit}[want]


sql = sqlite3.connect(':memory:')
rows = catalog()
entries = read('native.csv')
families = {r['Family']: r for r in read('index.csv') if r['Mode'] != 'single'}
targets = ('spl', 'sentinel', 'elastic', 'aql')
assert len(families) == 184
assert Counter((r['Family'], r['Target']) for r in entries) == Counter(product(families, targets))
modes = Counter()
for entry in entries:
    key, target, mode = (entry[k] for k in ('Family', 'Target', 'Mode'))
    modes[target, mode] += 1
    assert entry['Fallback collector'] == families[key][target]
    assert (ROOT / entry['Fallback collector']).is_file()
    if mode == 'reducer':
        assert target == 'aql' and entry['Reason'] and not entry['Native query']
        continue
    doc = load(rows[key])[-1]
    plan = PLANS.get(key)
    if plan:
        span = plan['window']
        expected = [plan['thresholds'][m] for m in plan['metrics']]
        keys = sum(plan['keys'].values(), [])
        ordered = bool(plan.get('anchor'))
    else:
        corr = doc['correlation']
        span = corr['timespan']
        expected = [(op, corr['condition'][k]) for k, op in (('gte', '>='), ('lt', '<'), ('eq', '='))
                    if k in corr.get('condition', {})]
        keys = [corr.get('aliases', {}).get(k, {}).get(role, k)
                for k in corr['group-by'] for role in corr['rules']]
        ordered = corr['type'] == 'temporal_ordered'
    assert span == entry['Window']
    text = (ROOT / entry['Native query']).read_text(encoding='utf8')
    assert 'Native correlation (' + mode + ')' in text and 'MITRE ATT&CK:' in text
    body = '\n'.join(line for line in text.splitlines() if not line.startswith(('//', '/*', chr(96)*3)))
    assert all((k if target == 'sentinel' else column(k)) in body for k in keys), key
    assert 'd_metadata_id' in body or (target == 'sentinel' and 'metadata.id' in body)
    assert 'COUNT_DISTINCT(' not in body if target == 'elastic' else 'dcount(' not in body
    if plan and plan.get('absent'):
        assert mode == 'watermark' and str(duration(span)) in body
        assert ('leftanti' if target == 'sentinel' else 'blocked') in body
        continue
    if not plan and corr['type'].startswith('temporal') and target != 'aql':
        for a, b in combinations(range(len(corr['rules'])), 2):
            assert f'r{a}f1 != r{b}f1' in body
    if ordered:
        assert ('lasttime > firsttime' in body if target == 'aql' else re.search(r'r\df0 > r\df0', body)), key
    if plan and target != 'aql':
        for a, af, op, b, bf in plan.get('compare', []):
            ai, bi = list(plan['keys']).index(a), list(plan['keys']).index(b)
            assert re.search(fr'r{ai}f\d+ {op} r{bi}f\d+', body)
    compare_windows(body, target, duration(span), bool(plan), mode == 'watermark')
    thresholds(body, expected)
sql.close()
print('Native correlation placement, boundaries and threshold checks:', dict(modes))
