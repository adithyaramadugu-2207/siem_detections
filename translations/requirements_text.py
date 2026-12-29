"""Describe the actual events.py reducer contract for a translated filter."""
from functools import lru_cache

from common import load
from events import PLANS, TIME


def grouping(keys):
    clauses = []
    for pairs in zip(*keys.values(), strict=True):
        if len(set(pairs)) == 1:
            clauses.append(pairs[0])
        else:
            clauses.append(' = '.join(f'{r}.{f}' for r, f in zip(keys, pairs)))
    return ' and '.join(clauses)


def standard(key, plan):
    roles = {r: r.removeprefix(key + '_') for r in plan['rules']}
    keys = {name: [plan.get('aliases', {}).get(k, {}).get(r, k)
                   for k in plan['group-by']] for r, name in roles.items()}
    kind = plan['type']
    window = plan['timespan']
    scope = f"per {grouping(keys)} in {window} (start excluded, end included)"
    if kind.startswith('temporal'):
        order = kind == 'temporal_ordered'
        events = (' then ' if order else ' and ').join(roles.values())
        timing = 'strictly increasing timestamps in seconds' if order else 'any order'
        return f'{events} on distinct event IDs, {timing}, {scope}.'
    condition = plan['condition']
    if 'lt' in condition:
        assert kind == 'event_count'
        return f"0 < event count < {condition['lt']} {scope} at the final watermark. Silent groups are invisible."
    field = condition.get('field')
    quantity = {'event_count': 'event count', 'value_count': f'distinct count of {field}',
                'value_sum': f'sum of {field}'}[kind]
    op, number = [(op, condition[k]) for k, op in [('gte', '>='), ('eq', '=')] if k in condition][0]
    return f'{quantity} {op} {number} {scope}.'


def compound(plan, selection):
    keys = plan['keys']
    span = plan['window']
    group = grouping(keys)
    if plan.get('absent'):
        missing, = plan['absent']
        trigger, = set(keys) - {missing}
        terms = [f'For each {trigger}, no {missing} for the same {group} in the preceding {span} '
                 f'(both endpoints included). Wait {span} after {trigger} for a complete watermark']
    else:
        terms = [f"Within {span} inclusive per {group}, require " + ' and '.join(keys)]
    for role, fields in plan.get('partition', {}).items():
        if fields:
            terms.append(f"Group {role} separately by " + ', '.join(fields))
    comparisons = plan.get('compare', [])
    if 'anchor' in plan:
        anchor = plan['anchor']
        for role in keys:
            if role != anchor and [role, TIME, '>', anchor, TIME] not in comparisons:
                terms.append(f'{role} must occur strictly after the first {anchor}')
    for left, lf, op, right, rf in comparisons:
        if lf == rf == TIME and op == '>':
            terms.append(f'{left} must occur strictly after {right}')
        else:
            terms.append(f'{left}.{lf} {op} {right}.{rf}')
    operators = {'gte': '>=', 'gt': '>', 'lt': '<', 'eq': '='}
    thresholds = []
    for selector, value in selection.items():
        if selector in ('family', 'complete'):
            continue
        name, _, modifier = selector.partition('|')
        op = operators[modifier or 'eq']
        assert plan['thresholds'][name] == [op, value]
        role, method, field, unit = plan['metrics'][name]
        if unit:
            field = f'UTC {unit} of ' + field
        metric = {'count': 'event count', 'count_distinct': 'distinct count of ' + field,
                  'avg': 'mean of ' + field, 'sum': 'sum of ' + field, 'max': 'maximum of ' + field,
                  'stddev': 'population standard deviation of ' + field}[method]
        prefix = role + ' ' if len(keys) > 1 else ''
        thresholds.append(f'{prefix}{metric} {op} {value}')
    if thresholds:
        tests = ' and '.join(thresholds)
        if len(keys) == 1:
            terms = [f'Within {span} inclusive per {group}, require {tests}']
        else:
            terms.append('Require ' + tests)
    return '. '.join(terms) + '.'


@lru_cache(maxsize=None)
def requirement(key, category):
    doc = load({'Family': key, 'Category': category})[-1]
    if key in PLANS:
        return compound(PLANS[key], doc['detection']['selection'])
    return standard(key, doc['correlation'])
