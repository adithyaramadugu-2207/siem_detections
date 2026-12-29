"""QRadar Rule Wizard recipes for correlations that have no standalone AQL search."""
from collections import defaultdict
from pathlib import Path

import yaml

from common import column, matches, source
from headers import mapping
from native import Native
from requirements_text import requirement

BASE = Path('translations/qradar-cre')


def alias_fields(engine):
    """Different role paths must be mapped to one CRE custom property."""
    for index, fields in enumerate(zip(*engine.p['keys'].values(), strict=True)):
        name = column(fields[0]) if len(set(fields)) == 1 else f'd_cre_{engine.key}_{index}'
        yield name, dict(zip(engine.names, fields, strict=True))


def enrichers(rows, index):
    result = defaultdict(list)
    from common import load
    for entry in index:
        if entry['Target'] != 'aql' or entry['Mode'] != 'reducer':
            continue
        key = entry['Family']
        engine = Native(key, load(rows[key]), 'aql')
        for prop, fields in alias_fields(engine):
            if prop.startswith('d_cre_'):
                for role, doc in zip(engine.names, engine.docs_by_role):
                    result[source(doc)].append((prop, fields[role], doc))
    return result


def enrich(row, definitions):
    """Project role keys only. Never compute sequences or change the replay envelope."""
    from events import unpack
    tag, event = unpack(row)
    candidates = defaultdict(set)
    for prop, field, doc in definitions.get(tag, []):
        value = event.get(field)
        if value not in ('', None) and matches(doc, event):
            candidates[prop].add(str(value))
    for prop, values in candidates.items():
        if len(values) == 1:
            row[prop] = next(iter(values))
        else:
            # An ambiguous event is still available in d_body for authoritative replay.
            row['d_cre_ambiguous'] = 'true'
    return row


def recipe(row, engine, fallback):
    key, plan = engine.key, engine.p
    assert engine.span % 60 == 0
    minutes = engine.span // 60
    properties = {prop: {r.removeprefix(key + '_'): f for r, f in fields.items()}
                  for prop, fields in alias_fields(engine)}
    same = ['Domain ID', *properties]
    blocks = {}
    for i, role in enumerate(engine.names):
        name = role.removeprefix(key + '_')
        fields = ['d_metadata_id', *properties]
        guards = ' AND '.join(f'"{f}" IS NOT NULL' for f in fields)
        blocks[name] = {'name': f'BB:DAC:{key}:{name}', 'aql_filter': engine.pred[i] + ' AND ' + guards}
    roles = list(blocks)
    rules = []
    limits = []

    def add(label, test, response='record_match'):
        rules.append({'name': f'DAC:{key}:{label}', 'test': test, 'response': response})

    def sequence(first, last, count=1):
        add(first + '_then_' + last, dict(function='sequence', after=blocks[first]['name'],
            match=blocks[last]['name'], at_least=count, same_properties=list(same), minutes=minutes))

    def frequency(role, count, different=None):
        test = dict(function='frequency', match=blocks[role]['name'], at_least=count,
                    same_properties=list(same), minutes=minutes)
        if different:
            test['different_property'] = column(different)
        add(role + ('_distinct_' + column(different) if different else '_threshold'), test)

    if engine.absent:
        login, idp = roles
        ref = 'DAC_' + key + '_recent_idp'
        add('remember_idp', dict(function='matches', match=blocks[idp]['name']),
            dict(add_to_reference_set=ref, property=same[1], ttl_minutes=minutes,
                 expire_from='last_seen', scope='domain'))
        add('login_without_recent_idp', dict(function='reference_miss', match=blocks[login]['name'],
            property=same[1], reference_set=ref))
        limits.append('Reference expiry uses receipt time. Warm the set and confirm absence at the ingestion watermark.')
    elif engine.n == 1:
        assert key == 'hourly_sensitive_transfer'
        frequency(roles[0], plan['thresholds']['hours'][1])
        limits.append('Check distinct UTC hours and exactly one minute-of-hour across the complete window.')
    elif engine.n == 3:
        if engine.compares:
            sequence(roles[0], roles[1])
            sequence(roles[1], roles[2])
            limits.append('Confirm both edges use the same middle event in one window.')
        else:
            for i, role in enumerate(roles):
                sequence(role, roles[(i + 1) % 3])
            limits.append('Pair matches are leads. Require all three distinct event IDs in one window, in any order.')
    elif engine.tests and len(plan['metrics']) > 1:
        for metric, (role, method, field, _) in plan['metrics'].items():
            op, count = plan['thresholds'][metric]
            assert op == '>='
            frequency(role, count, field if method == 'count_distinct' and field != 'metadata.id' else None)
        if engine.compares:
            sequence(*roles)
        limits.append('Verify simultaneous thresholds on eligible events in one window. Individual tests are independent.')
    else:
        ordered = any(c[2] == '>' for c in engine.compares)
        if ordered:
            assert [engine.names[1], 'metadata.event_timestamp.seconds', '>',
                    engine.names[0], 'metadata.event_timestamp.seconds'] in engine.compares
        count = 1
        if engine.tests:
            (metric, spec), = plan['metrics'].items()
            assert ordered and spec == [engine.names[1], 'count_distinct', 'metadata.id', '']
            op, count = plan['thresholds'][metric]
            assert op == '>='
        sequence(*roles, count)
        if not ordered:
            sequence(*reversed(roles))
        if any(c[2] == '!=' for c in engine.compares):
            limits.append('Compare the two original role values. Distinct values in a mixed population are insufficient.')
        if engine.extra:
            limits.append('Retain the request-side partition when reporting each correlated source.')
    mode = 'confirm' if limits else 'sequence'
    path = BASE / row['Category'] / (key + '.yaml')
    return path, dict(family=key, description=row['Signal'], attack=mapping(row),
                      scope='Global', enabled=False, mode=mode, window=plan['window'],
                      condition=requirement(key, row['Category']), properties=properties,
                      building_blocks=blocks, event_rules=rules, replay_reason=limits,
                      collector=fallback, finish='python translations/events.py finish ' + key +
                      (' --watermark END_EPOCH' if engine.absent else '') + ' < results.jsonl')


def serialize(recipe):
    return yaml.safe_dump(recipe, sort_keys=False, allow_unicode=True, width=100000)
