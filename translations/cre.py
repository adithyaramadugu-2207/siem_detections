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


# Values are computed from a single matched input. Stateful tests remain in CRE.
def projections(engine):
    key = engine.key
    p = engine.p
    def shared(suffix, mapping):
        return 'd_cre_' + key + '_' + suffix, mapping
    if engine.n == 3 and not engine.compares:
        yield shared('role', {r: '=' + r.removeprefix(key + '_') for r in engine.names})
    if engine.n == 1:
        yield shared('hour', {'e': '@hour'})
        yield shared('minute', {'e': '@minute'})
    for left, lf, op, right, rf in engine.compares:
        if op == '!=':
            yield shared('role', {r: '=' + r for r in engine.names})
            yield shared('value', {left: lf, right: rf})
    if engine.many and len(p['metrics']) > 1:
        for metric, (role, method, field, _) in p['metrics'].items():
            # A non-participating role contributes one reserved, non-colliding value.
            value = 'metadata.id' if method == 'count' else field
            yield shared(metric, {r: '+' + value if r == role else '=other' for r in engine.names})


def project_value(event, field):
    if field.startswith('='):
        return field[1:]
    if field in ('@hour', '@minute'):
        stamp = event['metadata.event_timestamp.seconds']
        return str(stamp // 3600 % 24 if field == '@hour' else stamp // 60 % 60)
    if field.startswith('+'):
        value = event.get(field[1:])
        return 'value:' + str(value) if value not in (None, '') else None
    return event.get(field)


def enrichers(rows, index):
    result = defaultdict(list)
    from common import load
    for entry in index:
        if entry['Target'] != 'aql' or entry['Mode'] != 'reducer':
            continue
        key = entry['Family']
        engine = Native(key, load(rows[key]), 'aql')
        for prop, fields in [*alias_fields(engine), *projections(engine)]:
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
        value = project_value(event, field)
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

    derived = {prop: {r.removeprefix(key + '_'): f for r, f in values.items()}
               for prop, values in projections(engine)}
    counters = []

    def distinct(suffix, count, negate=False):
        prop = 'd_cre_' + key + '_' + suffix
        assert prop in derived
        test = dict(function='frequency_any', match_any=[b['name'] for b in blocks.values()],
                    at_least=count, same_properties=list(same), different_property=prop, minutes=minutes)
        add(suffix + '_counter', test, 'no_response')
        counters.append((rules[-1]['name'], negate))

    def combine(trigger=None):
        required = [name for name, negative in counters if not negative]
        excluded = [name for name, negative in counters if negative]
        if trigger:
            required.append(blocks[trigger]['name'])
        add('correlated', dict(function='all_on_event', require=required, exclude=excluded))

    if engine.absent:
        login, idp = roles
        ref = 'DAC_' + key + '_recent_idp'
        add('remember_idp', dict(function='matches', match=blocks[idp]['name']),
            dict(add_to_reference_set=ref, property=same[1], ttl_minutes=minutes,
                 expire_from='last_seen', scope='domain'))
        add('login_without_recent_idp', dict(function='reference_miss', match=blocks[login]['name'],
            property=same[1], reference_set=ref))
        limits.append('Reference expiry follows receipt time. Require a complete feed and confirm at the event-time watermark.')
    elif engine.n == 1:
        assert key == 'hourly_sensitive_transfer'
        distinct('hour', plan['thresholds']['hours'][1])
        distinct('minute', plan['thresholds']['minutes'][1] + 1, negate=True)
        combine()
        limits.append('Confirm exactly one UTC minute across the whole window even when the exclusion counter resets.')
    elif engine.n == 3:
        if engine.compares:
            for first, last in ((0, 1), (1, 2), (0, 2)):
                sequence(roles[first], roles[last])
                rules[-1]['response'] = 'no_response'
            # Start the trailing sequence on a UI reading already linked to an inactive state.
            rules[1]['test']['after'] = rules[0]['name']
            counters.extend((rule['name'], False) for rule in rules[-2:])
            combine()
            limits.append('Check all three readings share one window. Chained timers may reuse an expired first reading.')
        else:
            distinct('role', 3)
            combine()
    elif engine.many and len(plan['metrics']) > 1:
        for metric, (op, count) in plan['thresholds'].items():
            assert op == '>='
            distinct(metric, count + 1)
        if engine.compares:
            sequence(*roles)
            rules[-1]['response'] = 'no_response'
            counters.append((rules[-1]['name'], False))
        combine(roles[-1] if engine.compares else None)
        if key == 'identity_denials_then_sensitive_operations':
            limits.append('Count only distinct allowed operations strictly after a denial. Earlier operations can inflate the counter.')
    elif any(edge[2] == '!=' for edge in engine.compares):
        distinct('role', 2)
        distinct('value', 2)
        if 'anchor' in plan:
            sequence(*roles)
            rules[-1]['response'] = 'no_response'
            counters.append((rules[-1]['name'], False))
            limits.append('Check the differing subject belongs to an earlier issue and a later use, not two uses.')
        combine(roles[-1] if 'anchor' in plan else None)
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
    mode = 'confirm' if limits else ('counter' if counters else 'sequence')
    settings = {}
    if derived:
        settings['derived_fields'] = derived
        guards = ' AND '.join(f'"{prop}" IS NOT NULL' for prop in derived)
        for block in blocks.values():
            block['aql_filter'] += ' AND ' + guards
    if engine.extra:
        part = {r: [column(f) for f in fs] for r, fs in plan['partition'].items() if fs}
        settings['evidence_by_role'] = part
        for rule in rules:
            match = rule['test']['match']
            for role, props in part.items():
                if blocks[role]['name'] == match:
                    rule['capture_on_match'] = props
                elif rule['test'].get('after') == blocks[role]['name']:
                    rule['recover_from_anchor'] = props
    if engine.absent:
        settings['readiness'] = dict(minimum_feed_history_minutes=minutes, grace_minutes=minutes,
                                     suppress_during_feed_gap=True)
    path = BASE / row['Category'] / (key + '.yaml')
    return path, dict(family=key, description=row['Signal'], attack=mapping(row),
                      scope='Global', enabled=False, mode=mode, window=plan['window'],
                      condition=requirement(key, row['Category']), properties=properties,
                      building_blocks=blocks, **settings, event_rules=rules, replay_reason=limits,
                      collector=fallback, finish='python translations/events.py finish ' + key +
                      (' --watermark END_EPOCH' if engine.absent else '') + ' < results.jsonl')


def serialize(recipe):
    return yaml.safe_dump(recipe, sort_keys=False, allow_unicode=True, width=100000)
