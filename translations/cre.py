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
    if engine.absent:
        yield shared('feed', {r: '=idp_seen' for r in engine.names})
    if key == 'cookie_subject_conflict':
        yield shared('session', {r: '@session' for r in engine.names})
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
            if key == 'identity_denials_then_sensitive_operations' and role == 'ok':
                continue
            # A non-participating role contributes one reserved, non-colliding value.
            value = 'metadata.id' if method == 'count' else field
            yield shared(metric, {r: '+' + value if r == role else '=other' for r in engine.names})


def project_value(event, field):
    if field.startswith('='):
        return field[1:]
    if field == '@session':
        import json
        parts = [event.get(f) for f in ('target.application', 'network.session_id')]
        if all(isinstance(x, str) and x for x in parts):
            return json.dumps(parts, separators=(',', ':'), ensure_ascii=True)
        return None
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
        # An independent signal for a quiet domain, never a substitute for the user lookup.
        marker = 'd_cre_' + key + '_feed'
        add('observe_idp', dict(function='matches', match=blocks[idp]['name']),
            dict(add_to_reference_set=ref + '_feed', property=marker, ttl_minutes=minutes,
                 expire_from='last_seen', scope='domain'))
        add('quiet_idp_on_login', dict(function='reference_miss', match=blocks[login]['name'],
            property=marker, reference_set=ref + '_feed'), 'check_feed')
        limits.append('Reference expiry follows receipt time. Require a complete feed and confirm at the event-time watermark.')
    elif engine.n == 1:
        assert key == 'hourly_sensitive_transfer'
        distinct('hour', plan['thresholds']['hours'][1])
        rules[-1]['test']['same_properties'].append('d_cre_' + key + '_minute')
        distinct('minute', plan['thresholds']['minutes'][1] + 1, negate=True)
        combine()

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
    elif key == 'identity_denials_then_sensitive_operations':
        distinct('deny_count', plan['thresholds']['deny_count'][1] + 1)
        sequence(*roles, plan['thresholds']['distinct_ok_ops'][1])
        rules[-1]['test']['different_property'] = column(plan['metrics']['distinct_ok_ops'][2])
        rules[-1]['response'] = 'no_response'
        counters.append((rules[-1]['name'], False))
        combine(roles[-1])
    elif engine.many and len(plan['metrics']) > 1:
        for metric, (op, count) in plan['thresholds'].items():
            assert op == '>='
            distinct(metric, count + 1)
        if engine.compares:
            sequence(*roles)
            rules[-1]['response'] = 'no_response'
            counters.append((rules[-1]['name'], False))
        combine(roles[-1] if engine.compares else None)
    elif any(edge[2] == '!=' for edge in engine.compares):
        distinct('role', 2)
        distinct('value', 2)
        if 'anchor' in plan:
            sequence(*roles)
            rules[-1]['response'] = 'no_response'
            counters.append((rules[-1]['name'], False))
            session = 'd_cre_' + key + '_session'
            ref = 'DAC_cookie_issuer'
            add('remember_issuer', dict(function='matches', match=blocks[roles[0]]['name']),
                dict(add_to_reference_map=ref, key_property=session, value_property='d_target_user_userid',
                     ttl_minutes=minutes, expire_from='last_seen', scope='domain'))
            lookup = f'''REFERENCEMAP('{ref}', "{session}", domainid)'''
            add('issuer_mismatch', dict(function='matches', match=blocks[roles[1]]['name'],
                aql_filter=f'''{lookup} IS NOT NULL AND {lookup} <> "d_target_user_userid"'''), 'check_issuer')
            limits.append('Latest-issuer lookup cannot reconstruct repeated issues. Compare all earlier issuers.')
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
    if limits:
        settings['ariel_by_terminal_role'] = evidence_plan(engine)
        assert settings['ariel_by_terminal_role']
    if derived:
        settings['derived_fields'] = derived
        required = [prop for prop in derived if not prop.endswith(('_session', '_feed'))]
        guards = ' AND '.join(f'"{prop}" IS NOT NULL' for prop in required)
        if guards:
            for block in blocks.values():
                block['aql_filter'] += ' AND ' + guards
    if engine.extra and not engine.absent:
        request = roles[0]
        add('index_request_sources', dict(function='matches', match=blocks[request]['name']),
            dict(add_to_reference_map_of_sets='DAC_' + key + '_sources', key_property=same[1],
                 value_property='d_principal_ip', ttl_minutes=minutes, expire_from='last_seen', scope='domain'))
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
    if limits:
        for role in settings['ariel_by_terminal_role']:
            add('terminal_' + role, dict(function='matches', match=blocks[role]['name']),
                dict(forward_original_to='<APPROVED_INTERNAL_DESTINATION>', terminal_role=role,
                     minimum_delay_seconds=engine.span if engine.absent else 0,
                     discovery=f'python translations/cre.py {key} {role} --since START_EPOCH '
                               '--domain DOMAIN_ID --watermark END_EPOCH',
                     query=f'python translations/cre.py {key} {role} --decision --domain DOMAIN_ID '
                           '--watermark END_EPOCH < terminal.json'))
    path = BASE / row['Category'] / (key + '.yaml')
    return path, dict(family=key, description=row['Signal'], attack=mapping(row),
                      scope='Global', enabled=False, mode=mode, window=plan['window'],
                      condition=requirement(key, row['Category']), properties=properties,
                      building_blocks=blocks, **settings, event_rules=rules, replay_reason=limits,
                      collector=fallback, finish='python translations/events.py finish ' + key +
                      (' --watermark END_EPOCH' if engine.absent else '') + ' < results.jsonl')


def serialize(recipe):
    return yaml.safe_dump(recipe, sort_keys=False, allow_unicode=True, width=100000)


def evidence_plan(engine):
    """Map the closing CRE role to the earlier evidence, using original role predicates."""
    a, b = engine.names[:2]
    if engine.absent:
        return {a: 'missing_idp'}
    if engine.extra:
        return {a: 'prior_change', b: 'request_sources'}
    if engine.key == 'cookie_subject_conflict':
        return {b: 'other_issuer'}
    if engine.key == 'defender_ui_conflict':
        return {engine.names[2]: 'prior_pair'}
    return {}


def evidence(engine, trigger, tag, event, domain, watermark, *, decision=False):
    """Return a read-only Ariel search for one verified closing event, UTC console."""
    from datetime import datetime, timezone
    from events import TIME, ID
    import re

    def literal(value):
        # Do not interpolate AQL metacharacters from an event. Use replay on rejection.
        if not isinstance(value, str) or not re.fullmatch(r'[\w .@/:+=,%-]{1,512}', value):
            raise ValueError('Unsupported or missing key. Use the replay collector.')
        return "'" + value + "'"

    def date(second):
        return datetime.fromtimestamp(second, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')

    action = evidence_plan(engine)[trigger]
    index = engine.idx(trigger)
    doc = engine.docs_by_role[index]
    end = event[TIME]
    if (type(domain) is not int or domain < 0 or type(end) is not int or not event.get(ID)
            or tag != source(doc) or not matches(doc, event)):
        raise ValueError('Expected a matching terminal event with domain and stable ID')
    if type(watermark) is not int or watermark < end + (engine.span if engine.absent else 0):
        raise ValueError('Incomplete ingestion watermark')
    start = end - engine.span
    strict = action in ('other_issuer', 'prior_pair')
    upper = end if strict else end + 1
    lookup = 1 if index == 0 else 0
    fields = list(engine.p['keys'].values())
    constraints = [f'domainid = {domain}', f'starttime >= {start*1000}', f'starttime < {upper*1000}']
    for left, right in zip(fields[lookup], fields[index], strict=True):
        constraints.append(engine.f.field(left) + ' = ' + literal(event.get(right)))
    predicate = engine.pred[lookup]
    select = 'COUNT(*) AS evidence_count'
    suffix = ''
    if action == 'request_sources':
        ip = engine.f.field('principal.ip')
        select = ip + ', ' + select
        suffix = '\nGROUP BY ' + ip
    elif action == 'other_issuer':
        subject = engine.f.field('target.user.userid')
        constraints.append(subject + ' <> ' + literal(event.get('target.user.userid')))
    elif action == 'prior_pair':
        first, ui = engine.pred[:2]
        predicate = f'({first} OR {ui})'
        select = (f'MIN(IF {first} THEN starttime ELSE {end*1000}) AS earliest_inactive, '
                  f'MAX(IF {ui} THEN starttime ELSE 0) AS latest_ui')
    constraints.append(predicate)
    if decision:
        # Bind the forwarded record to the original Ariel row, including the keys
        # that determine attribution. Never infer absence from an empty result.
        anchor = [f'starttime = {end*1000}', engine.pred[index],
                  engine.f.field(ID) + ' = ' + literal(event[ID])]
        identity = list(fields[index]) + engine.p.get('partition', {}).get(trigger, [])
        if action == 'other_issuer':
            identity.append('target.user.userid')
        for name in identity:
            anchor.append(engine.f.field(name) + ' = ' + literal(event.get(name)))
        terminal = '(' + ' AND '.join(anchor) + ')'
        period = f"START '{date(start-1)}' STOP '{date(end+2)}'"
        history = '(' + ' AND '.join(constraints[1:]) + ')'
        scope = constraints[0]
        if action == 'request_sources':
            # The subquery can return only the requested domain. Keep the outer
            # group on the request IP, not the host-change source address.
            return (f'SELECT {select}\nFROM events\nWHERE {scope} AND {history}\n'
                    f'  AND domainid IN (SELECT domainid FROM events WHERE {scope} AND {terminal} '
                    f'GROUP BY domainid {period}){suffix}\n{period}')
        metrics = [f'SUM(IF {terminal} THEN 1 ELSE 0) AS terminal_count']
        tests = ['terminal_count = 1']
        if action == 'prior_pair':
            first, ui = engine.pred[:2]
            metrics.extend([
                f'MIN(IF (starttime < {end*1000} AND {first}) THEN starttime ELSE {end*1000}) AS earliest_inactive',
                f'MAX(IF (starttime < {end*1000} AND {ui}) THEN starttime ELSE 0) AS latest_ui'])
            tests.append('earliest_inactive < latest_ui')
        else:
            metrics.append(f'SUM(IF {history} THEN 1 ELSE 0) AS evidence_count')
            tests.append('evidence_count = 0' if engine.absent else 'evidence_count > 0')
        group = 'domainid'
        # An absent IdP record has no login-side IP, so retain the terminal
        # record externally instead of grouping the IdP rows by that IP.
        return ('SELECT ' + group + ',\n  ' + ',\n  '.join(metrics) +
                f'\nFROM events\nWHERE {scope} AND ({terminal} OR {history})' +
                '\nGROUP BY ' + group + '\nHAVING ' + ' AND '.join(tests) + '\n' + period)
    return ('SELECT ' + select + '\nFROM events\nWHERE ' + '\n  AND '.join(constraints) + suffix +
            f"\nSTART '{date(start-1)}' STOP '{date(upper+1)}'")


def terminal_search(engine, role, domain, since, watermark):
    """Discover all eligible closing records even when no CRE alert fired."""
    from datetime import datetime, timezone
    if role not in evidence_plan(engine) or type(domain) is not int or domain < 0:
        raise ValueError('Invalid terminal role or domain')
    if type(since) is not int or type(watermark) is not int:
        raise ValueError('Integer epoch seconds required')
    through = watermark - (engine.span if engine.absent else 0)
    if since < 1 or through < since:
        raise ValueError('No complete interval available')
    def date(second):
        return datetime.fromtimestamp(second, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    return ('SELECT starttime, domainid, "d_source", "d_body"\nFROM events\n'
            f'WHERE domainid = {domain} AND starttime >= {since*1000} AND starttime < {(through+1)*1000}\n'
            f'  AND {engine.pred[engine.idx(role)]}\n'
            f"START '{date(since-1)}' STOP '{date(through+2)}'")


def main():
    import argparse
    import json
    import sys
    from common import catalog, load
    from events import unpack
    parser = argparse.ArgumentParser(description='Render one QRadar evidence search from a terminal JSON envelope.')
    parser.add_argument('family')
    parser.add_argument('role')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--since', type=int, help='Render terminal discovery from this inclusive epoch second')
    mode.add_argument('--decision', action='store_true',
                        help='Require the original terminal record and return only qualifying Ariel groups')
    parser.add_argument('--domain', required=True, type=int)
    parser.add_argument('--watermark', required=True, type=int)
    args = parser.parse_args()
    engine = Native(args.family, load(catalog()[args.family]), 'aql')
    if args.role not in evidence_plan(engine):
        parser.error('No evidence search for this family and role')
    try:
        if args.since is not None:
            print(terminal_search(engine, args.role, args.domain, args.since, args.watermark))
            return
        print(evidence(engine, args.role, *unpack(json.load(sys.stdin)), args.domain, args.watermark, decision=args.decision))
    except (KeyError, TypeError, ValueError, OverflowError, OSError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
