"""Offline Rule Wizard contract and role tests. No connection to a QRadar console."""
import csv
import re
from collections import Counter
from itertools import permutations

import yaml

from common import ROOT, catalog, column, load, source
from cre import BASE, enrich, enrichers
from dialect_checks import check
from events import ID, TIME, normalize, unpack, correlate
from native import Native


def read(file):
    with (ROOT / 'translations' / file).open(encoding='utf8') as f:
        return list(csv.DictReader(f))


def sequence(test, events):
    # Test the documented ordered, unique-ID input contract at minute boundaries.
    keys = test['same_properties']
    def group(event):
        return tuple(event[k] for k in keys)
    for first in events:
        if first['role'] != test['after']:
            continue
        ids = {e.get('metric', e['id']) for e in events if e['role'] == test['match'] and group(first) == group(e)
               and e['id'] != first['id'] and 0 < e['second'] - first['second'] <= test['minutes'] * 60}
        if len(ids) >= test['at_least']:
            return True
    return False


def fixtures(test):
    keys = dict.fromkeys(test['same_properties'], 'key')
    first = dict(keys, role=test['after'], second=100, id='anchor')
    rest = [dict(keys, role=test['match'], second=101+i, id=str(i)) for i in range(test['at_least'])]
    assert sequence(test, [first, *rest])
    assert not sequence(test, [first, *rest[:-1]])
    assert not sequence(test, [first, *rest[:-1], dict(rest[-1], id='anchor')])
    assert not sequence(test, [first, *rest[:-1], dict(rest[-1], second=100)])
    assert not sequence(test, [first, *rest[:-1], dict(rest[-1], second=101+60*test['minutes'])])
    for k in keys:
        assert not sequence(test, [first, *rest[:-1], dict(rest[-1], **{k: 'other'})])


def counter_replay(spec, records):
    """Model a complete ordered window, with counters evaluated independently."""
    from cre import project_value
    hits = set()
    for rule in spec['event_rules']:
        test = rule['test']
        if test['function'] == 'frequency_any':
            mapping = spec['derived_fields'][test['different_property']]
            values = {project_value(event, mapping[role]) for role, event in records}
            if len(values - {None, ''}) >= test['at_least']:
                hits.add(rule['name'])
        elif test['function'] == 'sequence':
            events = [dict.fromkeys(test['same_properties'], 'tenant-key') |
                      dict(role=spec['building_blocks'][r]['name'], second=e[TIME], id=e[ID])
                      for r, e in records]
            if 'different_property' in test:
                for item, (_, event) in zip(events, records):
                    item['metric'] = event.get('metadata.product_event_type')
            if sequence(test, events):
                hits.add(rule['name'])
        elif test['function'] == 'all_on_event':
            hits.add(spec['building_blocks'][records[-1][0]]['name'])
            return set(test['require']) <= hits and hits.isdisjoint(test['exclude'])
    raise AssertionError(spec['family'])


def check_counter(spec, engine):
    roles = list(spec['building_blocks'])
    def record(role, i, **fields):
        return (role, {TIME: i, ID: str(i), **fields})

    if len(roles) == 1:
        positive = [record('e', t) for t in (82800, 86400, 90000)]
        assert counter_replay(spec, positive)
        assert not counter_replay(spec, positive[:2])
        assert not counter_replay(spec, positive + [record('e', 90060)])
        return
    if len(roles) == 3:
        for order in permutations(roles):
            data = [record(role, i) for i, role in enumerate(order)]
            assert counter_replay(spec, data)
            assert not counter_replay(spec, data[:2] + [record(order[0], 3)])
    elif engine.tests:
        p = engine.p
        first, last = roles
        (m1, m2) = p['metrics']
        n, distinct = (p['thresholds'][m][1] for m in (m1, m2))
        other = p['metrics'][m2][0]
        field = p['metrics'][m2][2]
        def sample(size, total):
            return [record(first, i, **{field: str(i % total)}) for i in range(size)] + [
                record(last, n+i, **{field: str(i)}) for i in range(total if other == last else 1)]
        assert counter_replay(spec, sample(n, distinct))
        assert not counter_replay(spec, sample(n-1, distinct))
        assert not counter_replay(spec, sample(n, distinct-1))
        if spec['family'] == 'identity_denials_then_sensitive_operations':
            earlier = record(last, -1, **{field: 'earlier'})
            assert not counter_replay(spec, [earlier] + sample(n, 1))
            repeated = record(last, n+1, **{field: '0'})
            assert not counter_replay(spec, sample(n, 1) + [repeated])
        elif other == first:
            assert not counter_replay(spec, sample(n, distinct)[:-1])
        else:
            assert counter_replay(spec, list(reversed(sample(n, distinct))))
    else:
        field = engine.compares[0][1]
        data = [record(role, i, **{field: str(i)}) for i, role in enumerate(roles)]
        assert counter_replay(spec, data) and counter_replay(spec, data[::-1])
        assert not counter_replay(spec, [data[0], record(roles[1], 1, **{field: '0'})])
        assert not counter_replay(spec, [data[0], record(roles[0], 1, **{field: '1'})])


rows = catalog()
index = read('native.csv')
expected = {e['Family']: e for e in index if e['Target'] == 'aql' and e['Mode'] == 'reducer'}
entries = read('cre.csv')
assert len(entries) == len(expected) == 29 and {e['Family'] for e in entries} == expected.keys()
assert Counter(e['Mode'] for e in entries) == {'sequence': 12, 'counter': 8, 'confirm': 9}
allowed = {r['Projected property'] for r in read('fields.csv')}
names = set()
for entry in entries:
    key = entry['Family']
    spec = yaml.safe_load((ROOT / entry['Recipe']).read_text(encoding='utf8'))
    engine = Native(key, load(rows[key]), 'aql')
    assert entry['Recipe'] == expected[key]['CRE recipe']
    assert spec['family'] == key and spec['scope'] == 'Global' and spec['enabled'] is False
    assert entry['Window'] == spec['window'] == engine.p['window']
    assert spec['collector'] == expected[key]['Fallback collector'] and (ROOT / spec['collector']).is_file()
    assert spec['mode'] == entry['Mode'] and bool(spec['replay_reason']) == (spec['mode'] == 'confirm')
    props = spec['properties']
    blocks = spec['building_blocks']
    derived = spec.get('derived_fields', {})
    for prop, mapping in derived.items():
        assert mapping.keys() == blocks.keys()
        for field in mapping.values():
            assert field.startswith(('=', '@')) or column(field.lstrip('+')) in allowed
    if engine.extra:
        assert spec['evidence_by_role'] == {engine.names[0]: ['d_principal_ip']}
    if spec['mode'] == 'confirm':
        assert spec['ariel_by_terminal_role']
        if engine.extra and not engine.absent:
            assert spec['event_rules'][-1]['response']['value_property'] == 'd_principal_ip'
        if key == 'cookie_subject_conflict':
            writer, reader = spec['event_rules'][3:5]
            assert writer['response']['add_to_reference_map'] in reader['test']['aql_filter']
            assert writer['response']['key_property'] in reader['test']['aql_filter']
    if spec['mode'] == 'counter':
        check_counter(spec, engine)
    assert len(blocks) == engine.n and len(props) == len(engine.groups)
    for i, (role, block) in enumerate(blocks.items()):
        assert list(v[role] for v in props.values()) == engine.p['keys'][engine.names[i]]
        assert block['aql_filter'].startswith(engine.pred[i] + ' AND ')
        assert all(f'"{k}" IS NOT NULL' in block['aql_filter'] for k in [*props, 'd_metadata_id'])
        check('aql', 'SELECT starttime, "d_source", "d_body"\nFROM events\nWHERE ' + block['aql_filter'],
              allowed | set(derived) | {k for k in props if k.startswith('d_cre_')})
    ids = [b['name'] for b in blocks.values()]
    pairs = set()
    prior = set(ids)
    for rule in spec['event_rules']:
        test = rule['test']
        if test['function'] == 'all_on_event':
            assert test['require'] and set(test['require'] + test['exclude']) <= prior
            assert set(test['require']).isdisjoint(test['exclude'])
            continue
        prior.add(rule['name'])
        if test['function'] == 'frequency_any':
            assert test['match_any'] == ids and test['different_property'] in derived
            assert rule['response'] == 'no_response'
        else:
            assert test['match'] in ids
        assert test['function'] in ('frequency_any', 'sequence', 'matches', 'reference_miss')
        if test['function'] in ('frequency_any', 'sequence'):
            keys = ['Domain ID', *props]
            if key == 'hourly_sensitive_transfer' and test['different_property'].endswith('_hour'):
                keys.append('d_cre_hourly_sensitive_transfer_minute')
            assert test['same_properties'] == keys
            assert test['minutes'] * 60 == engine.span and test['at_least'] > 0
            if 'different_property' in test:
                assert test['different_property'] in set(derived) | allowed
        if test['function'] == 'sequence':
            assert test['after'] in prior and test['after'] not in (rule['name'], test['match'])
            if test['after'] not in ids:
                assert key == 'defender_ui_conflict' and test['after'] == spec['event_rules'][0]['name']
            pairs.add((test['after'], test['match']))
            fixtures(test)
    if spec['mode'] == 'sequence':
        assert pairs == ({tuple(ids)} if engine.compares else set(permutations(ids)))
        count = next(iter(engine.p['thresholds'].values()), ['>=', 1])[1]
        assert all(rule['test']['at_least'] == count for rule in spec['event_rules'])
    if engine.absent:
        assert spec['readiness']['grace_minutes'] * 60 == engine.span
        seed, lookup, observe, quiet = spec['event_rules']
        assert observe['response']['add_to_reference_set'] == quiet['test']['reference_set']
        assert observe['response']['property'] == quiet['test']['property'] in derived
        assert quiet['response'] == 'check_feed'
        action = seed['response']
        assert seed['test']['match'] == ids[1] and lookup['test']['match'] == ids[0]
        assert action['add_to_reference_set'] == lookup['test']['reference_set']
        assert action['expire_from'] == 'last_seen' and action['scope'] == 'domain'
        assert action['ttl_minutes'] * 60 == engine.span and '--watermark' in spec['finish']
    for name in ids + [rule['name'] for rule in spec['event_rules']]:
        assert name not in names, name
        names.add(name)

definitions = enrichers(rows, index)
assert definitions
for tag, projections in definitions.items():
    for prop, field, doc in projections:
        assert source(doc) == tag
        if field.startswith(('=', '@', '+')):
            continue
        assert column(field) in allowed
        fake = {'detection': {'s': {'flag': True}, 'condition': 's'}}
        event = {TIME: 1, ID: 'a', 'flag': True, field: 'device', 'other': 'peer'}
        row = normalize(tag, event, {ID})
        assert enrich(row, {tag: [(prop, field, fake)]})[prop] == 'device'
        assert unpack(row)[1] == event
        collision = enrich(normalize(tag, event, {ID}), {tag: [(prop, field, fake), (prop, 'other', fake)]})
        assert prop not in collision and collision['d_cre_ambiguous'] == 'true'
family = 'ai_synthetic_identity_rapid_sensitive_access'
alias = 'd_cre_' + family + '_0'
def project(event):
    return enrich(normalize('udm.normalized', event, set(event)), definitions)


created = project({TIME: 100, ID: '1', 'metadata.event_type': 'USER_CREATION', 'target.user.userid': 'alice'})
access = {TIME: 101, ID: '2', 'metadata.product_event_type': 'GetSecretValue',
          'security_result.action': 'ALLOW', 'principal.user.userid': 'alice'}
used = project(access)
assert created[alias] == used[alias] == 'alice'
assert alias not in project({**access, 'security_result.action': 'BLOCK'})
assert project({**access, 'principal.user.userid': 'bob'})[alias] != created[alias]
assert list(correlate(family, load(rows[family]), [unpack(created), unpack(used)]))
# Exercise the real input predicates as well as the worksheet-level controls.
iot = 'd_cre_ai_iot_fleet_command_burst_synthetic_egress_'
cmd = {ID: 'other', TIME: 2, 'principal.ip': '192.0.2.9', 'ref.ai_iot_device_ips': True,
       'metadata.description': 'MQTT command'}
flow = {ID: 'net', TIME: 3, 'principal.ip': '192.0.2.9', 'target.ip': '198.51.100.1',
        'metadata.event_type': 'NETWORK_CONNECTION', 'network.direction': 'OUTBOUND', 'target.port': 443}
assert project(cmd)[iot + 'commands'] == 'value:other'
assert project(cmd)[iot + 'destinations'] == 'other'
assert project(flow)[iot + 'commands'] == 'other'
assert project(flow)[iot + 'destinations'] == 'value:198.51.100.1'
mixed = project({**cmd, **flow})
assert mixed['d_cre_ambiguous'] == 'true' and iot + 'commands' not in mixed
assert iot + 'destinations' not in project({**flow, 'target.port': 53})
from cre import project_value
assert project_value({TIME: 86399}, '@hour') == '23'
assert project_value({TIME: 86399}, '@minute') == '59'
assert project_value({TIME: 86400}, '@hour') == '0'
def check_evidence():
    from cre import evidence, project_value
    assert project_value({'target.application': 'a:b', 'network.session_id': 'c'}, '@session') != (
        project_value({'target.application': 'a', 'network.session_id': 'b:c'}, '@session'))
    end = 1700000000
    actions = Counter()
    for item in entries:
        if item['Mode'] != 'confirm':
            continue
        name = item['Family']
        engine = Native(name, load(rows[name]), 'aql')
        spec = yaml.safe_load((ROOT / item['Recipe']).read_text(encoding='utf8'))
        for role, action in spec['ariel_by_terminal_role'].items():
            actions[action] += 1
            i = engine.idx(role)
            tag = source(engine.docs_by_role[i])
            record = {TIME: end, ID: '1', 'principal.ip': '192.0.2.1',
                      'principal.user.userid': 'alice', 'target.user.userid': 'alice',
                      'metadata.event_type': 'USER_LOGIN', 'security_result.action': 'ALLOW',
                      'target.hostname': 'server', 'principal.hostname': 'server'}
            if engine.absent:
                vendor, product = {'ns': ('Citrix', 'NetScaler')}.get(role, ('Palo Alto Networks', 'GlobalProtect'))
                if name.startswith('sonicwall'):
                    vendor, product = 'SonicWall', 'SonicOS'
                record.update({'metadata.vendor_name': vendor, 'metadata.product_name': product})
            elif engine.extra:
                if i == 0:
                    record.update({'metadata.event_type': 'NETWORK_HTTP', 'target.url': {
                        'adcs': '/certsrv/certnew.cer', 'servicenow': '/api/now/', 'web': '/admin/'
                    }[name.split('_')[0]], 'network.http.response_code': 200})
                else:
                    record.update({'metadata.product_event_type': '4887', 'metadata.product_name': 'ServiceNow',
                                   'metadata.event_type': 'SETTING_MODIFICATION'})
            elif action == 'other_issuer':
                record.update({'ref.cookie_validators': True, 'ref.accepted_signed_cookie_events': True,
                               'ref.privileged_cookie_subjects': True, 'network.session_id': 'cookie',
                               'target.application': 'portal'})
            else:
                record.update({'ref.defender_runtime_probes': True, 'ref.defender_inactive_readings': True})
            cutoff = end + (engine.span if engine.absent else 0)
            query = evidence(engine, role, tag, record, 7, cutoff)
            upper = end if action in ('other_issuer', 'prior_pair') else end + 1
            assert 'WHERE domainid = 7' in query and 'START ' in query and 'STOP ' in query
            assert f'starttime >= {(end-engine.span)*1000}' in query
            assert f'starttime < {upper*1000}' in query
            assert engine.pred[1 if i == 0 else 0] in query
            if action == 'request_sources':
                assert 'GROUP BY "d_principal_ip"' in query
            if action == 'other_issuer':
                assert """<> 'alice'""" in query
            if action == 'prior_pair':
                assert engine.pred[1] in query and 'latest_ui' in query
            group = engine.p['keys'][role][0]
            for bad, stamp in [(record, cutoff-1), ({**record, group: "bad'key"}, cutoff)]:
                try:
                    evidence(engine, role, tag, bad, 7, stamp)
                except ValueError:
                    continue
                raise AssertionError(name)
    assert actions == {'prior_change': 3, 'request_sources': 3, 'other_issuer': 1,
                       'prior_pair': 1, 'missing_idp': 4}


check_evidence()
print('QRadar CRE:', len(entries), 'recipes and', len(names), 'unique building blocks and event rules checked')
