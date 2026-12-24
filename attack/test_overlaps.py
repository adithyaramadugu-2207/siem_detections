"""Offline consolidation checks. Run from the repository root with PyYAML."""
import csv
import json
import re
from pathlib import Path

import yaml

from overlap_windows import metrics

root = Path(__file__).resolve().parents[1]


def load_csv(file):
    with (root / 'attack' / file).open(encoding='utf8') as stream:
        return list(csv.DictReader(stream))


families = {r['Family']: r for r in load_csv('families.csv')}
rules = {}
fingerprints = {}
for name, row in families.items():
    sigma = root / 'sigma-rules' / row['Category'] / (name + '.yml')
    docs = list(yaml.safe_load_all(sigma.read_text(encoding='utf8')))
    rules[name] = docs
    # Compare full selections, including source type and aggregation semantics.
    signature = json.dumps([{field: d.get(field) for field in ('logsource', 'detection', 'correlation')}
                            for d in docs], sort_keys=True, default=str)
    assert signature not in fingerprints, (name, fingerprints.get(signature))
    fingerprints[signature] = name
    for field in ('YARA-L', 'CQL', 'S1QL'):
        if not row[field]:
            continue
        body = (root / row[field]).read_text(encoding='utf8').split('\n\n', 1)[1]
        if field == 'YARA-L':
            body = body.split('  events:')[1]
            variables = {}

            def substitute(match):
                return match[1] + str(variables.setdefault(match[2], len(variables)))

            body = re.sub(r'([$#])(\w+)', substitute, body)
        signature = field, tuple(line.strip() for line in body.splitlines() if line.strip())
        assert signature not in fingerprints, (name, fingerprints.get(signature))
        fingerprints[signature] = name

thresholds = {
    'dns_nxdomain_burst_dga_indicator': ('event_count', 25, '15m', '#dns >= 25', '$nxdomain_count >= 40 and $distinct_failed_domains >= 30'),
    'dns_tunneling_long_subdomain_burst': ('event_count', 25, '15m', '#dns >= 25', '$query_count >= 60 and $distinct_queries >= 30'),
    'idp_multi_country_login': ('value_count', 2, '30m', '$country_count >= 2', '$located_countries >= 2 and $distinct_ips >= 3'),
    'proxy_high_volume_http_post_exfil': ('value_sum', 104857600, '15m', '$bytes >= 104857600', '$post_count >= 100 and $bytes > 104857600'),
}
mapping = load_csv('consolidated.csv')
assert set(thresholds) == {r['Active family'] for r in mapping}
for row in mapping:
    key = row['Active family']
    assert row['Retired family'] not in families
    assert row['Active Sigma UUID'] == rules[key][-1]['id']
    typ, minimum, period, base, extra = thresholds[key]
    spec = rules[key][-1]['correlation']
    assert (spec['type'], spec['condition']['gte'], spec['timespan']) == (typ, minimum, period)
    text = (root / families[key]['YARA-L']).read_text(encoding='utf8')
    assert base in text.split('  condition:')[1] and extra in text.split('  outcome:')[1]
    assert 'over ' + period in text

# Check the real base and context conditions with synthetic boundary values.
for key, (_, minimum, _, base, extra) in thresholds.items():
    operator, recorded = base.split()[-2:]
    assert operator == '>=' and int(recorded) == minimum
    assert rules[key][-1]['correlation']['condition']['gte'] == minimum
assert rules['dns_tunneling_long_subdomain_burst'][0]['detection']['selection']['network.dns.questions.name|re'] == '^.{66}'
assert rules['idp_multi_country_login'][-1]['correlation']['condition']['field'] == 'principal.location.country_or_region'
assert rules['proxy_high_volume_http_post_exfil'][-1]['correlation']['condition']['field'] == 'network.sent_bytes'
for decision in ('allowed', 'blocked'):
    rule = rules['ai_llm_sensitive_upload_' + decision][0]
    assert rule['detection']['selection']['security_result.action'] == decision[:-2].upper()
for parent, process in [('word', 'winword'), ('sql', 'sqlservr')]:
    selection = rules[parent + '_encoded_ps'][0]['detection']['selection']
    assert process in selection['principal.process.file.full_path|re|i']


def flow(t, n, peer='dest', received=0):
    return {'event_time': t, 'metadata.event_type': 'NETWORK_CONNECTION',
            'network.direction': 'OUTBOUND', 'network.sent_bytes': n,
            'network.received_bytes': received, 'principal.ip': 'src', 'target.ip': peer}


def login(t, n, token='a'):
    return {'event_time': t, 'metadata.event_type': 'NETWORK_HTTP', 'metadata.id': str(n),
            'principal.user.userid': 'user', 'network.session_id': token, 'principal.asset_id': str(n),
            'principal.ip': str(n), 'metadata.product_name': 'app', 'target.hostname': 'host',
            'ref.cookie_session_sources': True, 'security_result.action': 'ALLOW'}


logins = [login(0, 1), login(1, 1), login(2, 2, 'other'), login(299, 3), login(301, 4), login(601, 5)]
assert [r['devices'] for r in metrics(logins)] == [1, 1, 1, 2, 2, 1]
api = {**login(0, 1), 'target.application': 'api', 'ref.protected_api_audiences': True,
       'ref.api_authorization_sources': True, 'ref.accepted_delegated_token_events': True}
assert {r['stream'] for r in metrics([api])} == {'cookie_http', 'delegated_api'}
assert not list(metrics([{**api, 'security_result.action': 'BLOCK'}]))
events = [flow(0, 1), flow(1, 20, 'other'), flow(3599, 7, received=None), flow(3600, 3)]
out = list(metrics(events))
assert [r['sent'] for r in out if r['stream'] == 'outbound'] == [1, 20, 8, 10]
assert [r['sent'] for r in out if r['stream'] == 'bidirectional'] == [1, 20, 3]
assert out[-2]['average_sent'] == 5
print(len(families), 'families checked for duplicate logic, migrations and window boundaries')
