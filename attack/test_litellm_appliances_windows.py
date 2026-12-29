"""Offline fixtures for the five families introduced in ccee33e."""
import csv
import re
import uuid
from pathlib import Path

import yaml

root = Path(__file__).resolve().parents[1]
with (root / 'attack/families.csv').open(encoding='utf8') as source:
    catalog = list(csv.DictReader(source))


def family(prefix, technique, endpoint=False):
    row, = [r for r in catalog if r['Family'].startswith(prefix)]
    assert row['Visibility'] == 'Partial' and row['Enterprise IDs'] == technique
    assert bool(row['CQL']) == bool(row['S1QL']) == endpoint
    docs = list(yaml.safe_load_all((root / row['Sigma']).read_text(encoding='utf8')))
    assert uuid.UUID(docs[-1]['id']).version == 5
    native = (root / row['YARA-L']).read_text(encoding='utf8')
    for doc in docs:
        for part in doc.get('detection', {}).values():
            if isinstance(part, dict):
                for key, value in part.items():
                    if key.endswith('|re'):
                        re.compile(value)
                        if value == '.+':
                            assert 'target.ip != ""' in native
                            continue
                        assert value.removeprefix('(?i)').replace('/', r'\/') in native
    if endpoint:
        return (docs[0]['detection'], (root / row['CQL']).read_text(encoding='utf8'),
                (root / row['S1QL']).read_text(encoding='utf8'))
    if len(docs) == 1:
        return docs[0]['detection']
    first, second, alert = docs
    corr = alert['correlation']
    assert corr['type'] == 'temporal_ordered' and corr['timespan'] == '20m'
    assert corr['rules'] == [first['name'], second['name']]
    assert corr['group-by'] == ['device']
    field = 'hostname' if prefix.startswith('forti') else 'ip'
    assert corr['aliases']['device'] == {
        first['name']: 'target.' + field, second['name']: 'principal.' + field}
    assert f'.target.{field} = $device' in native
    assert f'.principal.{field} = $device' in native
    assert '.metadata.event_timestamp.seconds < $' in native
    assert '$device over 20m' in native
    return first['detection'], second['detection']


lite = family('litellm_proxy_preauth', 'T1190')
assert lite['condition'] == 'scope and (query or verdict)'
product = lite['scope']['metadata.product_name|re']
path = lite['scope']['target.url|re']
sql = lite['query']['target.url|re']
assert re.search(product, 'LiteLLM Proxy') and not re.search(product, 'Other Proxy')
assert re.search(path, '/key/list') and not re.search(path, '/search?q=/key/list')
assert re.search(sql, 'UNION%20SELECT') and not re.search(sql, '/user/list?team=union')

request, follow = family('fortimail_path_traversal', 'T1190')
pat = request['selection']['target.url|re']
for marker in ('../', '%2E%2e%2f', '%00'):
    assert re.search(pat, marker)
assert not re.search(pat, 'report..pdf')
assert follow['condition'] == 'change or (flow and not mail)'
assert follow['mail']['target.port'] == [25, 465, 587]

audit, flow = family('juniper_session_smart', 'T1190')
assert audit['condition'] == 'scope and (verdict or request)'
verdict = audit['verdict']['metadata.description|re']
assert re.search(verdict, 'Command injection') and not re.search(verdict, 'unauthorized login')
assert not re.search(audit['request']['target.url|re'], '/api/status?health=ok')
assert flow['routine']['target.port'] == [53, 123, 443]
assert flow['condition'] == 'outbound and not routine'

proc, cql, s1 = family('mshtml_office_explorer', 'T1059', True)
child = proc['selection']['target.process.file.full_path|re']
assert re.search(child, r'C:\Windows\mshta.exe') and not re.search(child, 'othermshta.exe')
args = proc['selection']['target.process.command_line|re']
for token in ('vbscript:', 'javascript:', '.hta', ' -enc ', ' -encodedcommand '):
    assert re.search(args, token) and token in s1
assert 'vbscript:' in cql and not re.search(args, 'write -Encoding utf8')

net, cql, s1 = family('windows_shell_explorer_external', 'T1187', True)
assert net['condition'] == 'selection and not local_ip'
assert 'ContextProcessId' in cql and 'TargetProcessId' in cql
pattern = net['local_ip']['target.ip|re']
assert pattern in cql
prefixes = tuple(re.findall(r'DstIP StartsWith "([^"]+)"', s1))
for ip in ['10.1.2.3', '127.0.0.1', '192.168.0.1', '169.254.1.1'] + [
        f'172.{i}.0.1' for i in range(16, 32)]:
    assert re.search(pattern, ip) and ip.startswith(prefixes)
for ip in ['172.15.0.1', '172.32.0.1', '192.0.2.1']:
    assert not re.search(pattern, ip) and not ip.startswith(prefixes)
print('Five new family regression fixtures passed')
