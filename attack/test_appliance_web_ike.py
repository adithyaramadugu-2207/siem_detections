"""Regression checks for the five families introduced by 02a05e4."""
import csv
import re
from pathlib import Path

import yaml

root = Path(__file__).resolve().parents[1]
with (root / 'attack/families.csv').open(encoding='utf8') as stream:
    families = {r['Family']: r for r in csv.DictReader(stream)}


def load(prefix, endpoint=False):
    row, = [v for k, v in families.items() if k.startswith(prefix)]
    assert row['Visibility'] == 'Partial'
    assert row['Enterprise IDs'] == ('T1059' if endpoint else 'T1190')
    assert bool(row['CQL']) == bool(row['S1QL']) == endpoint
    docs = list(yaml.safe_load_all((root / row['Sigma']).read_text(encoding='utf8')))
    if len(docs) > 1:
        corr = docs[-1]['correlation']
        assert corr['type'] == 'temporal_ordered'
        assert corr['rules'] == [d['name'] for d in docs[:-1]]
        native = (root / row['YARA-L']).read_text(encoding='utf8')
        assert '.metadata.event_timestamp.seconds < $' in native
    return docs


for prefix, good, bad, ports in [
    ('cisco_sdwan_vmanage_exploit', '/dataservice/a%2520', '/dataservice/status', [53, 123, 12346, 23456]),
    ('ivanti_sentry_cmd', '/api/test?q=%7C', '/api/test?q=status', [53, 123, 443]),
]:
    audit, flow, alert = load(prefix)
    corr = alert['correlation']
    assert corr['timespan'] == '20m' and corr['group-by'] == ['device']
    assert corr['aliases']['device'] == {audit['name']: 'target.ip', flow['name']: 'principal.ip'}
    assert flow['detection']['routine']['target.port'] == ports
    assert flow['detection']['condition'] == 'outbound and not routine'
    d = audit['detection']
    pattern = d.get('api', d.get('selection'))['target.url|re']
    assert re.search(pattern, good) and not re.search(pattern, bad)

web = load('atlassian_dc_external')[0]['detection']['selection']
assert web['network.http.response_code'] == 200
pattern = web['target.url|re']
assert re.search(pattern, '/site/WEB-INF/web.xml')
assert not re.search(pattern, '/search?q=/web.xml')
assert not re.search(pattern, '/docs/web.xml.html')

request, api, alert = load('grafana_xss_open')
corr = alert['correlation']
assert corr['group-by'] == ['target.hostname', 'principal.ip'] and corr['timespan'] == '15m'
d = api['detection']
assert d['ok']['network.http.response_code'] == [200, 201]
assert d['create']['network.http.method'] == 'POST'
assert re.search(d['read']['target.url|re'], '/api/dashboards/uid/example')
assert not re.search(d['read']['target.url|re'], '/api/dashboards/home')

process = load('windows_ike_svchost', True)[0]['detection']['selection']
assert process['principal.process.command_line|contains'] == 'IKEEXT'
for field, image in [('principal', 'svchost.exe'), ('target', 'cmd.exe')]:
    pattern = process[field + '.process.file.full_path|re']
    assert re.search(pattern, 'C:/Windows/System32/' + image)
    assert not re.search(pattern, 'other' + image)
print('Appliance, web and IKEEXT checks passed')
