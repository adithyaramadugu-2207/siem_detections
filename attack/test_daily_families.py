"""Offline regression fixtures for the five daily families added in f33e773."""
from pathlib import Path
import csv
import re
import yaml

root = Path(__file__).resolve().parents[1]
with (root / 'attack/families.csv').open(encoding='utf8') as handle:
    families = {row['Family']: row for row in csv.DictReader(handle)}


def documents(prefix, paired):
    key, = [k for k in families if k.startswith(prefix)]
    row = families[key]
    assert row['Visibility'] == 'Partial'
    assert bool(row['CQL']) == bool(row['S1QL']) == paired
    content = (root / row['Sigma']).read_text(encoding='utf8')
    assert 'keywords|contains' not in content
    return list(yaml.safe_load_all(content))


login, change, alert = documents('exchange_hybrid_shared', False)
corr = alert['correlation']
assert corr == dict(type='temporal', rules=[login['name'], change['name']],
                    timespan='30m', **{'group-by': ['principal.user.userid']})
assert login['logsource'] == change['logsource'] == {'product': 'exchange_hybrid_udm'}
op = change['detection']['selection']['metadata.product_event_type|re']
assert re.search(op, 'Add member to role') and not re.search(op, 'Remove member from role')
web = documents('wordpress_get_page_template', False)[0]['detection']['selection']
assert web['network.http.response_code'] == [200, 302]
url = web['target.url|re']
for token in ('..', '%2e%2E', '%252e%252e'):
    assert re.search(url, '?pagename=' + token + '/page.php')
for benign in ('?pagename=page.php', '?pagename=test&other=../page.php', '?otherpagename=../page.php'):
    assert not re.search(url, benign)

parent = 'principal.process.file.full_path|re'
child = 'target.process.file.full_path|re'
for prefix, image, command in [('chromium_v8_oob', 'chrome.exe', 'cmd.exe'),
                                ('quantum_catdv', 'catdv.exe', 'powershell.exe'),
                                ('zimbra_child_command_markers_or_jsp_creation', 'snmptrapd', 'bash')]:
    d = documents(prefix, True)[0]['detection']
    pat = d.get('native', d.get('parent'))[parent]
    assert re.search(pat, '/bin/' + image) and not re.search(pat, 'other' + image)
    rx = d['selection'][child]
    assert re.search(rx, 'C:\\bin\\' + command) and not re.search(rx, 'other' + command)
    if 'native' in d:
        assert d['condition'] == '(native or java) and selection'
        assert d['java']['principal.process.command_line|contains'] == 'catdv'
    if 'jsp' in d:
        assert d['condition'] == 'parent and (selection or jsp)'
        jsp = d['jsp']['target.file.full_path|re']
        assert re.search(jsp, '/opt/zimbra/site/a.jsp') and not re.search(jsp, '/tmp/a.jsp')
print('Five daily family fixtures passed')
