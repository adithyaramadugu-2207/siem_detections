"""Offline selection and coverage checks. Does not execute vendor query engines."""
import csv
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
with (root / 'kill-chain/coverage.csv').open(encoding='utf8') as f:
    matrix = {row['ATT&CK 20.1 ID']: row for row in csv.DictReader(f)}
layer = json.loads((root / 'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {t['techniqueID']: t for t in layer['techniques']}


def rule(key, paired=False):
    row = matrix[key]
    grade = 'Direct' if key == 'T1021.006' else 'Partial'
    assert row['Repository coverage'] == grade
    assert row['CQL'] == row['S1QL'] == str(int(paired))
    name = row[grade+' families']
    assert name in entries[key]['comment'] and row['Review'] in entries[key]['comment']
    path, = (root / 'google-secops-yaral').glob('*/'+name+'.yaral')
    return path.read_text(encoding='utf8')


def matches(body, *fields):
    patterns = re.findall(r' = /(.+)/ nocase', body)
    assert len(patterns) == len(fields)
    return all(re.search(pattern, value, re.I) for pattern, value in zip(patterns, fields))


thread = rule('T1055', True)
assert 'metadata.product_event_type = "8"' in thread
assert matches(thread, r'C:\Apps\Excel.EXE', r'C:\Windows\explorer.exe')
assert not matches(thread, 'explorer.exe', 'excel.exe')
assert not matches(thread, 'fakeexcel.exe', 'lsass.exe')
winrm = rule('T1021.006', True)
args = 'pwsh -EncodedCommand ' + 'A'*20
assert matches(winrm, 'wsmprovhost.exe', 'pwsh.exe', args)
assert not matches(winrm, 'explorer.exe', 'pwsh.exe', args)
assert not matches(winrm, 'wsmprovhost.exe', 'pwsh.exe', args[:-1])
mdi = rule('T1558.001')
assert matches(mdi, 'Suspected Golden Ticket usage (nonexistent account)')
assert not matches(mdi, 'Suspected Golden Ticket usage (encryption downgrade)')
cookie = rule('T1550.004')
assert '$provider, $actor, $app, $session over 5m' in cookie
assert '$requests >= 2 and $devices >= 2 and $addresses >= 2' in cookie
for field in ('principal.asset_id', 'principal.ip'):
    assert 'count_distinct($e.'+field+')' in cookie
flow = rule('T1041')
for source in ('$c2', '$upload'):
    for binding in ('network.session_id = $flow', 'principal.ip = $client',
                    'target.ip = $server', 'target.port = $port'):
        assert source+'.'+binding in flow
assert '$flow, $client, $server, $port over 15m' in flow and '$c2 and $upload' in flow
assert '$upload.network.sent_bytes >= 10485760' in flow
assert '$upload.security_result.action = "ALLOW"' in flow
print('Five priority techniques passed offline checks')
