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
    grade = 'Direct' if key in ('T1021.006', 'T1003.004') else 'Partial'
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
lsa = rule('T1003.004', True)
key = r'HKLM\SECURITY\Policy\Secrets'
assert matches(lsa, r'C:\Windows\System32\reg.exe', f'reg query "{key}" /s')
assert matches(lsa, 'reg.exe', 'reg query '+key+r'\example\OldVal')
assert not matches(lsa, 'reg.exe', 'reg query '+key)
assert not matches(lsa, 'reg.exe', 'reg query '+key+'Backup /s')
assert not matches(lsa, 'reg.exe', 'reg add '+key+' /s')

iis = rule('T1210')
assert matches(iis, 'w3wp.exe', 'cmd.exe')
assert not matches(iis, 'explorer.exe', 'cmd.exe')
assert not matches(iis, 'w3wp.exe', 'appcmd.exe')
assert '$probe.target.hostname = $server' in iis and '$shell.principal.hostname = $server' in iis
assert '$server over 5m after $probe' in iis and '$probe and $shell' in iis
assert '$probe.security_result.action = "ALLOW"' in iis
assert iis.count('in %managed_internal_hosts') == 2 and 'in %iis_exploit_signatures' in iis

voice = rule('T1566.004')
assert matches(voice, r'C:\Windows\System32\QuickAssist.exe')
assert not matches(voice, 'fakeQuickAssist.exe')
assert '$call.target.user.userid = $recipient' in voice and '$assist.principal.user.userid = $recipient' in voice
assert '$recipient over 15m after $call' in voice and '$call and $assist' in voice
assert 'in %answered_external_voice_events' in voice and 'in %voice_impersonation_verdicts' in voice
print('Eight priority techniques passed offline checks')
