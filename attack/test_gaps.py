"""Offline checks for the 545-ID baseline. Never execute event fragments."""
import csv
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def rows(name, key):
    with (root / name).open(encoding='utf8') as f:
        records = list(csv.DictReader(f))
    index = {r[key]: r for r in records}
    assert len(records) == len(index)
    return index


review = rows('attack/gap-review.csv', 'ID')
matrix = rows('kill-chain/coverage.csv', 'ATT&CK 20.1 ID')
families = rows('attack/families.csv', 'Family')
assert len(review) == 545 and len(matrix) == 706
assert all(r['Decision or next evidence'] for r in review.values())
# Independent, inert samples for each separate regex condition.
examples = {
    'bits_shell_notify': ['/setnotifycmdline', 'powershell.exe'],
    'odbc_temp_library': ['REGSVR', '\\Temp\\', 'sample.dll'],
    'mavinject_library': ['/INJECTRUNNING', 'sample.dll'],
    'ifeo_debugger': [' add ', '\\Image File Execution Options\\', '/v Debugger', ' /d '],
    'appinit_library': [' add ', r'\Windows NT\CurrentVersion\Windows', '/v AppInit_DLLs', ' /d ', '.dll'],
    'disable_powershell_log': [' sl ', 'Microsoft-Windows-PowerShell/Operational', '/e:false'],
    'winlogon_password_query': [' query ', r'\Winlogon', '/v DefaultPassword'],
    'temp_root_certificate': ['-addstore', ' root ', '\\Temp\\', '.cer'],
    'rdp_console_redirect': ['/dest:console', ' 22 '],
    'truncate_auth_log': [' -s 0 ', '/var/log/auth.log'],
    'shell_null_history': ['HISTFILE=/dev/null', ' bash ', ' -i '],
    'mac_quarantine_removal': [' -d ', 'com.apple.quarantine', '/Downloads/', '.app'],
    'bashrc_fetch_append': [' -c ', 'curl ', 'https://', '>>', '.bashrc'],
    'history_password_search': ['password', '.bash_history'],
}
central = {
    'ssm_session': ['StartSession', '%protected_ssm_instances', 'not $e.principal.user.userid in %authorized_ssm_operators'],
    'organization_move': ['MoveAccount', 'not $e.principal.user.userid in %organization_movers'],
    'instance_token_downgrade': ['ModifyInstanceMetadataOptions', 'HttpTokens=optional'],
    'kubernetes_cronjob': ['"create"', 'kube-system', 'not $e.target.url', 'dryRun=', '%system_workload_deployers'],
    'cluster_inventory': ['"list"', '$cluster, $actor over 5m', 'count_distinct($e.target.url)', '$resources = 3'],
    'domain_account_burst': ['"4720"', '%domain_controllers', '$creator over 5m', 'count_distinct($e.target.user.userid)', '$accounts >= 3'],
    'inbound_mail_flood': ['"INBOUND"', '$recipient over 5m', 'count_distinct($e.network.email.mail_id)',
                           'count_distinct($e.network.email.from)', '$messages >= 150 and $senders >= 50'],
}
selected = {r['Family']: k for k, r in review.items() if r['Priority'] == 'Selected'}
assert set(selected) == {'gap_'+n for n in examples.keys() | central.keys()}
for name, key in selected.items():
    entry = families[name]
    assert entry['Enterprise IDs'] == (key+', T1055.001' if name == 'gap_mavinject_library' else key)
    assert name in matrix[key][entry['Visibility']+' families'].split(', ')
    y = (root / entry['YARA-L']).read_text(encoding='utf8')
    short = name.removeprefix('gap_')
    if short in central:
        assert not entry['CQL'] and not entry['S1QL']
        assert all(term in y for term in central[short]), name
        if short != 'domain_account_burst':
            assert '$e.security_result.action = "ALLOW"' in y
        continue
    c = (root / entry['CQL']).read_text(encoding='utf8')
    s = (root / entry['S1QL']).read_text(encoding='utf8')
    patterns = re.findall(r'command_line = /(.+)/ nocase', y)
    assert patterns == re.findall(r'CommandLine=/(.+)/i', c)
    assert len(patterns) == len(examples[short])
    for pat, sample in zip(patterns, examples[short]):
        assert re.search(pat, sample, re.I) and not re.search(pat, 'neutral', re.I), (name, pat)
    image = re.search(r'TgtProcName = "([^"]+)"', s)[1]
    for pat in (re.search(r'full_path = /(.+)/ nocase', y)[1], re.search(r'ImageFileName=/(.+)/i', c)[1]):
        assert re.search(pat, image) and not re.search(pat, 'other'+image)
    fragments = ''.join(examples[short]).lower()
    literals = re.findall(r'ContainsCIS "([^"]+)"', s)
    assert literals and all(term.lower() in fragments for term in literals), name
print('545 review rows, 14 endpoint translations and seven central selections checked')
