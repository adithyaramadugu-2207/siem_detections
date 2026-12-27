"""Offline checks for the P1 baseline. Never execute event fragments."""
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


baseline = rows('attack/gap-review.csv', 'ID')
review = rows('attack/p1-review.csv', 'ID')
followup = rows('attack/p1-followup.csv', 'ID')
matrix = rows('kill-chain/coverage.csv', 'ATT&CK 20.1 ID')
families = rows('attack/families.csv', 'Family')
assert len(review) == 137 and review.keys() == {k for k,v in baseline.items() if v['Priority']=='P1'}
for k,r in review.items():
    assert r['Decision'] and r['Technique'] == matrix[k]['Name']
    if r['Disposition'] == 'Deferred':
        assert not r['Family']
        if matrix[k]['Repository coverage'] == 'None':
            assert followup[k]['Decision'] in matrix[k]['Review']
    else:
        assert r['Disposition'] == families[r['Family']]['Visibility']

# Inert fragments, one per separate command filter.
examples = {
    'user_logon_script': [r'\Environment', '/v UserInitMprLogonScript'],
    'office_test_library': [r'\Microsoft\Office test\Special\Perf', '.dll'],
    'reg_terminal_services_dll_write_request': [r'\Services\TermService\Parameters', '/v ServiceDll', '.dll'],
    'reg_appcertdlls_add_request': [r'\Control\Session Manager\AppCertDlls', '.dll'],
    'reg_time_provider_dll_write_request': [r'\Services\W32Time\TimeProviders', '/v DllName', '.dll'],
    'winlogon_userinit': [r'\Windows NT\CurrentVersion\Winlogon', '/v Userinit', r'\Users\Public'],
    'reg_lsa_security_packages_write_request': [r'\Control\Lsa', '/v ', 'Security Packages', 'REG_MULTI_SZ'],
    'reg_lsa_notification_packages_write_request': [r'\Control\Lsa', '/v ', 'Notification Packages', 'REG_MULTI_SZ'],
}
for parts in examples.values():
    parts[:0] = [' add ', ' /d ']
examples.update({
    'macos_defaults_loginhook_write_request': [' write ', 'com.apple.loginwindow', ' LoginHook '],
    'timer_from_temp': [' enable ', '/tmp/', '.timer'],
    'python_site_hook': [' /tmp/', '/site-packages/sitecustomize.py'],
    'kerberos_cache_copy': [' /tmp/krb5cc_', ' /dev/shm/'],
    'ssh_private_key_stage': ['/.ssh/id_rsa ', ' /tmp/'],
})
central = {
    'sid_history_added': ['"4765"', '%domain_controllers', 'not $e.principal.user.userid in %sid_migration_operators'],
    'decoy_domain_logon': ['"4624"', '%domain_decoy_accounts'],
    'protected_device_registration': ['"Register device"', '%protected_device_owners', '$owner, $device over', 'action = "ALLOW"'],
    'traffic_mirror_session': ['CreateTrafficMirrorSession', '%network_mirror_operators', 'action = "ALLOW"'],
    'external_backup_copy': ['state=COMPLETED', '%verified_external_aws_accounts', 'not $e.target.resource.name in %managed_aws_accounts', 'not $e.target.resource.name in %approved_backup_partners'],
    'sensitive_paste_delivery': ['%external_paste_hosts', '%completed_upload_events', '%sensitive_transfer_policies', 'sent_bytes > 0', 'action = "ALLOW"'],
    'agent_sensitive_delivery': ['$actor, $run over 10m after $prompt', '$prompt and $transfer', '%agent_sensitive_external_policies', 'sent_bytes > 0'],
}
for kind, protocol in [('hash','NTLM'),('ticket','Kerberos')]:
    central[kind+'_reuse_logon'] = ['%confirmed_'+kind+'_reuse', 'AuthenticationPackage='+protocol,
                                  '$account, $source, $host over 10m', '$finding and $login']
selected = {r['Family']: k for k, r in review.items() if r['Family']}
assert set(selected) == (examples.keys() | central.keys())
for name, key in selected.items():
    entry = families[name]
    assert entry['Enterprise IDs'] == key
    assert name in matrix[key][entry['Visibility']+' families'].split(', ')
    y = (root / entry['YARA-L']).read_text(encoding='utf8')
    if name in central:
        assert not entry['CQL'] and not entry['S1QL']
        assert all(term in y for term in central[name]), name
        if name.endswith('_reuse_logon'):
            for binding in ('principal.ip = $source','target.user.userid = $account','target.hostname = $host'):
                assert y.count(binding) == 2
        if name == 'agent_sensitive_delivery':
            for term in ('network.session_id = $run','principal.user.userid = $actor','action = "ALLOW"'):
                assert y.count(term) == 2
        continue
    c = (root / entry['CQL']).read_text(encoding='utf8')
    s = (root / entry['S1QL']).read_text(encoding='utf8')
    patterns = re.findall(r'command_line = /(.+)/ nocase', y)
    assert patterns == re.findall(r'CommandLine=/(.+)/i', c)
    assert len(patterns) == len(examples[name])
    for pat, sample in zip(patterns, examples[name]):
        assert re.search(pat, sample, re.I) and not re.search(pat, 'neutral', re.I), (name, pat)
    image = re.search(r'TgtProcName = "([^"]+)"', s)[1]
    for pat in (re.search(r'full_path = /(.+)/ nocase', y)[1], re.search(r'ImageFileName=/(.+)/i', c)[1]):
        assert re.search(pat, image) and not re.search(pat, 'other'+image)
    fragments = ''.join(examples[name]).lower()
    literals = re.findall(r'AND TgtProcCmdLine ContainsCIS "([^"]+)"', s)
    assert literals and all(term.lower() in fragments for term in literals), name
    if name == 'ssh_private_key_stage':
        assert not re.search(patterns[0], '/.ssh/id_rsa.pub ')
        assert 'NOT (TgtProcCmdLine ContainsCIS "/.ssh/id_rsa.pub")' in s
print('137 P1 decisions, 13 endpoint families and nine central selections checked')
