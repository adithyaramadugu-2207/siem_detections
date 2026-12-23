"""Offline checks for the 115-ID follow-up. Never execute event fragments."""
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


prior = rows('attack/p1-review.csv', 'ID')
review = rows('attack/p1-followup.csv', 'ID')
matrix = rows('kill-chain/coverage.csv', 'ATT&CK 20.1 ID')
families = rows('attack/families.csv', 'Family')
assert len(review) == 115 and review.keys() == {k for k,v in prior.items() if v['Disposition']=='Deferred'}
for k,r in review.items():
    assert r['Decision'] and r['Technique'] == matrix[k]['Name']
    if r['Disposition'] == 'Deferred':
        assert not r['Family']
    else:
        assert r['Disposition'] == families[r['Family']]['Visibility']

# Separate inert field samples, never executed.
examples = {
    'domain_cache_query': [' query ', '\\SECURITY\\Cache ', '/v NL$2'],
    'gpp_secret_search': ['cpassword', r'\SYSVOL', 'item.xml'],
    'public_screensaver': [' add ', r'\Control Panel\Desktop','/v SCRNSAVE.EXE',' /d ',r'\Users\Public','file.scr'],
    'accessibility_debugger': [' add ', r'\Image File Execution Options\sethc.exe','/v Debugger',' /d '],
    'active_setup_shell': [' add ', r'\Active Setup\Installed Components','/v StubPath',' /d ','powershell.exe'],
    'print_monitor_driver': [' add ',r'\Control\Print\Monitors','/v Driver',' /d ','.dll'],
    'profiler_public_library': [' COR_PROFILER_PATH ',r'\Users\Public','.dll'],
    'proc_environment_password': ['/proc/123/environ','password'],
    'raw_disk_to_temp': [' if=/dev/sda ', ' of=/tmp/'],
    'rc_local_replace': [' /tmp/', ' /etc/rc.local'],
    'at_temp_job': [' -f /tmp/',' now'],
    'pam_stack_replace': [' /tmp/', ' /etc/pam.d/sshd'],
}
central = {
    'directory_replica_creation': ['"5137"', 'ObjectClass=nTDSDSA','CN=NTDS Settings', 'not $e.principal.user.userid in %replica_provisioners'],
    'reversible_password_enabled': ['"5136"', 'ENCRYPTED_TEXT_PWD_ALLOWED:0->1','not $e.target.user.userid in %reversible_storage_exceptions'],
    'local_admin_remote_fanout': ['"4624"', 'AccountScope=Local IsAdmin=true', '$source over 5m', 'count_distinct($e.target.hostname)', '$targets >= 3'],
    'unapproved_pim_activation': ['Add member to role completed (PIM activation)', 'action = "ALLOW"', '%protected_pim_roles', '%approved_pim_beneficiaries'],
    'unapproved_github_app': ['integration_installation.create','%protected_github_orgs','%approved_github_app_ids','%github_integration_admins'],
    'compromised_credential_burst': ['awswaf:managed:aws:atp:signal:credential_compromised', '$app, $source over 5m', 'count_distinct($e.target.user.userid)', '$accounts >= 5'],
    'sensitive_plaintext_ftp': ['%completed_cleartext_ftp_uploads', 'action = "ALLOW"', 'sent_bytes > 0', '%external_sensitive_ftp_policies'],
    'vnc_jump_fanout': ['%established_vnc_sessions', 'action = "ALLOW"', '$actor, $source over 5m','count_distinct($e.target.hostname)', '$targets >= 3'],
}
selected = {r['Family']: k for k,r in review.items() if r['Family']}
assert set(selected) == {'priority_'+n for n in examples.keys() | central.keys()}
for name, key in selected.items():
    entry = families[name]
    assert entry['Enterprise IDs'] == key
    assert name in matrix[key][entry['Visibility']+' families'].split(', ')
    y = (root / entry['YARA-L']).read_text(encoding='utf8')
    short = name.removeprefix('priority_')
    if short in central:
        assert not entry['CQL'] and not entry['S1QL']
        assert all(term in y for term in central[short]), name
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
    literals = re.findall(r'AND TgtProcCmdLine ContainsCIS "([^"]+)"', s)
    assert literals and all(term.lower() in fragments for term in literals), name
    if short == 'domain_cache_query':
        assert not re.search(patterns[-1], '/v NL$Control')
    if short == 'raw_disk_to_temp':
        assert not re.search(patterns[0], ' if=/dev/sda1 ')
    if short == 'pam_stack_replace':
        assert not re.search(patterns[-1], ' /etc/pam.d/login.orig')
print('115 follow-up decisions, 12 endpoint families and eight central selections checked')
