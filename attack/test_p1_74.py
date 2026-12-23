"""Offline checks for the 74-ID review. Never execute event fragments."""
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


import json


prior = rows('attack/p1-95.csv','ID')
review = rows('attack/p1-74.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 74 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
for k,r in review.items():
    assert r['Decision'] and r['Technique'] == matrix[k]['Name']
    if r['Disposition']=='Deferred':
        assert not r['Family']
        if matrix[k]['Repository coverage']=='None':
            assert r['Decision'] in matrix[k]['Review']
    else:
        assert r['Family'] in entries[k]['comment']
        assert r['Visibility'] == families[r['Family']]['Visibility']
        assert r['Family'] in matrix[k][r['Visibility']+' families'].split(', ')

examples = {
    'test_signing_enabled':[' /set ', ' testsigning on'],
    'sip_provider_redirect':[' add ',r'\Cryptography\OID\EncodingType 0\CryptSIPDllGetSignedDataMsg','/v Dll',' /d ',r'\Users\Public','.dll'],
    'user_settings_redirect':[' add ',r'HKCU\Software\Classes\ms-settings\shell\open\command',' /ve ',' /d ','powershell.exe'],
    'domain_manager_override':['APPDOMAIN_MANAGER_ASM',' /M'],
    'user_text_handler':[' add ',r'HKCU\Software\Classes\txtfile\shell\open\command',' /ve ',' /d ','powershell.exe'],
    'privacy_database_update':['com.apple.TCC/TCC.db','update access','auth_value','kTCCService'],
    'temporary_login_item':['make login item','/tmp/','hidden:true'],
    'emond_rule_stage':[' /tmp/',' /etc/emond.d/rules/','.plist'],
    'legacy_startup_copy':[' -R ',' /tmp/',' /Library/StartupItems/'],
    'privileged_applescript_temp':['do shell script','with administrator privileges','/tmp/'],
}
central = {
    'device_aaa_fallback':['%applied_aaa_changes','%production_appliances','%aaa_change_operators',' none$'],
    'esxi_unapproved_vib':['%completed_vib_signature_overrides','%protected_esxi_hosts','not $e.target.file.sha256 in %approved_vib_sha256'],
    'certificate_identity_conflict':['"4887"','%authentication_templates','%protected_certificate_subjects','userid != $e.target.user.userid','%delegated_enrollment_agents'],
    'access_token_device_conflict':['$actor, $audience, $token_id over 5m','%accepted_delegated_token_events','count_distinct($e.principal.asset_id)','count_distinct($e.principal.ip)'],
    'hourly_sensitive_transfer':['$actor, $site, $policy over 150m','%completed_upload_events','timestamp.get_hour','timestamp.get_minute','sent_bytes > 0'],
}
selected={r['Family']:k for k,r in review.items() if r['Disposition']=='Added'}
assert set(selected)=={'watch_'+n for n in examples.keys() | central.keys()}
for name,key in selected.items():
    entry=families[name]
    y=(root/entry['YARA-L']).read_text(encoding='utf8')
    short=name.removeprefix('watch_')
    if short in central:
        assert not entry['CQL'] and not entry['S1QL']
        assert all(term in y for term in central[short]), name
        if short!='certificate_identity_conflict':
            assert 'action = "ALLOW"' in y
        if short=='hourly_sensitive_transfer':
            hours, minutes = map(int, re.search(r'\$hours >= (\d+) and \$minutes = (\d+)',y).groups())
            def cadence(times):
                return len({h for h,m in times}) >= hours and len({m for h,m in times}) == minutes
            assert cadence([(23,5),(0,5),(1,5)])
            assert not cadence([(23,5),(0,5),(1,6)])
            assert not cadence([(23,5),(0,5),(0,5)])
        if short=='access_token_device_conflict':
            thresholds = list(map(int,re.findall(r'>= (\d+)',y)))
            assert thresholds == [2,2,2]
            def conflict(events):
                return all(len(set(column)) >= limit for column,limit in zip(zip(*events),thresholds))
            assert conflict([('a','x',1),('b','y',2)])
            assert not conflict([('a','x',1),('a','y',2)])
            assert not conflict([('a','x',1),('b','x',2)])
        continue
    c = (root / entry['CQL']).read_text(encoding='utf8')
    s = (root / entry['S1QL']).read_text(encoding='utf8')
    patterns = re.findall(r'(?m)^    \$e.target.process.command_line = /(.+)/ nocase', y)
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
    if short=='test_signing_enabled':
        assert not re.search(patterns[-1], ' testsigning off', re.I)
    if short=='emond_rule_stage':
        assert not re.search(patterns[1], ' /etc/emond.d/rules.old')
print('74 decisions, ten endpoint pairs and five central selections checked')
