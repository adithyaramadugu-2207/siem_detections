"""Offline checks for the 43-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-50.csv','ID')
review = rows('attack/p1-43.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 43 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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



cases = {
    'T1574.009': ([r'C:\Windows\services.exe', r'C:\Program.exe'], ['other.exe', r'C:\Apps\Program.exe']),
    'T1555.004': (['vaultcmd.exe', 'excel.exe', '/listcreds:'], ['cmd.exe', 'explorer.exe', '/list']),
    'T1547.007': (['/usr/bin/defaults', '-currentHost', ' write ', 'com.apple.loginwindow', 'TALAppsToRelaunchAtLogin', '/tmp/', '.app'],
                  ['sh', '-globalDomain', ' read ', 'com.apple.other', 'OtherKey', '/Applications/', '.txt'])
}
central = {
    'T1048.001': ['%completed_symmetric_only_transfers', '%sensitive_unmanaged_upload_policies', 'not $e.target.hostname in %approved_shared_key_destinations'],
    'T1137.005': ['%committed_inbox_rule_changes', '%enabled_executable_rule_findings', '$rule_id'],
    'T1606.001': ['$issue.target.user.userid != $use.target.user.userid', '%privileged_cookie_subjects', '%accepted_signed_cookie_events', '%successful_cookie_issuance']
}
assert set(cases) | set(central) == {k for k,r in review.items() if r['Family']}
for k in set(cases) | set(central):
    rule = families[review[k]['Family']]
    body = (root/rule['YARA-L']).read_text(encoding='utf8')
    assert bool(rule['CQL']) == bool(rule['S1QL']) == (k in cases)
    if k in central:
        assert all(token in body for token in central[k])
        if k == 'T1606.001':
            assert body.count('network.session_id = $issuance') == 2
            assert body.count('target.application = $app') == 2
        continue
    positive, negative = cases[k]
    patterns = re.findall(r' = /(.+)/ nocase', body)
    assert len(patterns) == len(positive)
    for pattern, yes, no in zip(patterns, positive, negative):
        assert re.search(pattern, yes, re.I) and not re.search(pattern, no, re.I)
print('43 review decisions and six detection contracts verified')
