"""Offline checks for the 13-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-15.csv','ID')
review = rows('attack/p1-13.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 13 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'T1111': ['%entra_enriched_products','"attackerinTheMiddle" nocase','"ALLOW"','%entra_successful_otp_steps','product_log_id = $request','target.user.userid = $subject'],
    'T1574.001': ['%sysmon_enriched_products','product_event_type = "7"','%system_version_dll_loaders','not $e.target.file.sha256 in %approved_version_dll_hashes']
}
assert set(cases)=={k for k,r in review.items() if r['Family']}
for k,tokens in cases.items():
    rule = families[review[k]['Family']]
    assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
    events = (root/rule['YARA-L']).read_text(encoding='utf8').split('events:')[1].split('match:')[0]
    assert all(token in events for token in tokens)
    if k=='T1574.001':
        path = re.compile(re.search(r'full_path = /(.+)/ nocase',events)[1],re.I)
        assert path.search(r'C:\Users\Public\test\VERSION.dll')
        assert path.search(r'C:\Windows\Temp\version.dll')
        assert not path.search(r'C:\Windows\System32\version.dll')
        assert not path.search(r'C:\Windows\Temp\other.dll')
print('13 decisions and two centralized rules verified')
