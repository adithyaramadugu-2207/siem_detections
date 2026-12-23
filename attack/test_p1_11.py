"""Offline checks for the 11-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-13.csv','ID')
review = rows('attack/p1-11.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 11 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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



cases = {'T1574.005': ('installer','msiexec'), 'T1574.010': ('service','services')}
assert set(cases)=={k for k,r in review.items() if r['Family']}
for k,(kind,parent) in cases.items():
    rule = families[review[k]['Family']]
    assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
    body = (root/rule['YARA-L']).read_text(encoding='utf8')
    for field,key in [('hostname','host'),('full_path','path'),('sha256','digest')]:
        assert body.count(f'.{field} = ${key}')==2
    assert f'in %tracked_{kind}_executables' in body
    assert f'not $change.target.file.sha256 in %approved_{kind}_digests' in body
    assert '%confirmed_low_privilege_writes' in body
    assert '$launch.target.user.userid = "S-1-5-18"' in body
    assert '$host, $path, $digest over 30m after $change' in body
    assert '$launch.metadata.event_timestamp.seconds > $change.metadata.event_timestamp.seconds' in body
    pattern = re.compile(re.search(r'process.file.full_path = /(.+)/ nocase',body)[1],re.I)
    assert pattern.search(fr'C:\Windows\System32\{parent}.exe')
    assert not pattern.search(fr'C:\Temp\{parent}.exe')
    assert not pattern.search(r'C:\Windows\System32\cmd.exe')
print('11 review decisions and two privileged launch correlations checked')
