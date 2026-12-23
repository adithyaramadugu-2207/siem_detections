"""Offline checks for the 33-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-37.csv','ID')
review = rows('attack/p1-33.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 33 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'T1055.004': ['powershell.exe','QueueUserAPC','VirtualAllocEx','WriteProcessMemory'],
    'T1134.002': ['powershell.exe','DuplicateTokenEx','CreateProcessWithTokenW','cmd.exe'],
    'T1555.002': ['lldb',' -n securityd ','process save-core'],
    'T1129': ['python3',' -c ','ctypes.CDLL(','/dev/shm/','.so']
}
assert set(cases) == {k for k,r in review.items() if r['Family']}
for k, terms in cases.items():
    rule = families[review[k]['Family']]
    assert rule['Visibility'] == 'Partial'
    yara, falcon, dv = [(root/rule[f]).read_text(encoding='utf8') for f in ('YARA-L','CQL','S1QL')]
    assert re.findall(r'(?:TgtProcName =|ContainsCIS) "([^"]+)"', dv) == terms
    for patterns in [re.findall(r' = /(.+)/ nocase', yara),
                     re.findall(r'(?:ImageFileName|CommandLine)=/(.+)/i', falcon)]:
        assert len(patterns) == len(terms)
        for i,(pattern,term) in enumerate(zip(patterns,terms)):
            assert re.search(pattern,term,re.I)
            assert not re.search(pattern,' '.join(terms[:i]+terms[i+1:]),re.I)
        if k == 'T1129':
            assert re.search(patterns[0],'/usr/bin/python3.12')
            assert not re.search(patterns[0],'/usr/bin/python3-config')
print('33 review decisions and four endpoint families verified')
