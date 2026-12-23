"""Offline checks for the 29-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-33.csv','ID')
review = rows('attack/p1-29.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 29 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'T1055.003': ['powershell.exe','SuspendThread','::SetThreadContext(','ResumeThread','WriteProcessMemory'],
    'T1106': ['powershell.exe','NtAllocateVirtualMemory','NtWriteVirtualMemory','::NtCreateThreadEx('],
    'T1134.001': ['powershell.exe','OpenProcessToken','DuplicateTokenEx','::ImpersonateLoggedOnUser('],
    'T1134.003': ['powershell.exe','::LogonUser','LOGON32_LOGON_NEW_CREDENTIALS','::ImpersonateLoggedOnUser('],
    'T1547.008': ['reg.exe',' add ',r'\CurrentControlSet\Control\Lsa',' /v ','Security Packages',' /d ',r'\Users\Public','.dll']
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
print('29 review decisions and five endpoint families verified')
