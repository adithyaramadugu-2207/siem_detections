"""Offline checks for the 37-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-43.csv','ID')
review = rows('attack/p1-37.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 37 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'T1110.002': (['hashcat.exe',' -m 1000 ',' -a 0 ','.ntds'], ['other.exe',' -m 10000 ',' -a 3 ','.txt']),
    'T1620': (['powershell.exe','Reflection.Assembly]::Load(','FromBase64String(','.EntryPoint.Invoke('],
              ['other.exe','Reflection.Assembly]::LoadFile(','ToBase64String(','.GetName('])
}
central = {
    'T1055.008': ['%successful_ptrace_poke_operations','%protected_linux_service_images','$victim'],
    'T1134.004': ['$kernel and $tree','product_specific_process_id != $tree.principal.process.product_specific_process_id','%actual_creator_events','%assigned_parent_events']
}
assert set(cases) | set(central) == {k for k,r in review.items() if r['Family']}
for k in set(cases) | set(central):
    rule = families[review[k]['Family']]
    body = (root/rule['YARA-L']).read_text(encoding='utf8')
    assert bool(rule['CQL']) == bool(rule['S1QL']) == (k in cases)
    if k in central:
        assert all(token in body for token in central[k])
        if k == 'T1134.004':
            assert body.count('product_specific_process_id = $child') == 2
            assert body.count('principal.hostname = $host') == 2
        else:
            temp = re.search(r'full_path = /(.+)/',body)[1]
            assert re.search(temp, '/dev/shm/sample') and not re.search(temp, '/usr/bin/sample')
        continue
    positive, negative = cases[k]
    dv = (root/rule['S1QL']).read_text(encoding='utf8')
    assert all(term in dv for term in positive)
    falcon = (root/rule['CQL']).read_text(encoding='utf8')
    for key in ['ImageFileName', 'CommandLine']:
        for pattern in re.findall(key+r'=/([^\n]+)/i',falcon):
            assert any(re.search(pattern,v,re.I) for v in positive)
            assert not any(re.search(pattern,v,re.I) for v in negative)
    patterns = re.findall(r' = /(.+)/ nocase', body)
    assert len(patterns) == len(positive)
    for pattern, yes, no in zip(patterns, positive, negative):
        assert re.search(pattern, yes, re.I) and not re.search(pattern, no, re.I)
print('37 review decisions and four detection contracts verified')
