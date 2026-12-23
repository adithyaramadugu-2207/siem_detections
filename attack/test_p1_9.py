"""Offline checks for the 9-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-11.csv','ID')
review = rows('attack/p1-9.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 9 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'T1574.004': ('tracked_libcrypto_consumers','approved_libcrypto_hashes','/private/tmp/test/libcrypto.3.dylib','/usr/lib/libcrypto.dylib'),
    'T1574.008': ('tracked_system_net_callers','approved_system_net_hashes',r'C:\Users\Public\net.exe',r'C:\Windows\System32\net.exe')
}
assert set(cases)=={k for k,r in review.items() if r['Family']}
for k,(caller,approved,yes,no) in cases.items():
    rule = families[review[k]['Family']]
    assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
    body = (root/rule['YARA-L']).read_text(encoding='utf8')
    assert 'principal.process.file.sha256 in %'+caller in body
    assert re.search(r'not \$e.target.*sha256 in %'+approved,body)
    path = re.compile(re.search(r'full_path = /(.+)/ nocase',body)[1],re.I)
    assert path.search(yes) and not path.search(no) and not path.search(yes+'.bak')
    if k=='T1574.008':
        cmd = re.compile(re.search(r'command_line = /(.+)/ nocase',body)[1],re.I)
        assert cmd.search('"net.exe" help') and not cmd.search(no) and not cmd.search('net.exe.bak')
    else:
        assert '%confirmed_dylib_loads' in body and '%mac_image_sensors' in body
print('Nine decisions and two resolution leads verified')
