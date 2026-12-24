"""Offline checks for the 111-ID P2 review. Never execute event fragments."""
import csv
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def rows(name, key):
    with (root / name).open(encoding='utf8') as f:
        records = list(csv.DictReader(f))
    index = {r[key]: r for r in records}
    assert len(records) == len(index)
    return index


fixtures = {'T1027.001': ['fsutil.exe',
               ['file seteof', '\\AppData\\Local\\Temp', '.exe '],
               False],
 'T1036.002': ['powershell.exe',
               ['Rename-Item', '[char]0x202E', '.exe'],
               False],
 'T1036.003': ['powershell.exe',
               ['Copy-Item',
                'certutil.exe',
                '-Destination',
                '\\Users\\Public\\svchost.exe'],
               False],
 'T1036.008': ['rundll32.exe', ['\\Downloads', '.jpg,'], False],
 'T1559.002': ['powershell.exe',
               ['Excel.Application', 'DDEInitiate', 'DDEExecute'],
               True]}

prior = rows('attack/p2-126.csv','ID')
review = rows('attack/p2-111.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==111 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==5 and sum(x[2] for x in fixtures.values())==1
central={'T1090.003': ['UnauthorizedAccess:EC2/TorClient', 'archived'],
 'T1204.001': ['Email', 'Malware', 'ClickAllowed'],
 'T1498.001': ['Backdoor:EC2/DenialOfService.Tcp', 'archived'],
 'T1557.002': ['SW_DAI-4-DHCP_SNOOPING_DENY', 'Invalid ARPs (Rep)'],
 'T1557.003': ['DHCP_SNOOPING_UNTRUSTED_PORT', 'DHCPOFFER'],
 'T1566.003': ['Teams', 'Phish', 'ClickAllowed']}
assert set(fixtures)|set(central)=={k for k,r in review.items() if r['Family']}
for k,r in review.items():
    assert r['Decision'] and r['Technique']==matrix[k]['Name']
    if not r['Family']:
        assert r['Disposition']=='Deferred'
        if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
            assert r['Decision'] in matrix[k]['Review'], k
        continue
    family=families[r['Family']]
    assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
    assert r['Family'] in matrix[k][r['Visibility']+' families']
    y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
    assert 'attack.'+k.lower() in sigma
    if k in central:
        assert not family['CQL'] and not family['S1QL']
        for term in central[k]:
            assert term in sigma
            if k.startswith('T1557') and term==central[k][-1]:
                pat=re.search(r'metadata.description = /(.+)/',y)[1]
                assert re.search(pat,term) and not re.search(pat,'DHCPREQUEST Invalid ARPs (Req)')
            else:
                assert term in y
        continue
    image,terms,office=fixtures[k]
    c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
    assert not any(term.endswith(chr(92)) for term in terms)
    assert f'TgtProcName = "{image}"' in dv
    assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
    assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
    assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
    if office:
        parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
        base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
        names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
        assert len(names)==4
        for name in names:
            assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
        assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
    for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
        assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
    patterns=re.findall(r'command_line = /(.+)/ nocase',y)
    assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
    combined=' '.join(terms)
    assert all(re.search(pattern,combined,re.I) for pattern in patterns)
    for i,pattern in enumerate(patterns):
        control=' '.join(terms[:i]+terms[i+1:])
        assert not re.search(pattern,control,re.I), (k,pattern)
    for pattern,sample in zip(patterns,terms):
        assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
print('111 P2 decisions, five endpoint pairs and six centralized rules checked')
