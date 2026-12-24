"""Offline checks for the 84-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1090.002': ['powershell.exe',
               ['Net.WebProxy',
                'http://',
                '.Proxy',
                'DownloadString',
                'Invoke-Expression',
                'UploadString'],
               False],
 'T1102.001': ['powershell.exe',
               ['pastebin.com/raw/',
                'DownloadString',
                'TcpClient',
                '.Connect(',
                'Invoke-Expression'],
               False],
 'T1573.001': ['powershell.exe',
               ['TcpClient',
                'GetStream',
                'Aes]::Create',
                'CreateDecryptor',
                'CreateEncryptor',
                'Invoke-Expression'],
               False]}

prior = rows('attack/p2-91.csv','ID')
review = rows('attack/p2-84.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==84 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==3 and sum(x[2] for x in fixtures.values())==0
central={'T1213.004','T1535','T1564.007'}
assert set(fixtures)|set(central)=={k for k,r in review.items() if r['Family']}
for k,r in review.items():
    assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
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
        if k=='T1213.004':
            assert 'RowsProcessed|gte: 10000' in sigma
            pat=re.search(r'RowsProcessed"\] = /(.+)/',y)[1]
            assert all(re.fullmatch(pat,str(i)) for i in (10000,200000))
            assert not any(re.fullmatch(pat,x) for x in ('9999','0','01000',''))
            assert all(x in y and x in sigma for x in ('Email','ExportFileFormat','ColumnHeaders'))
        elif k=='T1535':
            assert all(x in y and x in sigma for x in ('RunInstances','ec2.amazonaws.com','Root','regionHistory','unused'))
            pat=re.search(r'resource.name = /(.+)/',y)[1]
            assert re.fullmatch(pat,'i-12345678') and not re.fullmatch(pat,'ami-12345678')
        else:
            assert all(x in y and x in sigma for x in ('VBA Stomping','olevba','InboundAttachment'))
            pat=re.search(r'sha256 = /(.+)/',y)[1]
            assert re.fullmatch(pat,'a'*64) and not re.fullmatch(pat,'a'*63)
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
    assert all(not re.search(r'(?<!\\)/', pat) for pat in patterns), k
    combined=' '.join(terms)
    assert all(re.search(pattern,combined,re.I) for pattern in patterns)
    for i,pattern in enumerate(patterns):
        control=' '.join(terms[:i]+terms[i+1:])
        assert not re.search(pattern,control,re.I), (k,pattern)
    for pattern,sample in zip(patterns,terms):
        assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
print('84 P2 decisions, three endpoint pairs and three centralized rules checked')
