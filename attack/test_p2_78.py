"""Offline checks for the 78-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1132.002': ['powershell.exe',
               ['TcpClient',
                'GetStream',
                'ToCharArray',
                'IndexOf(',
                ' -shl 6',
                ' -bor ',
                'Invoke-Expression'],
               False],
 'T1573.002': ['powershell.exe',
               ['TcpClient',
                'GetStream',
                'RSACryptoServiceProvider',
                '.Decrypt(',
                '.Encrypt(',
                'Invoke-Expression'],
               False]}

prior = rows('attack/p2-84.csv','ID')
review = rows('attack/p2-78.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==78 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==2 and sum(x[2] for x in fixtures.values())==0
central={'T1213.005','T1027.006','T1027.017'}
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
        if k=='T1213.005':
            assert 'ResponseSizeBytes|gte: 100000' in sigma and 'response_code = 200' in y
            assert all(s in sigma and s in y for s in ('unapproved','ExportApproval','GET'))
            size=re.search(r'ResponseSizeBytes"\] = /(.+)/',y)[1]
            assert re.fullmatch(size,'100000') and not re.fullmatch(size,'99999')
            url=json.loads(re.search(r'RequestUri\|re: (.+)',sigma)[1])
            assert url==re.search(r'target.url = /(.+)/',y)[1].replace(r'\/','/')
            sample='https://graph.microsoft.com/v1.0/users/example/chats/getAllMessages'
            assert re.search(url,sample) and re.search(url,sample+'?$top=50')
            assert not re.search(url,sample+'Extra') and not re.search(url,sample.replace('/chats/','/mail/'))
        else:
            mime='text/html' if k=='T1027.006' else 'image/svg+xml'
            assert all(x in sigma and x in y for x in ('InboundAttachmentDetonation',mime,'blob','download','"PE"'))
            assert ('image/svg+xml' in y)==(k=='T1027.017')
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
print('78 P2 decisions, two endpoint pairs and three centralized rules checked')
