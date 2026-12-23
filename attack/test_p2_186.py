"""Offline checks for the 186-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1007': ['sc.exe', [' query ', 'state= all'], True],
 'T1010': ['tasklist.exe', [' /v'], True],
 'T1012': ['reg.exe', [' query ', '\\CurrentVersion\\Run'], True],
 'T1016.002': ['netsh.exe', ['wlan show profiles'], True],
 'T1033': ['whoami.exe', [' /all'], True],
 'T1049': ['netstat.exe', [' -ano'], True],
 'T1057': ['wmic.exe', ['process get', 'processid', 'name'], True],
 'T1069.001': ['net.exe', [' localgroup administrators'], True],
 'T1069.002': ['net.exe', [' group ', 'Domain Admins', '/domain'], True],
 'T1074.001': ['robocopy.exe', ['\\Documents', '\\Users\\Public\\', '*.docx', '/s'], False],
 'T1082': ['systeminfo.exe', [' /fo csv'], True],
 'T1087.001': ['wmic.exe', ['useraccount', 'localaccount=true', ' get ', 'name'], True],
 'T1087.002': ['net.exe', [' user ', '/domain'], True],
 'T1123': ['arecord', [' -d ', '/tmp/', '.wav'], False],
 'T1125': ['ffmpeg', [' -f v4l2 ', '/dev/video', '/tmp/'], False],
 'T1135': ['net.exe', [' view ', '/all'], True],
 'T1201': ['net.exe', [' accounts ', '/domain'], True],
 'T1518.002': ['vssadmin.exe', [' list writers'], True],
 'T1564.001': ['cp', ['/dev/shm/', '/tmp/.'], False],
 'T1654': ['wevtutil.exe', [' el'], True]}

prior = rows('attack/p2-210.csv','ID')
review = rows('attack/p2-186.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==186 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
cloud={'T1525':'PutImage','T1070.008':'HardDelete'}
assert set(fixtures)|set(cloud)=={k for k,r in review.items() if r['Family']}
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
    if k in cloud:
        assert not family['CQL'] and not family['S1QL']
        assert cloud[k] in y and cloud[k] in sigma
        if k=='T1070.008':
            assert 'fields["LogonType"] = "Admin"' in y and 'LogonType: 1' in sigma
            assert 'action = "ALLOW"' in y and 'ResultStatus: "Succeeded"' in sigma
            continue
        assert 'ecr.amazonaws.com' in y and 'ecr.amazonaws.com' in sigma
        arn=re.search(r'userid = /(.+)/',y)[1]
        assert re.search(arn,'arn:aws:iam::123456789012:root')
        assert not re.search(arn,'arn:aws:iam::123456789012:role/test')
        continue
    image,terms,office=fixtures[k]
    c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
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
    for pattern,sample in zip(patterns,terms):
        assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
print('186 P2 decisions, 20 endpoint pairs and two central selections checked')
