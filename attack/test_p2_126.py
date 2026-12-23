"""Offline checks for the 126-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1027.010': ['powershell.exe', [' -join ', '[char]', 'Invoke-Expression'], True],
 'T1027.013': ['powershell.exe', ['ReadAllText', 'FromBase64String', 'WriteAllBytes', '\\Temp'], True],
 'T1036.004': ['schtasks.exe', ['/create', '/tn ', 'WindowsUpdate', '/tr ', '\\Users\\Public'], False],
 'T1036.005': ['cmd.exe', [' copy ', '\\Users\\Public\\svchost.exe'], False],
 'T1074.002': ['robocopy.exe', ['\\Documents', '\\C$\\Users\\Public', '*.xlsx', ' /s'], False],
 'T1127.003': ['jam.exe', [' -f ', '\\Downloads', '.jam'], False],
 'T1218.015': ['electron.exe', ['\\AppData\\Local\\Temp', '.js'], False],
 'T1221': ['powershell.exe', ['Word.Application', 'AttachedTemplate', 'https://'], True],
 'T1480.002': ['powershell.exe', ['Threading.Mutex', 'OpenExisting', 'exit'], True],
 'T1497.003': ['powershell.exe', ['Stopwatch', 'Start-Sleep', 'ElapsedMilliseconds'], True],
 'T1561.002': ['powershell.exe', ['Clear-Disk', '-RemoveData', '-Confirm:$false'], False],
 'T1675': ['powershell.exe', ['Invoke-VMScript', '-ScriptText', '-VM ', 'EncodedCommand'], False]}

prior = rows('attack/p2-144.csv','ID')
review = rows('attack/p2-126.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==126 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==12 and sum(x[2] for x in fixtures.values())==5
central={'T1072','T1059.008','T1059.012'}
assert set(fixtures)|central=={k for k,r in review.items() if r['Family']}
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
        if k=='T1072':
            assert all(t in y and t in sigma for t in ('ssm.amazonaws.com','SendCommand'))
            pat=re.search(r'userid = /(.+)/',y)[1]
            assert re.search(pat,'arn:aws:iam::123456789012:root')
            assert not re.search(pat,'arn:aws:iam::123456789012:role/admin')
        else:
            event='CFGLOG_LOGGEDCMD' if k=='T1059.008' else 'shell.log'
            assert event in sigma and event in y
            terms=json.loads(re.search(r'Message\|contains\|all: (.+)',sigma)[1])
            pats=re.findall(r'metadata.description = /(.+)/ nocase',y)
            assert len(pats)==len(terms)>=2
            for i,pat in enumerate(pats):
                assert re.search(pat,' '.join(terms),re.I)
                assert not re.search(pat,' '.join(terms[:i]+terms[i+1:]),re.I)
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
print('126 P2 decisions, 12 endpoint pairs and three centralized rules checked')
