"""Offline checks for the 144-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1005': ['robocopy.exe', ['C:\\Users', 'Documents', '*.pdf', '\\AppData\\Local\\Temp', ' /s'], False],
 'T1027.002': ['upx', ['--best', '/tmp/'], False],
 'T1027.003': ['steghide', [' embed ', ' -cf ', ' -ef ', '/tmp/'], False],
 'T1027.007': ['powershell.exe',
               ['GetProcAddress', 'GetDelegateForFunctionPointer', 'GetModuleHandle'],
               False],
 'T1027.008': ['strip', ['--strip-all', '/dev/shm/'], False],
 'T1027.011': ['powershell.exe',
               ['Get-ItemProperty', 'HKCU:', 'FromBase64String', 'Invoke-Expression'],
               False],
 'T1027.015': ['powershell.exe', ['GZipStream', 'FromBase64String', 'Decompress'], True],
 'T1039': ['powershell.exe', ['Get-ChildItem', '\\C$\\Users', '-Recurse', '*.txt', 'Get-Content'], True],
 'T1087.003': ['powershell.exe', ['Get-Mailbox', 'ResultSize Unlimited'], True],
 'T1119': ['powershell.exe', ['Get-ChildItem', '-Recurse', 'Copy-Item', '*.xlsx', '\\Users\\Public'], True],
 'T1217': ['powershell.exe', ['Get-ChildItem', 'Google\\Chrome\\User Data', 'Profile'], True],
 'T1497.001': ['powershell.exe', ['Win32_ComputerSystem', 'Model', 'Manufacturer', 'Virtual'], True],
 'T1497.002': ['powershell.exe', ['GetLastInputInfo', 'TickCount'], True],
 'T1564.006': ['qemu-system-x86_64', ['-nographic', '-drive', '/dev/shm/'], False],
 'T1569.002': ['sc.exe', [' start '], True],
 'T1570': ['robocopy.exe', ['\\ADMIN$', '*.exe', ' /s'], False],
 'T1622': ['powershell.exe', ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent'], True],
 'T1678': ['powershell.exe', ['Start-Sleep', 'DownloadString', 'https://'], True]}

prior = rows('attack/p2-164.csv','ID')
review = rows('attack/p2-144.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==144 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==18 and sum(x[2] for x in fixtures.values())==10
assert set(fixtures)=={k for k,r in review.items() if r['Family']}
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
print('144 P2 decisions, 18 endpoint pairs checked')
