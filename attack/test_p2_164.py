"""Offline checks for the 164-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1036.007': ['wscript.exe', ['\\Downloads\\', '.pdf.js'], False],
 'T1056.002': ['powershell.exe', ['Get-Credential', ' -Message '], True],
 'T1059.010': ['AutoIt3.exe', ['\\Downloads\\', '.au3'], False],
 'T1059.011': ['lua', [' /dev/shm/', '.lua'], False],
 'T1070.004': ['shred', [' -u ', '/var/log/'], False],
 'T1070.009': ['schtasks.exe', ['/Delete', '/TN ', '/F'], True],
 'T1083': ['cmd.exe', ['dir ', '/s', '/b', '\\Users\\Public'], True],
 'T1090.001': ['netsh.exe', ['portproxy add', 'connectport=3389', 'connectaddress='], False],
 'T1112': ['reg.exe', [' add ', '\\CurrentVersion\\Run', ' /d '], True],
 'T1120': ['wmic.exe', ['Win32_USBControllerDevice', ' get ', 'Dependent'], True],
 'T1124': ['net.exe', [' time ', '/domain'], True],
 'T1127.002': ['rundll32.exe', ['dfshim', 'ShOpenVerbApplication', 'https://', '.application'], False],
 'T1218.012': ['verclsid.exe', ['/S', '/C', '{'], True],
 'T1559.001': ['powershell.exe', ['New-Object', ' -ComObject ', 'Shell.Application', 'ShellExecute'], True],
 'T1560.002': ['powershell.exe',
               ['System.IO.Compression.ZipFile', 'CreateFromDirectory', '\\Users\\Public'],
               False],
 'T1564.004': ['powershell.exe', ['Set-Content', ' -Stream ', '\\Users\\Public'], False],
 'T1614.001': ['powershell.exe', ['Get-WinSystemLocale', 'Name'], True],
 'T1653': ['powercfg.exe', ['standby-timeout-ac 0'], True],
 'T1673': ['powershell.exe', ['Get-VM ', 'Select-Object', 'State'], True],
 'T1680': ['wmic.exe', ['logicaldisk get', 'FreeSpace', 'Size'], True]}

prior = rows('attack/p2-186.csv','ID')
review = rows('attack/p2-164.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==164 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==20 and sum(x[2] for x in fixtures.values())==12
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
print('164 P2 decisions, 20 endpoint pairs checked')
