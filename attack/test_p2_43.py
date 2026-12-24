"""Offline checks for the 43-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1204.002': {'Image|contains': '\\Downloads',
               'Image|endswith': '.pdf.exe',
               'ParentImage|endswith': '\\explorer.exe'},
 'T1669': {'Authentication': 'success',
           'ClientMac|re': '.+',
           'DeviceApproval': 'unauthorized',
           'EventType': 'WirelessLease',
           'LeaseIp|re': '.+',
           'LeaseScope': 'production',
           'NetworkScope': 'corporate'},
 'T1696.001': {'AssessmentName|re': '.+',
               'EventType': 'RecaptchaAssessment',
               'riskAnalysis.challenge': 'PASSED',
               'riskAnalysis.reasons': 'AUTOMATION',
               'riskAnalysis.score|re': '^0[.][0-3]$',
               'tokenProperties.action': 'login',
               'tokenProperties.valid': 'true'}}

prior = rows('attack/p2-46.csv','ID')
review = rows('attack/p2-43.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==43 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==3
assert set(fixtures)=={k for k,r in review.items() if r['Family']}


def matches(filters, event):
    for field,value in filters.items():
        key,_,op=field.partition('|')
        if key not in event:
            return False
        if op.startswith('re'):
            if not re.search(value,event[key],re.I if op.endswith('|i') else 0):
                return False
        elif value!=event[key]:
            return False
    return True


for k,r in review.items():
    assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
    if k not in fixtures:
        assert r['Disposition']=='Deferred' and not r['Family']
        continue
    f=families[r['Family']]
    assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
    assert r['Family'] in matrix[k]['Partial families']

    y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
    assert 'attack.'+k.lower() in sigma
    filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
    assert filters==fixtures[k]
    if k=='T1204.002':
        c,dv=[(root/f[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        child=re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1]
        assert child==re.search(r'ImageFileName=/(.+)/i',c)[1]
        parent=re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
        assert re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(parent,'iexplorer.exe',re.I)
        assert 'SrcProcName = "explorer.exe"' in dv and r'ParentBaseFileName=/^explorer\.exe$/i' in c
        assert all(x in dv for x in (filters['Image|contains'],filters['Image|endswith']))
        assert re.search(child,r'C:\Downloads\report.PDF.EXE',re.I)
        for sample in (r'C:\Temp\report.pdf.exe',r'C:\Downloads\report.pdf',r'C:\Downloads\report.pdf.exe.txt'):
            assert not re.search(child,sample,re.I)
        continue
    assert not f['CQL'] and not f['S1QL']
    event={name.split('|')[0]:value for name,value in filters.items()}
    for name,value in filters.items():
        if '|re' in name:
            event[name.split('|')[0]]='0.3' if name=='riskAnalysis.score|re' else 'sample'
            assert '/'+value.replace('/',r'\/')+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1669':{'Authentication':'failed','LeaseScope':'guest','DeviceApproval':'unknown','NetworkScope':'guest'},
              'T1696.001':{'riskAnalysis.score':'0.4','tokenProperties.valid':'false','riskAnalysis.challenge':'NOCAPTCHA','riskAnalysis.reasons':'OTHER'}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('43 review decisions, one endpoint pair and two centralized selections checked')
