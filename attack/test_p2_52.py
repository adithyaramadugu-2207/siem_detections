"""Offline checks for the 52-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1542.004': {'BaselineScope': 'exact_release',
               'BootStage': 'ROMMON',
               'ChangeApproval': 'unapproved',
               'DeviceName|re': '.+',
               'EventType': 'BootIntegrityMeasurement',
               'MeasuredDigest|re': '^([a-fA-F0-9]{64}|[a-fA-F0-9]{128})$',
               'MeasurementStatus': 'mismatch',
               'ReportVerification': 'verified'},
 'T1557.001': {'AlertId|re': '.+',
               'ServiceSource': 'Microsoft Defender for Identity',
               'Title': 'Suspected NTLM relay attack (Exchange account)'},
 'T1601.001': {'BaselineScope': 'exact_release',
               'BootStage': 'OS',
               'ChangeApproval': 'unapproved',
               'DeviceName|re': '.+',
               'EventType': 'BootIntegrityMeasurement',
               'LoaderStatus': 'match',
               'MeasuredDigest|re': '^([a-fA-F0-9]{64}|[a-fA-F0-9]{128})$',
               'MeasurementStatus': 'mismatch',
               'ReportVerification': 'verified'}}

prior = rows('attack/p2-55.csv','ID')
review = rows('attack/p2-52.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==52 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    assert not f['CQL'] and not f['S1QL']
    y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
    assert 'attack.'+k.lower() in sigma
    filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
    assert filters==fixtures[k]
    event={name.split('|')[0]:value for name,value in filters.items()}
    for name,value in filters.items():
        if '|re' in name:
            event[name.split('|')[0]]='a'*64 if name=='MeasuredDigest|re' else 'sample'
            assert '/'+value.replace('/',r'\/')+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1542.004':{'ReportVerification':'failed','BootStage':'OS','MeasurementStatus':'match','MeasuredDigest':'a'*63,'ChangeApproval':'approved'},
              'T1601.001':{'BaselineScope':'unknown','BootStage':'ROMMON','LoaderStatus':'mismatch','ChangeApproval':'approved','MeasuredDigest':'a'*96},
              'T1557.001':{'ServiceSource':'Other','Title':'Unrelated alert','AlertId':''}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('52 review decisions and three centralized selections checked')
