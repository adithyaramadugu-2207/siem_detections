"""Offline checks for the 55-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1056.003': {'ActionChanged': 'true',
               'ActionUrl|re|i': '^https?://[^/]+',
               'DestinationApproval': 'unapproved',
               'DestinationScope': 'external',
               'EventType': 'PortalFormComparison',
               'InputType': 'password',
               'Method': 'POST',
               'PageRole': 'public_login',
               'PortalHost|re': '.+'},
 'T1080': {'ObjectId|re|i': '^https://[a-z0-9-]+\\.sharepoint\\.com/(sites|teams)/[^/?]+/Shared( '
                            '|%20)Documents/[^?]+',
           'Operation': 'FileMalwareDetected',
           'Workload': 'SharePoint'},
 'T1601.002': {'ActiveImageSHA256|re': '^[a-fA-F0-9]{64}$',
               'ActiveImageVerification': 'digest_match',
               'ChangeApproval': 'unapproved',
               'DeviceName|re': '.+',
               'EventType': 'NetworkDeviceBoot',
               'MinimumRelease': 'below_floor',
               'ReleaseOrder': 'older'}}

prior = rows('attack/p2-58.csv','ID')
review = rows('attack/p2-55.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==55 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
            event[name.split('|')[0]]={'ObjectId|re|i':'https://example.sharepoint.com/sites/hr/Shared%20Documents/sample','ActionUrl|re|i':'https://example.org/','ActiveImageSHA256|re':'a'*64}.get(name,'sample')
            assert '/'+value.replace('/',r'\/')+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1080':{'Operation':'FileUploaded','Workload':'OneDrive','ObjectId':'https://example.sharepoint.com/personal/hr/Shared%20Documents/sample'},
              'T1056.003':{'ActionChanged':'false','DestinationApproval':'approved','InputType':'text','ActionUrl':'relative'},
              'T1601.002':{'ReleaseOrder':'newer','MinimumRelease':'compliant','ChangeApproval':'approved','ActiveImageSHA256':'a'*63}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('55 review decisions and three centralized selections checked')
