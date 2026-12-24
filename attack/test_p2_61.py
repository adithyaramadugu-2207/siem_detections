"""Offline checks for the 61-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1036.001': {'AttachmentFormat': 'PE',
               'AttachmentSHA256|re': '^[a-fA-F0-9]{64}$',
               'Delivery': 'delivered',
               'Direction': 'inbound',
               'EventType': 'MailAttachmentAnalysis',
               'MessageId|re': '.+',
               'PublisherClaim': 'allowlisted',
               'SignatureStatus': 'HashMismatch',
               'SignatureType': 'embedded'},
 'T1538': {'ReadResult': 'success',
           'eventName': 'GetDashboard',
           'eventSource': 'monitoring.amazonaws.com',
           'requestParameters.dashboardName|re': '.+',
           'sessionCredentialFromConsole': 'true',
           'userIdentity.arn|re': '^arn:aws:iam::[0-9]{12}:root$',
           'userIdentity.type': 'Root'},
 'T1557.004': {'AssociationResult': 'success',
               'BSSID|re': '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$',
               'BssidApproval': 'unauthorized',
               'ClientInventory': 'managed',
               'ClientMac|re': '.+',
               'EventType': 'WirelessAssociation',
               'ExpectedSecurity': 'enterprise',
               'ObservedSecurity': 'open',
               'SSID|re': '.+'}}

prior = rows('attack/p2-65.csv','ID')
review = rows('attack/p2-61.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==61 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==3
assert set(fixtures)=={k for k,r in review.items() if r['Family']}


def matches(filters, event):
    for field,value in filters.items():
        key,_,op=field.partition('|')
        if key not in event:
            return False
        if op=='re':
            if not re.search(value,event[key]):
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
            event[name.split('|')[0]]={'BSSID|re':'02:00:00:00:00:01','userIdentity.arn|re':'arn:aws:iam::123456789012:root','AttachmentSHA256|re':'a'*64}.get(name,'sample')
            if value!='.+':
                assert '/'+value+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1036.001':{'Delivery':'blocked','SignatureStatus':'Valid','AttachmentSHA256':'a'*63,'PublisherClaim':'unknown'},
              'T1557.004':{'AssociationResult':'probe','BssidApproval':'authorized','ObservedSecurity':'enterprise','BSSID':'invalid'},
              'T1538':{'ReadResult':'failure','sessionCredentialFromConsole':'false','eventSource':'cloudtrail.amazonaws.com','userIdentity.type':'IAMUser','userIdentity.arn':'arn:aws:iam::123456789012:user/example'}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('61 review decisions and three centralized selections checked')
