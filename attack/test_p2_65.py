"""Offline checks for the 65-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1499.001': {'AddressBinding': 'direct_linux_host',
               'AttackId|re': '.+',
               'EventType': 'ShieldAttackVector',
               'ResourceArn|re': '^arn:.+',
               'ResourceKind': 'elastic_ip',
               'TCPReqQFullDropDelta|re': '^[1-9][0-9]*$',
               'VectorType': 'SYN_FLOOD'},
 'T1499.002': {'AttackId|re': '.+',
               'EventType': 'ShieldAttackVector',
               'RejectedConnectionCount|re': '^[1-9][0-9]*$',
               'ResourceArn|re': '^arn:.+',
               'ResourceKind': 'application_load_balancer',
               'VectorType': 'REQUEST_FLOOD'},
 'T1598.001': {'ActionTrust': 'untrusted',
               'DeliveryAction': 'Delivered',
               'EventType': 'MessageEvents',
               'FormActionUrl|re': '^https?://[^/]+',
               'FormInput': 'password',
               'SenderScope': 'external',
               'TeamsMessageId|re': '.+',
               'ThreatTypes': 'Phish'},
 'T1598.002': {'ActionScope': 'external',
               'ActionTrust': 'untrusted',
               'AttachmentMime': 'text/html',
               'AttachmentSHA256|re': '^[a-fA-F0-9]{64}$',
               'Delivery': 'delivered',
               'Direction': 'inbound',
               'EventType': 'MailAttachmentAnalysis',
               'FormActionUrl|re': '^https?://[^/]+',
               'FormInput': 'password',
               'FormMethod': 'POST',
               'MessageId|re': '.+',
               'RecipientCount': '1'}}

prior = rows('attack/p2-69.csv','ID')
review = rows('attack/p2-65.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==65 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==4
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
    filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w|]+): (.+)$',sigma,re.M)}
    assert filters==fixtures[k]
    event={name.split('|')[0]:value for name,value in filters.items()}
    for name,value in filters.items():
        if '|re' in name:
            event[name.split('|')[0]]={'ResourceArn|re':'arn:sample','FormActionUrl|re':'https://example.org/','TCPReqQFullDropDelta|re':'1','RejectedConnectionCount|re':'10','AttachmentSHA256|re':'a'*64}.get(name,'sample')
            if name!='FormActionUrl|re':
                assert '/'+value+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1499.001':{'VectorType':'REQUEST_FLOOD','AddressBinding':'unknown','TCPReqQFullDropDelta':'0'},
              'T1499.002':{'VectorType':'SYN_FLOOD','RejectedConnectionCount':'0','ResourceKind':'elastic_ip'},
              'T1598.001':{'SenderScope':'internal','DeliveryAction':'Blocked','ActionTrust':'trusted','ThreatTypes':'Spam'},
              'T1598.002':{'Delivery':'blocked','RecipientCount':'2','ActionTrust':'trusted','FormInput':'text','AttachmentSHA256':'a'*63}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('65 review decisions and four centralized selections checked')
