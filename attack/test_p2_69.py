"""Offline checks for the 69-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1498.002': {'AttackId|re': '.+',
               'EventType': 'ShieldAttackVector',
               'ResourceArn|re': '^arn:.+',
               'VectorType': 'DNS_REFLECTION'},
 'T1499.003': {'AttackId|re': '.+',
               'EventType': 'ShieldAttackVector',
               'ResourceArn|re': '^arn:.+',
               'RouteCost': 'high',
               'RouteRate': 'surge',
               'VectorType': 'REQUEST_FLOOD',
               'WorkerPool': 'saturated'},
 'T1568.001': {'ChangedSets|re': '^([4-9]|[1-9][0-9]+)$',
               'DistinctASNs|re': '^([5-9]|[1-9][0-9]+)$',
               'DistinctIPs|re': '^([2-9][0-9]|[1-9][0-9]{2,})$',
               'EventType': 'DnsAnswerWindow',
               'MaxTTL|re': '^([1-9]|[1-5][0-9]|60)$',
               'ProviderClass': 'non_cdn',
               'QueryName|re': '.+',
               'RecordType': 'A',
               'Window': '10m'},
 'T1598.003': {'ActionDomain': 'different_registered_domain',
               'ActionTrust': 'untrusted',
               'Delivery': 'delivered',
               'Direction': 'inbound',
               'EventType': 'MailLinkAnalysis',
               'FormInput': 'password',
               'FormMethod': 'POST',
               'LandingUrl|re': '^https?://[^/]+',
               'MessageId|re': '.+',
               'RecipientCount': '1'}}

prior = rows('attack/p2-73.csv','ID')
review = rows('attack/p2-69.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==69 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
            event[name.split('|')[0]]={'ResourceArn|re':'arn:sample','LandingUrl|re':'https://example.org/','DistinctIPs|re':'20','DistinctASNs|re':'5','MaxTTL|re':'60','ChangedSets|re':'4'}.get(name,'sample')
            if k=='T1568.001':
                assert '/'+value+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1498.002':{'VectorType':'REQUEST_FLOOD','ResourceArn':'unknown'},
              'T1499.003':{'VectorType':'DNS_REFLECTION','RouteRate':'normal','WorkerPool':'healthy','RouteCost':'low'},
              'T1568.001':{'MaxTTL':'61','DistinctIPs':'19','DistinctASNs':'4','ChangedSets':'3','ProviderClass':'cdn'},
              'T1598.003':{'Delivery':'blocked','RecipientCount':'2','ActionTrust':'trusted','FormInput':'text'}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('69 review decisions and four centralized selections checked')
