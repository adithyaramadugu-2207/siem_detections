"""Offline checks for the 73-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1027.012': {'ChildAction': 'download',
               'ChildFormat': 'PE',
               'ChildOrigin': 'IconLocation',
               'ChildSHA256|re': '^[a-fA-F0-9]{64}$',
               'EventType': 'InboundAttachmentDetonation',
               'IconLocation|re': '^https?://[^/]+',
               'ParentFormat': 'LNK'},
 'T1090.004': {'AuthorityVerdict': 'malicious',
               'Authority|re': '^[a-z0-9.-]+$',
               'ClientIp|re': '.+',
               'ConnectionReuse': 'false',
               'EventType': 'DecryptedCdnRequest',
               'NameRelation': 'different_registered_domains',
               'SNI|re': '.+',
               'SniTrust': 'trusted',
               'StatusClass': '2xx'},
 'T1213.001': {'ActorId|re': '.+',
               'EventType': 'Space export',
               'ExportApproval': 'unapproved',
               'SpaceKey|re': '.+',
               'SpaceSensitivity': 'restricted'},
 'T1684.001': {'DeliveryAction': 'Delivered',
               'DeliveryLocation': 'Inbox/folder',
               'DetectionMethod': 'Impersonation user',
               'EmailDirection': 'Inbound',
               'EventType': 'EmailEvents',
               'NetworkMessageId|re': '.+',
               'RecipientEmailAddress|re': '.+',
               'ThreatTypes': 'Phish'}}

prior = rows('attack/p2-78.csv','ID')
review = rows('attack/p2-73.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==73 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
            event[name.split('|')[0]]={'ChildSHA256|re':'a'*64,'IconLocation|re':'https://example.org/icon','Authority|re':'example.org'}.get(name,'sample')
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1027.012':{'ChildFormat':'PNG','ChildOrigin':'LinkTarget','IconLocation':'local.ico'},
              'T1090.004':{'ConnectionReuse':'true','StatusClass':'4xx','AuthorityVerdict':'unknown'},
              'T1213.001':{'ExportApproval':'approved','SpaceSensitivity':'public'},
              'T1684.001':{'DeliveryAction':'Blocked','DeliveryLocation':'Quarantine'}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('73 review decisions and four centralized selections checked')
