"""Offline checks for the 58-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1491.002': {'BaselineMatch': 'false',
               'ChangeApproval': 'unapproved',
               'EventType': 'PublicPageComparison',
               'Headline|re': '^(hacked|defaced|owned) by .+',
               'Hostname|re': '.+',
               'PageRole': 'homepage',
               'ProbeAgreement': 'independent_match',
               'ResponseStatus': '200',
               'VisibleTextHash|re': '^[a-f0-9]{64}$'},
 'T1602.001': {'EventType': 'SnmpSession',
               'ManagerApproval': 'unapproved',
               'TargetClass': 'network_device',
               'get_bulk_requests|re': '^[1-9][0-9]+$',
               'get_responses|re': '^[1-9][0-9]{3,}$',
               'id.orig_h|re': '.+',
               'id.resp_h|re': '.+'},
 'T1677': {'BuildScript': 'modified_in_pr',
           'CheckoutRevision': 'pr_head',
           'ContentsPermission': 'write',
           'EventType': 'ActionsJobExecution',
           'Repository|re': '.+',
           'ReviewState': 'unapproved',
           'RunId|re': '^[1-9][0-9]*$',
           'ScriptExecution': 'observed',
           'SourceTrust': 'untrusted_fork',
           'Trigger': 'pull_request_target'}}

prior = rows('attack/p2-61.csv','ID')
review = rows('attack/p2-58.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==58 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
            event[name.split('|')[0]]={'get_bulk_requests|re':'10','get_responses|re':'1000','RunId|re':'1234','Headline|re':'defaced by example','VisibleTextHash|re':'a'*64}.get(name,'sample')
            if value!='.+':
                assert '/'+value+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1602.001':{'ManagerApproval':'approved','get_bulk_requests':'9','get_responses':'999','TargetClass':'unknown'},
              'T1677':{'ReviewState':'approved','ContentsPermission':'read','CheckoutRevision':'base','ScriptExecution':'skipped','SourceTrust':'trusted'},
              'T1491.002':{'ResponseStatus':'503','ProbeAgreement':'disagree','ChangeApproval':'approved','VisibleTextHash':'a'*63,'Headline':'maintenance'}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('58 review decisions and three centralized selections checked')
