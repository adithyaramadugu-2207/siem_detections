"""Offline checks for the 46-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1495': {'BootOutcome': 'halted',
           'ChangeApproval': 'unapproved',
           'Component': 'BIOS',
           'DeviceName|re': '.+',
           'EventType': 'FirmwareBootSequence',
           'NextBootIntegrity': 'failed',
           'WriteResult': 'completed'},
 'T1598.004': {'CallId|re': '.+',
               'CallStatus': 'answered',
               'CallerClaim': 'IT_support',
               'Direction': 'inbound',
               'EventType': 'VerifiedCallReport',
               'Exercise': 'false',
               'RequestedData': 'verification_code',
               'SupportConfirmation': 'denied'},
 'T1657': {'BankAgeMinutes|re': '^([1-9]|[1-5][0-9]|60)$',
           'BankEvent': 'account.external_account.created',
           'BeneficiaryApproval': 'unapproved',
           'ConnectedAccountId|re': '.+',
           'DestinationType': 'bank_account',
           'EventType': 'payout.paid',
           'PayoutId|re': '.+',
           'automatic': 'false',
           'livemode': 'true'}}

prior = rows('attack/p2-49.csv','ID')
review = rows('attack/p2-46.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==46 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
            event[name.split('|')[0]]='60' if name=='BankAgeMinutes|re' else 'sample'
            assert '/'+value.replace('/',r'\/')+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1495':{'WriteResult':'attempted','NextBootIntegrity':'unknown','BootOutcome':'recovered','ChangeApproval':'approved'},
              'T1598.004':{'CallStatus':'missed','Direction':'outbound','SupportConfirmation':'unknown','Exercise':'true','RequestedData':'none'},
              'T1657':{'BankAgeMinutes':'61','automatic':'true','livemode':'false','BeneficiaryApproval':'approved','EventType':'payout.failed'}}
    if k=='T1657':
        assert matches(filters,{**event,'BankAgeMinutes':'1'})
        assert not matches(filters,{**event,'BankAgeMinutes':'0'})
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('46 review decisions and three centralized selections checked')
