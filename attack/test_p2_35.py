"""Offline checks for the 35-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1008': {'Confidence': 'high',
           'DistinctDomains': 'true',
           'EventType': 'ProxyChannelPair',
           'FirstAction': 'BLOCK',
           'FirstRole': 'tasking',
           'NextAction': 'ALLOW',
           'NextResult': '2xx',
           'NextRole': 'tasking'},
 'T1104': {'Confidence': 'high',
           'DistinctDomains': 'true',
           'EventType': 'ProxyChannelPair',
           'FirstAction': 'ALLOW',
           'FirstResult': '2xx',
           'FirstRole': 'bootstrap',
           'NextAction': 'ALLOW',
           'NextResult': '2xx',
           'NextRole': 'tasking'}}

prior = rows('attack/p2-37.csv','ID')
review = rows('attack/p2-35.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==35 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==2
assert set(fixtures)=={k for k,r in review.items() if r['Family']}


if __package__:
    from .proxy_channels import pairs
else:
    from proxy_channels import pairs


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
    assert not f['CQL'] and not f['S1QL']
    assert 'over 5m after $first' in y and '$first.target.hostname != $next_event.target.hostname' in y
    assert '$first.metadata.event_timestamp.seconds < $next_event.metadata.event_timestamp.seconds' in y
    role,action=('tasking','BLOCK') if k=='T1008' else ('bootstrap','ALLOW')
    assert f'$first.additional.fields["Role"] = "{role}"' in y
    assert f'$first.security_result.action = "{action}"' in y
    first=dict(EventType='ProxyCampaignHit',Timestamp=1,Client='test',Campaign='sample',
               Domain='a.example',Role=role,Action=action,Status=200,Confidence='high')
    second=dict(first,Timestamp=301,Role='tasking',Action='ALLOW',Domain='b.example')
    result,=pairs([first,second])
    assert all(result[key]==value for key,value in filters.items())
    for change in (dict(Timestamp=302),dict(Timestamp=1),dict(Client='other'),dict(Campaign='other'),
                   dict(Confidence='low'),dict(Domain='A.EXAMPLE.'),dict(Status=302),dict(Status=None),
                   dict(Action='BLOCK'),dict(Role='bootstrap')):
        assert not list(pairs([first,dict(second,**change)]))
    if action=='ALLOW':
        assert not list(pairs([dict(first,Status=500),second]))
    try:
        list(pairs([second,first]))
    except ValueError:
        pass
    else:
        raise AssertionError('Unsorted input accepted')
print('35 decisions and both proxy channel sequences checked')
