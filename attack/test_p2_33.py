"""Offline checks for the 33-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1102.003': {'ActiveMinutes|re': '^([5-9]|10)$',
               'Client|re': '.+',
               'EventType': 'ServiceReadWindow',
               'OtherRequests': '0',
               'RepeatedReads': 'true',
               'Role': 'confirmed_tasking',
               'Service|re': '.+'},
 'T1496.002': {'ActiveMinutes|re': '^([5-9]|10)$',
               'Approval': 'unapproved',
               'BidirectionalVolume': 'high',
               'Client|re': '.+',
               'EventType': 'RelayTrafficWindow',
               'Role': 'residential_relay',
               'Service|re': '.+'}}

prior = rows('attack/p2-35.csv','ID')
review = rows('attack/p2-33.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==33 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==2
assert set(fixtures)=={k for k,r in review.items() if r['Family']}


if __package__:
    from .proxy_windows import aggregate, LIMIT
else:
    from proxy_windows import aggregate, LIMIT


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
    base=dict(Client='client',Service='service.example')
    if k=='T1102.003':
        base.update(Kind='http',Method='GET',Status=200,RequestBodyBytes=0,ResponseBodyBytes=100,
                    Role='confirmed_tasking',ResourceId='opaque')
        changes=[dict(Status=403),dict(ResourceId='different'),dict(ResponseBodyBytes=0),dict(Role='unknown')]
    else:
        base.update(Kind='flow',Role='residential_relay',Approval='unapproved',
                    SentBytes=LIMIT//5,ReceivedBytes=LIMIT//5)
        changes=[dict(SentBytes=LIMIT//5-1),dict(ReceivedBytes=0),dict(Approval='approved'),dict(Role='unknown')]
    events=[dict(base,Timestamp=i*60) for i in range(5)]
    result,=aggregate(events,0)
    for field,value in filters.items():
        name,_,op=field.partition('|')
        if op:
            assert re.fullmatch(value,result[name])
        else:
            assert result[name]==value and '"'+value+'"' in y
    for change in changes+[dict(Client='other'),dict(Service='other'),dict(Timestamp=60)]:
        assert not list(aggregate([dict(events[0],**change)]+events[1:],0))
    if k=='T1102.003':
        for extra in [dict(Method='POST'),dict(RequestBodyBytes=1),dict(Kind='unknown')]:
            assert not list(aggregate(events+[dict(events[0],**extra)],0))
    try:
        list(aggregate(events+[dict(base,Timestamp=600)],0))
    except ValueError:
        pass
    else:
        raise AssertionError('Mixed windows accepted')
print('33 decisions and both proxy window controls checked')
