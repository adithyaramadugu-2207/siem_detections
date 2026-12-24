"""Offline checks for the 37-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1036.006': {'Image|contains': '/Downloads/',
               'Image|endswith': '.pdf ',
               'Image|startswith': '/Users/'},
 'T1205.001': {'DestinationIp|re': '.+',
               'DestinationPort|exists': True,
               'DistinctIntermediatePorts': '3',
               'EventType': 'FirewallPortSequence',
               'FinalAction': 'ALLOW',
               'PriorAction': 'BLOCK',
               'SourceIp|re': '.+',
               'Window': '60s'}}

prior = rows('attack/p2-40.csv','ID')
review = rows('attack/p2-37.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==37 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==2
assert set(fixtures)=={k for k,r in review.items() if r['Family']}


if __package__:
    from .firewall_sequence import sequences
else:
    from firewall_sequence import sequences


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
    if k=='T1036.006':
        c,dv=[(root/f[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        pat=re.search(r'full_path = /(.+)/ nocase',y)[1]
        assert pat==re.search(r'ImageFileName=/(.+)/i',c)[1]
        assert 'event_platform=Mac' in c and 'EndsWithCIS ".pdf "' in dv
        for value in filters.values():
            assert '"'+value+'"' in dv
        for name,hit in [('invoice.pdf ',True),('file.PDF ',True),('file.pdf',False),('file.pdf  ',False),('file.pdf .app',False)]:
            path='/Users/example/Downloads/'+name
            assert bool(re.search(pat,path,re.I))==hit
            assert path.lower().endswith(filters['Image|endswith'])==hit
        assert not re.search(pat,'/tmp/report.pdf ')
        continue
    assert not f['CQL'] and not f['S1QL']
    events=[dict(Timestamp=i*15,Sensor='fw',SourceIp='192.0.2.1',DestinationIp='192.0.2.2',
                 Protocol='TCP',DestinationPort=p,Action='ALLOW' if i==4 else 'BLOCK')
            for i,p in enumerate([10001,10002,10003,10004,10001])]
    result,=sequences(events)
    for field,value in filters.items():
        if '|' in field:
            assert result[field.split('|')[0]]
        else:
            assert result[field]==value and '"'+value+'"' in y
    for i,change in [(4,dict(Timestamp=61)),(4,dict(DestinationPort=10002)),(1,dict(Sensor='other')),
                     (2,dict(SourceIp='192.0.2.3')),(1,dict(Action='ALLOW')),(2,dict(Protocol='UDP')),
                     (3,dict(DestinationPort=10003)),(3,dict(Timestamp=30))]:
        sample=events.copy()
        sample[i]={**sample[i],**change}
        assert not list(sequences(sample))
print('37 decisions, macOS translations and firewall sequence controls checked')
