"""Offline checks for the 31-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1565.002': {'DigestChanged': 'true',
               'EventType': 'BoundaryComparison',
               'Immutable': 'true',
               'Kind': 'file',
               'ObjectId|re': '.+',
               'Result': 'accepted',
               'TransferId|re': '.+',
               'TransformPolicy': 'none'},
 'T1659': {'DigestChanged': 'true',
           'EventType': 'BoundaryComparison',
           'Kind': 'html',
           'NewMaliciousScript': 'true',
           'ObjectId|re': '.+',
           'Result': 'delivered',
           'TransferId|re': '.+',
           'TransformPolicy': 'none'}}

prior = rows('attack/p2-33.csv','ID')
review = rows('attack/p2-31.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==31 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
assert len(fixtures)==2
assert set(fixtures)=={k for k,r in review.items() if r['Family']}


if __package__:
    from .boundary_pairs import compare
else:
    from boundary_pairs import compare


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
    a=dict(Tenant='test',TransferId='one',ObjectId='item',Revision='v1',Complete=True,
           TransformPolicy='none',Side='send',Sensor='up',Timestamp=1,Digest='a'*64)
    if k=='T1659':
        a.update(Kind='html',Scripts=[])
        extra=dict(Scripts=['c'*64],MaliciousScripts=['c'*64],Result='delivered')
    else:
        a.update(Kind='file',Immutable=True)
        extra=dict(Result='accepted')
    dest=dict(a,**extra)
    dest.update(Side='receive',Sensor='down',Digest='b'*64,Timestamp=301)
    result,=compare([dest,a])
    for field,value in filters.items():
        name,_,op=field.partition('|')
        if op:
            assert re.fullmatch(value,result[name])
        else:
            assert result[name]==value and '"'+value+'"' in y
    assert not list(compare([a,dest,dest]))
    for change in [dict(Tenant='other'),dict(Timestamp=302),dict(Timestamp=0),dict(Sensor='up'),
                   dict(Revision='v2'),dict(Digest='a'*64),dict(Result='blocked'),dict(Complete=False),
                   dict(TransformPolicy='approved'),dict(Digest='bad')]:
        assert not list(compare([a,dict(dest,**change)]))
    if k=='T1659':
        assert not list(compare([dict(a,Scripts=['c'*64]),dest]))
        assert not list(compare([a,dict(dest,MaliciousScripts=[])]))
    else:
        assert not list(compare([a,dict(dest,Immutable=False)]))
print('31 decisions and both boundary comparisons checked')
