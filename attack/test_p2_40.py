"""Offline checks for the 40-ID P2 review. Never execute event fragments."""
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


fixtures = {'T1036.012': {'ApprovedAutomation': 'false',
               'BotScore': '1',
               'ClientIP|re': '.+',
               'ClientRequestMethod': 'POST',
               'DetectionReason': 'browser_header_order_mismatch',
               'EventType': 'EdgeRequest',
               'RayID|re': '.+',
               'RouteClass': 'login'},
 'T1204.003': {'ActorId|re': '.+',
               'ApiAction': 'RunTask',
               'ContainerStatus': 'RUNNING',
               'EventType': 'EcsContainerStart',
               'ImageDigest|re': '^sha256:[a-f0-9]{64}$',
               'ImageVerdict': 'malicious',
               'Initiator': 'interactive_user',
               'TaskArn|re': '.+'},
 'T1204.005': {'ActorId|re': '.+',
               'ArtifactVerdict': 'malicious',
               'EventType': 'WorkflowPackageInstall',
               'Initiator': 'interactive_user',
               'InputMatch': 'exact',
               'InstallResult': 'installed',
               'PackageType': 'wheel',
               'Requested': 'true',
               'RunId|re': '.+',
               'Trigger': 'workflow_dispatch',
               'WheelSHA256|re': '^[a-f0-9]{64}$'}}

prior = rows('attack/p2-43.csv','ID')
review = rows('attack/p2-40.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
assert len(review)==40 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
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

    y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
    assert 'attack.'+k.lower() in sigma
    filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
    assert filters==fixtures[k]
    assert not f['CQL'] and not f['S1QL']
    event={name.split('|')[0]:value for name,value in filters.items()}
    for name,value in filters.items():
        if '|re' in name:
            event[name.split('|')[0]]={'ImageDigest|re':'sha256:'+'a'*64,'WheelSHA256|re':'b'*64}.get(name,'sample')
            assert '/'+value.replace('/',r'\/')+'/' in y
        else:
            assert '"'+value+'"' in y
    assert matches(filters,event)
    for field in event:
        assert not matches(filters,{a:b for a,b in event.items() if a!=field})
    controls={'T1204.003':{'ApiAction':'CreateService','ContainerStatus':'PENDING','ImageVerdict':'unknown','ImageDigest':'latest','Initiator':'automation'},
              'T1204.005':{'InputMatch':'unknown','Requested':'false','InstallResult':'dry_run','WheelSHA256':'a'*63,'ArtifactVerdict':'vulnerable'},
              'T1036.012':{'BotScore':'0','DetectionReason':'other','ApprovedAutomation':'true','ClientRequestMethod':'GET'}}
    for field,value in controls[k].items():
        assert not matches(filters,{**event,field:value})
print('40 review decisions and three centralized selections checked')
