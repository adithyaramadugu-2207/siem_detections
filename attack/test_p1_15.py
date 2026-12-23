"""Offline checks for the 15-ID review. Never execute event fragments."""
import csv
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def rows(name, key):
    with (root / name).open(encoding='utf8') as f:
        records = list(csv.DictReader(f))
    index = {r[key]: r for r in records}
    assert len(records) == len(index)
    return index


import json


prior = rows('attack/p1-17.csv','ID')
review = rows('attack/p1-15.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 15 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
for k,r in review.items():
    assert r['Decision'] and r['Technique'] == matrix[k]['Name']
    if r['Disposition']=='Deferred':
        assert not r['Family']
        if matrix[k]['Repository coverage']=='None':
            assert r['Decision'] in matrix[k]['Review']
    else:
        assert r['Family'] in entries[k]['comment']
        assert r['Visibility'] == families[r['Family']]['Visibility']
        assert r['Family'] in matrix[k][r['Visibility']+' families'].split(', ')



cases = {
    'T1556.001': ('Suspected skeleton key attack (encryption downgrade)', 'mdi_domain_controllers'),
    'T1558.002': ('Suspicious Kerberos authentication (AP-REQ)', 'mdi_sensitive_services')
}
assert set(cases) == {k for k,r in review.items() if r['Family']}
for k,(title,inventory) in cases.items():
    rule = families[review[k]['Family']]
    assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
    events = (root/rule['YARA-L']).read_text(encoding='utf8').split('events:')[1].split('match:')[0]
    assert f'$e.security_result.rule_name = "{title}" nocase' in events
    assert f'$e.target.hostname in %{inventory}' in events
    assert 'product_name in %mdi_alert_products' in events
    assert 'product_event_type in %mdi_alert_types' in events
    assert 'metadata.product_log_id = $alert' in events
print('15 decisions and two SIEM-only alert selections verified')
