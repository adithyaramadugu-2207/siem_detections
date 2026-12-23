"""Offline checks for the 5-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-7.csv','ID')
review = rows('attack/p1-5.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 5 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'T1697': ['%identity_incident_sources','%confirmed_account_compromises','%workspace_asp_collectors','%new_used_asp_events','$account over 24h after $incident','$asp.metadata.event_timestamp.seconds > $incident.metadata.event_timestamp.seconds','$incident and $asp'],
    'T1563.001': ['%ssh_channel_auditors','%accepted_ssh_mux_sessions','%protected_ssh_master_owners','$e.principal.user.userid != $e.target.user.userid','$e.network.session_id = $session','$host, $caller, $owner, $session']
}
assert set(cases)=={k for k,r in review.items() if r['Family']}
for k,tokens in cases.items():
    rule = families[review[k]['Family']]
    assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
    body = (root/rule['YARA-L']).read_text(encoding='utf8')
    assert all(token in body for token in tokens)
    if k=='T1697':
        assert body.count('target.user.userid = $account')==2
print('Five decisions and two central selections verified')
