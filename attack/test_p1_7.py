"""Offline checks for the 7-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-9.csv','ID')
review = rows('attack/p1-7.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 7 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'T1137.003': ['%outlook_form_auditors','%committed_form_publications','%form_handler_process_actions','not $e.target.file.sha256 in %approved_form_hashes','$mailbox, $form, $digest'],
    'T1685.007': ['%defense_input_scanners','%indirect_injection_findings','%defense_workflow_auditors','%terminal_required_check_omissions','%autonomous_defense_apps','$scan.security_result.action = "ALLOW"','$scan and $audit','$run, $digest over 30m after $scan','$audit.metadata.event_timestamp.seconds > $scan.metadata.event_timestamp.seconds']
}
assert set(cases)=={k for k,r in review.items() if r['Family']}
for k,tokens in cases.items():
    rule = families[review[k]['Family']]
    assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
    body = (root/rule['YARA-L']).read_text(encoding='utf8')
    assert all(token in body for token in tokens)
    if k=='T1685.007':
        for actor in ('$scan','$audit'):
            assert actor+'.target.resource.name = $run' in body
            assert actor+'.target.file.sha256 = $digest' in body
print('Seven decisions and two central selections verified')
