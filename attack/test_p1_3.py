"""Offline checks for the 3-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-5.csv','ID')
review = rows('attack/p1-3.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 3 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'T1055.014': ['%successful_ptrace_poke_operations','not $page.target.file.sha256 in %trusted_vdso_hashes','$poke and $page','5m after $poke','%vdso_executable_snapshots'],
    'T1185': ['%authenticated_browser_activity','%protected_browser_apps','$web.network.session_id != ""','$thread.metadata.product_event_type = "8"','$web and $thread','5m after $web'],
    'T1685.003': ['%defender_active_required_hosts','%defender_ui_protected_readings','$before_state and $ui and $after_state','15m after $before_state']
}
assert set(cases)==set(review)
for k,tokens in cases.items():
    rule = families[review[k]['Family']]
    assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
    body = (root/rule['YARA-L']).read_text(encoding='utf8')
    assert all(token in body for token in tokens)
    assert body.count('principal.hostname = $host') == (3 if k=='T1685.003' else 2)
    assert body.count('event_timestamp.seconds >') == (2 if k=='T1685.003' else 1)
    if k=='T1055.014':
        assert body.count('target.resource.name = "[vdso]"')==2
        assert body.count('product_specific_process_id = $victim')==2
    elif k=='T1185':
        assert body.count('product_specific_process_id = $browser')==2
        browser,source = [re.compile(x,re.I) for x in re.findall(r'full_path = /(.+)/ nocase',body)]
        assert browser.search(r'C:\Apps\chrome.exe') and not browser.search(r'C:\Apps\other.exe')
        assert source.search(r'C:\Windows\Temp\sample.exe') and not source.search(r'C:\Windows\System32\sample.exe')
    else:
        assert body.count('in %defender_inactive_readings')==2
print('Three conditional P1 mappings verified')
