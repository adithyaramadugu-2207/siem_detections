"""Offline checks for the 50-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-59.csv','ID')
review = rows('attack/p1-50.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 50 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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



examples = {
    'proc_memory_write':[' of=/proc/123/mem ',' if=/tmp/example'],
    'outlook_remote_homepage':[' add ',r'\Microsoft\Office',r'\Outlook\WebView\Inbox','/v URL ','/d http://example.invalid'],
    'temporary_app_signing':['--force','--sign','Developer ID Application:','/tmp/sample.app'],
    'untrusted_installer_package':['-allowUntrusted',' -pkg /tmp/sample.pkg',' -target /'],
    'scripted_terminal_input':['System Events','keystroke','Terminal','curl ','https://'],
}
central = {
    'replaced_image_control_channel':['"WINDOWS_SYSMON"','"25"','"Image is replaced"','$host, $guid over 10m after $image','%confirmed_c2_rules','$image and $flow','sent_bytes > 0'],
    'unexpected_saml_signer':['%successful_signed_saml_logins','%privileged_saml_users','%protected_saml_apps','not $e.target.resource.name in %authorized_saml_signers'],
}
selected={r['Family']:k for k,r in review.items() if r['Disposition']=='Added'}
assert set(selected)=={'detect_'+n for n in examples.keys() | central.keys()}
for name,key in selected.items():
    entry=families[name]
    y=(root/entry['YARA-L']).read_text(encoding='utf8')
    short=name.removeprefix('detect_')
    if short in central:
        assert not entry['CQL'] and not entry['S1QL']
        assert all(term in y for term in central[short]), name
        assert 'action = "ALLOW"' in y
        if short=='replaced_image_control_channel':
            assert y.count('hostname = $host') == y.count('product_specific_process_id = $guid') == 2
        else:
            fingerprint = re.search(r'resource.name = /(.+)/',y)[1]
            assert re.fullmatch(fingerprint,'a'*64) and not re.fullmatch(fingerprint,'unknown')
        continue
    c = (root / entry['CQL']).read_text(encoding='utf8')
    s = (root / entry['S1QL']).read_text(encoding='utf8')
    patterns = re.findall(r'(?m)^    \$e.target.process.command_line = /(.+)/ nocase', y)
    assert patterns == re.findall(r'CommandLine=/(.+)/i', c)
    assert len(patterns) == len(examples[short])
    for pat, sample in zip(patterns, examples[short]):
        assert re.search(pat, sample, re.I) and not re.search(pat, 'neutral', re.I), (name, pat)
    image = re.search(r'TgtProcName = "([^"]+)"', s)[1]
    for pat in (re.search(r'full_path = /(.+)/ nocase', y)[1], re.search(r'ImageFileName=/(.+)/i', c)[1]):
        assert re.search(pat, image) and not re.search(pat, 'other'+image)
    fragments = ''.join(examples[short]).lower()
    literals = re.findall(r'AND TgtProcCmdLine ContainsCIS "([^"]+)"', s)
    assert literals and all(term.lower() in fragments for term in literals), name
    if short=='proc_memory_write':
        assert not re.search(patterns[0], ' if=/proc/123/mem ')
        assert not re.search(patterns[0], ' of=/proc/self/mem ')
    if short=='temporary_app_signing':
        assert not re.search(patterns[-1], '/Applications/sample.app')
print('50 decisions, five endpoint pairs and two central rules checked')
