"""Offline checks for the 59-ID review. Never execute event fragments."""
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


prior = rows('attack/p1-74.csv','ID')
review = rows('attack/p1-59.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 59 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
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
    'word_template_replace':['Copy-Item',r'\Downloads',r'-Destination C:\Microsoft\Templates\Normal.dotm',r'\Microsoft\Templates\Normal.dotm','-Force'],
    'startup_shortcut_shell':['CreateShortcut',r'\Start Menu\Programs\Startup','.lnk','.TargetPath','.Arguments','-EncodedCommand','.Save()'],
    'public_path_prepend':[' PATH C:\\Users\\Public\\sample;',r'C:\Users\Public',' /M'],
    'shell_exit_trap':[' -c ','trap ','/tmp/','curl ','https://',' EXIT'],
    'temporary_dylib_insert':[' /tmp/sample.dylib ','/Applications/','.app/Contents/MacOS/'],
}
central = {
    'remote_com_shell':['$host, $pid over 2m after $rpc','$rpc and $child','%completed_remote_mmc_activations','%approved_com_clients'],
    'unmanaged_remote_console':['$asset over 30m after $device','$device and $session','%verified_remote_kvm_attachments','%established_external_console_sessions'],
    'external_sftp_delivery':['%completed_sftp_public_key_exchange','%sensitive_unmanaged_upload_policies','%approved_sftp_partners','sent_bytes >= 1048576'],
    'chat_secret_reads':['%confirmed_message_reads','%chat_credential_classifiers','count_distinct($e.target.resource.name)','count_distinct($e.network.session_id)','$messages >= 5 and $conversations >= 2'],
}
selected={r['Family']:k for k,r in review.items() if r['Disposition']=='Added'}
assert set(selected)=={'audit_'+n for n in examples.keys() | central.keys()}
for name,key in selected.items():
    entry=families[name]
    y=(root/entry['YARA-L']).read_text(encoding='utf8')
    short=name.removeprefix('audit_')
    if short in central:
        assert not entry['CQL'] and not entry['S1QL']
        assert all(term in y for term in central[short]), name
        assert 'action = "ALLOW"' in y
        if short=='remote_com_shell':
            assert y.count('hostname = $host') == y.count('process.pid = $pid') == 2
        if short=='unmanaged_remote_console':
            assert y.count('asset_id = $asset') == 2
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
    if short=='public_path_prepend':
        assert not re.search(patterns[0],r' PATH C:\Windows;C:\Users\Public\sample;',re.I)
    if short=='word_template_replace':
        assert not re.search(patterns[2],r'-Destination C:\Backup\Normal.dotm',re.I)
print('59 P1 decisions, five endpoint pairs and four central selections checked')
