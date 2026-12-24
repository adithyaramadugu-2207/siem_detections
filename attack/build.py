"""Rebuild the repository-wide ATT&CK exports using only the Python standard library."""
import argparse
import csv
import io
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / 'kill-chain'
AUDIT = ROOT / 'attack'
check = argparse.ArgumentParser()
check.add_argument('--check', action='store_true')
check = check.parse_args().check

def emit(path, body):
    if check:
        if not path.exists() or path.read_text(encoding='utf8') != body:
            raise SystemExit(f'Stale output: {path.name}')
    else:
        path.write_text(body, encoding='utf8', newline='\n')

def table(path, rows):
    data = io.StringIO()
    csv.writer(data, lineterminator='\n').writerows(rows)
    emit(path, data.getvalue())

def read_rows(path):
    with path.open(encoding='utf8') as f:
        return list(csv.DictReader(f))

# The frozen pack includes every active Enterprise v20.1 technique and its official tactics.
catalog = {r['ATT&CK 20.1 ID']: r for r in read_rows(PACK / 'pack-coverage.csv')}
assert len(catalog) == 706
pack = {r['rule']: r for r in read_rows(PACK / 'inventory.csv')}
roots = [('google-secops-yaral', 'yaral'), ('crowdstrike-cql', 'cql'), ('sentinelone-dv', 's1ql')]
families = {}
mapped = defaultdict(lambda: defaultdict(list))
platform = defaultdict(lambda: defaultdict(set))
manifest = [['Family','Category','Visibility','Enterprise IDs','Sigma','YARA-L','CQL','S1QL','Signal']]
for folder, ext in roots:
    for p in sorted((ROOT / folder).rglob('*.' + ext)):
        name = p.stem
        text = p.read_text(encoding='utf8')
        head = text.split('\n\n',1)[0]
        if name in pack:
            info = pack[name]
            ids = [re.match(r'T\d+(?:\.\d+)?', info['subtechnique'] if info['subtechnique'] != 'Parent only' else info['technique'])[0]]
            status = info['visibility']
            assert ids[0] in head and status in head, name
        else:
            label = re.search(r'^// MITRE ATT&CK: (.+)$', head, re.M)
            grade = re.search(r'^// Enterprise visibility: (Direct|Partial|Context)$', head, re.M)
            assert label and grade, p
            status = grade[1]
            ids = [] if label[1]=='Unmapped' else label[1].split(', ')
            assert (status=='Context') == (not ids), p
        assert set(ids) <= catalog.keys(), p
        if ext == 'yaral':
            assert name not in families, p
            families[name] = [p.parent.name, status, ids, {}, head.splitlines()[0].removeprefix('// Description: ')]
            meta = text.split('  events:')[0].split('  meta:')[1]
            parsed = re.findall(r'mitre_attack_technique = "([^"]+)"',meta)
            assert parsed == ([', '.join(ids)] if ids else []), name
            expected = {item for k in ids for item in catalog[k]['Tactics'].split(', ')}
            tags = re.findall(r'mitre_attack_tactic = "([^"]+)"',meta)
            assert set(tags[0].split(', ') if tags else []) == expected, name
            for k in ids:
                mapped[k][status].append(name)
        assert families[name][0] == p.parent.name, p
        families[name][3][ext] = p.relative_to(ROOT).as_posix()
        for k in ids:
            platform[k][ext].add(name)
assert set(pack) <= families.keys()
for name,(category,status,ids,paths,signal) in sorted(families.items()):
    assert ('cql' in paths)==('s1ql' in paths)
    sigma = ''
    if name in pack:
        s = PACK / pack[name]['sigma']
        assert 'attack.'+ids[0].lower() in s.read_text(encoding='utf8'), s
        sigma = s.relative_to(ROOT).as_posix()
        platform[ids[0]]['sigma'].add(name)
    # Count available Sigma files once per family, including the original pack.
    translation = ROOT / 'sigma-rules' / category / (name+'.yml')
    assert translation.is_file(), translation
    if not sigma:
        sigma = translation.relative_to(ROOT).as_posix()
    for k in ids:
        platform[k]['sigma'].add(name)
    manifest.append([name,category,status,', '.join(ids),sigma,paths['yaral'],paths.get('cql',''),paths.get('s1ql',''),signal])
table(AUDIT/'families.csv',manifest)

matrix = [['ATT&CK 20.1 ID','Name','Tactics','Repository coverage','Direct families','Partial families','YARA-L','CQL','S1QL','Sigma','Pack coverage','Review']]
layer = json.loads((PACK/'pack-navigator.json').read_text(encoding='utf8'))
layer.update(name='Enterprise ATT&CK v20.1 | All detection families',
             description='Exact IDs only. Green is direct observation, amber is partial evidence. No score is inherited from child techniques. Uncolored means no credited family.',
             techniques=[])
summary = Counter()
by_tactic = defaultdict(Counter)
evidence_notes = {
    'T1003.004': 'Explicit LSA Secrets registry query attempt. Verify read access and token context. Memory access remains blind.',
    'T1210': 'Allowed internal exploit signature followed by an IIS shell on the target. Confirm request attribution.',
    'T1566.004': 'Flagged external voice call followed by Quick Assist for the recipient. Confirm impersonation and session activity.',
    'T1055': 'Remote thread between selected images. Inspect start address and memory to verify injection.',
    'T1550.004': 'Same cookie session on distinct devices and addresses. Exclude shared brokers.',
    'T1558.001': 'Defender for Identity anomaly. Verify the ticket against domain-wide issuance history.',
    'T1041': 'Large outbound transfer on a flagged flow. Verify the content and destination.',
    'T1021.006': 'WinRM provider launches encoded PowerShell. Verify host binary and remote origin.',
}
# Preserve the baseline review while deriving current coverage from live rules.
review = {r['ID']: r for r in read_rows(AUDIT/'gap-review.csv')}
assert len(review) == 545 and review.keys() <= catalog.keys()
for k, row in review.items():
    if row['Family'] in families and k in families[row['Family']][2]:
        evidence_notes[k] = families[row['Family']][4]
priorities = {k: row['Priority']+' - '+row['Decision or next evidence']
              for k, row in review.items() if not row['Family']}
# P1 decisions refine the original review. Only active rules earn coverage.
p1 = {r['ID']: r for r in read_rows(AUDIT/'p1-review.csv')}
assert p1.keys() == {k for k,r in review.items() if r['Priority']=='P1'}
for k, row in p1.items():
    if row['Disposition'] == 'Deferred':
        priorities[k] = 'P1 - '+row['Decision']
    elif row['Family'] in mapped[k][row['Disposition']]:
        evidence_notes[k] = families[row['Family']][4]
# Keep the original P1 review immutable and refine its 115 deferred rows.
followup = {r['ID']: r for r in read_rows(AUDIT/'p1-followup.csv')}
assert followup.keys() == {k for k,r in p1.items() if r['Disposition']=='Deferred'}
for k, row in followup.items():
    if row['Disposition'] == 'Deferred':
        priorities[k] = 'P1 - '+row['Decision']
    elif row['Family'] in mapped[k][row['Disposition']]:
        evidence_notes[k] = families[row['Family']][4]
# Refine the 95 previously deferred decisions without changing earlier reviews.
decisions = read_rows(AUDIT/'p1-95.csv')
assert len(decisions) == 95
assert {r['ID'] for r in decisions} == {k for k,r in followup.items() if r['Disposition']=='Deferred'}
for row in decisions:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 74 previously deferred decisions without changing earlier reviews.
remaining = read_rows(AUDIT/'p1-74.csv')
assert len(remaining) == 74
assert {r['ID'] for r in remaining} == {r['ID'] for r in decisions if r['Disposition']=='Deferred'}
for row in remaining:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 59 previously deferred decisions without changing earlier reviews.
latest = read_rows(AUDIT/'p1-59.csv')
assert len(latest) == 59
assert {r['ID'] for r in latest} == {r['ID'] for r in remaining if r['Disposition']=='Deferred'}
for row in latest:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 50 previously deferred decisions without changing earlier reviews.
current_review = read_rows(AUDIT/'p1-50.csv')
assert len(current_review) == 50
assert {r['ID'] for r in current_review} == {r['ID'] for r in latest if r['Disposition']=='Deferred'}
for row in current_review:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 43 previously deferred decisions without changing earlier reviews.
review_43 = read_rows(AUDIT/'p1-43.csv')
assert len(review_43) == 43
assert {r['ID'] for r in review_43} == {r['ID'] for r in current_review if r['Disposition']=='Deferred'}
for row in review_43:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 37 previously deferred decisions without changing earlier reviews.
review_37 = read_rows(AUDIT/'p1-37.csv')
assert len(review_37) == 37
assert {r['ID'] for r in review_37} == {r['ID'] for r in review_43 if r['Disposition']=='Deferred'}
for row in review_37:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        assert row["Decision"] in priorities[k]
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 33 previously deferred decisions without changing earlier reviews.
review_33 = read_rows(AUDIT/'p1-33.csv')
assert len(review_33) == 33
assert {r['ID'] for r in review_33} == {r['ID'] for r in review_37 if r['Disposition']=='Deferred'}
for row in review_33:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        assert row["Decision"] in priorities[k]
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 29 previously deferred decisions without changing earlier reviews.
review_29 = read_rows(AUDIT/'p1-29.csv')
assert len(review_29) == 29
assert {r['ID'] for r in review_29} == {r['ID'] for r in review_33 if r['Disposition']=='Deferred'}
for row in review_29:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        assert row["Decision"] in priorities[k]
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 24 previously deferred decisions without changing earlier reviews.
review_24 = read_rows(AUDIT/'p1-24.csv')
assert len(review_24) == 24
assert {r['ID'] for r in review_24} == {r['ID'] for r in review_29 if r['Disposition']=='Deferred'}
for row in review_24:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 20 previously deferred decisions without changing earlier reviews.
review_20 = read_rows(AUDIT/'p1-20.csv')
assert len(review_20) == 20
assert {r['ID'] for r in review_20} == {r['ID'] for r in review_24 if r['Disposition']=='Deferred'}
for row in review_20:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 17 previously deferred decisions without changing earlier reviews.
review_17 = read_rows(AUDIT/'p1-17.csv')
assert len(review_17) == 17
assert {r['ID'] for r in review_17} == {r['ID'] for r in review_20 if r['Disposition']=='Deferred'}
for row in review_17:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 15 previously deferred decisions without changing earlier reviews.
review_15 = read_rows(AUDIT/'p1-15.csv')
assert len(review_15) == 15
assert {r['ID'] for r in review_15} == {r['ID'] for r in review_17 if r['Disposition']=='Deferred'}
for row in review_15:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 13 previously deferred decisions without changing earlier reviews.
review_13 = read_rows(AUDIT/'p1-13.csv')
assert len(review_13) == 13
assert {r['ID'] for r in review_13} == {r['ID'] for r in review_15 if r['Disposition']=='Deferred'}
for row in review_13:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 11 previously deferred decisions without changing earlier reviews.
review_11 = read_rows(AUDIT/'p1-11.csv')
assert len(review_11) == 11
assert {r['ID'] for r in review_11} == {r['ID'] for r in review_13 if r['Disposition']=='Deferred'}
for row in review_11:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 9 previously deferred decisions without changing earlier reviews.
review_9 = read_rows(AUDIT/'p1-9.csv')
assert len(review_9) == 9
assert {r['ID'] for r in review_9} == {r['ID'] for r in review_11 if r['Disposition']=='Deferred'}
for row in review_9:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 7 previously deferred decisions without changing earlier reviews.
review_7 = read_rows(AUDIT/'p1-7.csv')
assert len(review_7) == 7
assert {r['ID'] for r in review_7} == {r['ID'] for r in review_9 if r['Disposition']=='Deferred'}
for row in review_7:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 5 previously deferred decisions without changing earlier reviews.
review_5 = read_rows(AUDIT/'p1-5.csv')
assert len(review_5) == 5
assert {r['ID'] for r in review_5} == {r['ID'] for r in review_7 if r['Disposition']=='Deferred'}
for row in review_5:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
# Refine the 3 previously deferred decisions without changing earlier reviews.
review_3 = read_rows(AUDIT/'p1-3.csv')
assert len(review_3) == 3
assert {r['ID'] for r in review_3} == {r['ID'] for r in review_5 if r['Disposition']=='Deferred'}
for row in review_3:
    k = row['ID']
    if row['Disposition'] == 'Deferred':
        if row["Decision"] not in priorities[k]:
            priorities[k] += ' '+row['Decision']
    elif row['Family'] in mapped[k][row['Visibility']]:
        evidence_notes[k] = row['Decision']
p2 = read_rows(AUDIT/'p2-230.csv')
assert len(p2) == 230 and {r['ID'] for r in p2} == {k for k,r in review.items() if r['Priority']=='P2'}
for row in p2:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
followup_p2 = read_rows(AUDIT/'p2-210.csv')
assert len(followup_p2)==210 and {r['ID'] for r in followup_p2}=={r['ID'] for r in p2 if r['Disposition']=='Deferred'}
for row in followup_p2:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_186 = read_rows(AUDIT/'p2-186.csv')
assert len(review_186)==186 and {r['ID'] for r in review_186}=={r['ID'] for r in followup_p2 if r['Disposition']=='Deferred'}
for row in review_186:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_164 = read_rows(AUDIT/'p2-164.csv')
assert len(review_164)==164 and {r['ID'] for r in review_164}=={r['ID'] for r in review_186 if r['Disposition']=='Deferred'}
for row in review_164:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_144 = read_rows(AUDIT/'p2-144.csv')
assert len(review_144)==144 and {r['ID'] for r in review_144}=={r['ID'] for r in review_164 if r['Disposition']=='Deferred'}
for row in review_144:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_126 = read_rows(AUDIT/'p2-126.csv')
assert len(review_126)==126 and {r['ID'] for r in review_126}=={r['ID'] for r in review_144 if r['Disposition']=='Deferred'}
for row in review_126:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_111 = read_rows(AUDIT/'p2-111.csv')
assert len(review_111)==111 and {r['ID'] for r in review_111}=={r['ID'] for r in review_126 if r['Disposition']=='Deferred'}
for row in review_111:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_100 = read_rows(AUDIT/'p2-100.csv')
assert len(review_100)==100 and {r['ID'] for r in review_100}=={r['ID'] for r in review_111 if r['Disposition']=='Deferred'}
for row in review_100:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_91 = read_rows(AUDIT/'p2-91.csv')
assert len(review_91)==91 and {r['ID'] for r in review_91}=={r['ID'] for r in review_100 if r['Disposition']=='Deferred'}
for row in review_91:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_84 = read_rows(AUDIT/'p2-84.csv')
assert len(review_84)==84 and {r['ID'] for r in review_84}=={r['ID'] for r in review_91 if r['Disposition']=='Deferred'}
for row in review_84:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_78 = read_rows(AUDIT/'p2-78.csv')
assert len(review_78)==78 and {r['ID'] for r in review_78}=={r['ID'] for r in review_84 if r['Disposition']=='Deferred'}
for row in review_78:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_73 = read_rows(AUDIT/'p2-73.csv')
assert len(review_73)==73 and {r['ID'] for r in review_73}=={r['ID'] for r in review_78 if r['Disposition']=='Deferred'}
for row in review_73:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_69 = read_rows(AUDIT/'p2-69.csv')
assert len(review_69)==69 and {r['ID'] for r in review_69}=={r['ID'] for r in review_73 if r['Disposition']=='Deferred'}
for row in review_69:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_65 = read_rows(AUDIT/'p2-65.csv')
assert len(review_65)==65 and {r['ID'] for r in review_65}=={r['ID'] for r in review_69 if r['Disposition']=='Deferred'}
for row in review_65:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_61 = read_rows(AUDIT/'p2-61.csv')
assert len(review_61)==61 and {r['ID'] for r in review_61}=={r['ID'] for r in review_65 if r['Disposition']=='Deferred'}
for row in review_61:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_58 = read_rows(AUDIT/'p2-58.csv')
assert len(review_58)==58 and {r['ID'] for r in review_58}=={r['ID'] for r in review_61 if r['Disposition']=='Deferred'}
for row in review_58:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_55 = read_rows(AUDIT/'p2-55.csv')
assert len(review_55)==55 and {r['ID'] for r in review_55}=={r['ID'] for r in review_58 if r['Disposition']=='Deferred'}
for row in review_55:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_52 = read_rows(AUDIT/'p2-52.csv')
assert len(review_52)==52 and {r['ID'] for r in review_52}=={r['ID'] for r in review_55 if r['Disposition']=='Deferred'}
for row in review_52:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_49 = read_rows(AUDIT/'p2-49.csv')
assert len(review_49)==49 and {r['ID'] for r in review_49}=={r['ID'] for r in review_52 if r['Disposition']=='Deferred'}
for row in review_49:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_46 = read_rows(AUDIT/'p2-46.csv')
assert len(review_46)==46 and {r['ID'] for r in review_46}=={r['ID'] for r in review_49 if r['Disposition']=='Deferred'}
for row in review_46:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_43 = read_rows(AUDIT/'p2-43.csv')
assert len(review_43)==43 and {r['ID'] for r in review_43}=={r['ID'] for r in review_46 if r['Disposition']=='Deferred'}
for row in review_43:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_40 = read_rows(AUDIT/'p2-40.csv')
assert len(review_40)==40 and {r['ID'] for r in review_40}=={r['ID'] for r in review_43 if r['Disposition']=='Deferred'}
for row in review_40:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_37 = read_rows(AUDIT/'p2-37.csv')
assert len(review_37)==37 and {r['ID'] for r in review_37}=={r['ID'] for r in review_40 if r['Disposition']=='Deferred'}
for row in review_37:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_35 = read_rows(AUDIT/'p2-35.csv')
assert len(review_35)==35 and {r['ID'] for r in review_35}=={r['ID'] for r in review_37 if r['Disposition']=='Deferred'}
for row in review_35:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_33 = read_rows(AUDIT/'p2-33.csv')
assert len(review_33)==33 and {r['ID'] for r in review_33}=={r['ID'] for r in review_35 if r['Disposition']=='Deferred'}
for row in review_33:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
review_31 = read_rows(AUDIT/'p2-31.csv')
assert len(review_31)==31 and {r['ID'] for r in review_31}=={r['ID'] for r in review_33 if r['Disposition']=='Deferred'}
for row in review_31:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition']=='Deferred':
        priorities[k] = 'P2 - '+row['Decision']
    else:
        assert row['Family'] in mapped[k][row['Visibility']]
        evidence_notes[k] = row['Decision']
p2_final = read_rows(AUDIT/'p2-29.csv')
assert len(p2_final) == 29
assert {r['ID'] for r in p2_final} == {r['ID'] for r in review_31 if r['Disposition']=='Deferred'}
for row in p2_final:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Validation gate']
    assert row['Disposition'] == 'Added' and row['Visibility'] == 'Partial'
    assert row['Family'] in mapped[k]['Partial']
    evidence_notes[k] = row['Decision'] + ' ' + row['Validation gate']
priorities.update({
    'T1587.001': 'Adversary development usually occurs outside enterprise sensors.',
    'T1593.003': 'Public repository reads can be anonymous and external to organization audit.',
    'T1560.002': 'Need application or library tracing. Archive utility arguments cannot show in-process archiving.',
    'T1600': 'Need verified cryptographic policy changes on monitored appliances.',
})
p3 = read_rows(AUDIT/'p3-72.csv')
assert len(p3) == 72 and {r['ID'] for r in p3} == {k for k,r in review.items() if r['Priority']=='P3'}
for row in p3:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition'] == 'Partial':
        assert row['Family'] in mapped[k]['Partial']
        evidence_notes[k] = row['Decision']
    else:
        assert row['Disposition'] == 'Deferred' and not row['Family']
        priorities[k] = 'P3 - ' + row['Decision']
parent_review = read_rows(AUDIT/'parents-85.csv')
assert len(parent_review) == 85
assert {r['ID'] for r in parent_review} == {k for k,r in review.items() if r['Priority']=='Scope'}
for row in parent_review:
    k = row['ID']
    assert '.' not in k and row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition'] == 'Partial':
        assert row['Family'] in mapped[k]['Partial']
        assert families[row['Family']][2] == [k]
        evidence_notes[k] = row['Decision']
    else:
        assert row['Disposition'] == 'Deferred' and not row['Family']
        priorities[k] = 'Scope - Independent parent evidence required. ' + row['Decision']
remaining = read_rows(AUDIT/'review-146.csv')
assert len(remaining) == 146
assert {r['ID'] for r in remaining} == {r['ID'] for r in parent_review + p3 if r['Disposition']=='Deferred'}
for row in remaining:
    k = row['ID']
    assert row['Technique'] == catalog[k]['Name'] and row['Decision']
    if row['Disposition'] == 'Partial':
        assert row['Family'] in mapped[k]['Partial']
        assert families[row['Family']][2] == [k]
        evidence_notes[k] = row['Decision']
    else:
        assert row['Disposition'] == 'Deferred' and not row['Family']
for k,info in sorted(catalog.items()):
    direct = sorted(mapped[k]['Direct'])
    partial = sorted(mapped[k]['Partial'])
    state = 'Direct' if direct else 'Partial' if partial else 'None'
    summary[state] += 1
    for t in info['Tactics'].split(', '):
        by_tactic[t][state] += 1
    if state == 'None':
        note = priorities.get(k, 'No exact evidence credited. Parent and child IDs are independent.')
    else:
        note = 'Confirm intent and outcome.' if direct else 'Investigate a proxy signal. No direct evidence credited.'
        note = evidence_notes.get(k, note)
        layer['techniques'].append(dict(techniqueID=k,enabled=True,
            color='#49bd94' if direct else '#f4c365',
            comment='Direct: '+(', '.join(direct) or 'none')+' | Partial: '+(', '.join(partial) or 'none')
                    + (' | '+note if k in evidence_notes else '')))
    matrix.append([k,info['Name'],info['Tactics'],state,', '.join(direct),', '.join(partial),
                   *[len(platform[k][e]) for e in ('yaral','cql','s1ql','sigma')],info['Pack coverage'],note])
# Expand parent rows without assigning parents coverage for their children.
parents = {t['techniqueID'].split('.')[0] for t in layer['techniques'] if '.' in t['techniqueID']}
entries = {t['techniqueID']:t for t in layer['techniques']}
for k in sorted(parents):
    if k in entries:
        entries[k]['showSubtechniques'] = True
table(PACK/'coverage.csv',matrix)
table(AUDIT/'tactics.csv',[['Tactic','Direct','Partial only','None','Active IDs']]+
      [[t,c['Direct'],c['Partial'],c['None'],sum(c.values())] for t,c in sorted(by_tactic.items())])
emit(PACK/'navigator.json',json.dumps(layer,indent=2)+'\n')
print(len(families),'families',dict(Counter(v[1] for v in families.values())),dict(summary))
