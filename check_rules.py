"""Offline structural checks. Run from the repository root with Python 3.10+."""
from pathlib import Path
from collections import Counter
import re
import csv
import json

with Path('attack/rule-names.csv').open(encoding='utf8') as stream:
    catalog = list(csv.DictReader(stream))
names = {r['Family']: r['Google SecOps rule'] for r in catalog}
titles = {r['Family']: r['Rule name'] for r in catalog}
assert not any(re.match(r'^(?:ckc|p[123]|v20|gap|review|parent|audit|priority|signal|watch|detect|metrics)_', key) for key in [*names, *names.values()])
assert len(catalog) == len(names) == len(set(names.values()))
assert all(re.fullmatch(r'[a-z][a-z0-9_]*', name) for name in names.values())

roots = ['google-secops-yaral', 'crowdstrike-cql', 'sentinelone-dv']
sets = []
counts = Counter()
for root, ext in zip(roots, ['yaral', 'cql', 's1ql']):
    paths = list(Path(root).rglob('*.' + ext))
    keys = {(p.parent.name, p.stem) for p in paths}
    assert len({p.stem for p in paths}) == len(paths)
    sets.append(keys)
    for p in paths:
        s = p.read_text(encoding='utf8')
        header, separator, s = s.partition('\n\n')
        assert separator and all(line.startswith('// ') for line in header.splitlines()), p
        assert re.match(r'// Description: \S[^\n]+\n// CVE: (No specific CVE mapped|CVE-\d{4}-\d{4,}.*)\n', header), p
        assert '// Severity: ' in header, p
        if '// CVE: CVE-' in header:
            assert '// Reference: https://' in header, p
        clean = re.sub(r'\\.', '', s)
        if ext == 's1ql':
            # Parentheses inside quoted command fragments are literal text.
            clean = re.sub(r'"[^"]*"', '', s)
        assert clean.count('(') == clean.count(')'), p
        assert '// Rule name: ' + titles[p.stem] in header.splitlines(), p
        assert '// Prerequisites: ' in header, p
        if ext != 'yaral':
            assert '// Related YARA-L rule: ' + names[p.stem] in header.splitlines(), p
        if ext == 'yaral':
            assert '// Required UDM fields: ' in header, p
            counts[p.parent.name] += 1
            assert s.startswith('rule ' + names[p.stem] + ' {') and s.strip().endswith('}'), p
            assert not re.search(r'mssp_|\$tenant\b|metadata.customer_id', s), p
            meta, events, match, outcome, condition, options = re.split(
                r'(?m)^  (?:events|match|outcome|condition|options):\s*', s)
            assert '  meta:' in meta and all(x.strip() for x in (events, match, outcome, condition, options)), p
            assert ' over ' in match and '$risk_score' in outcome, p
            variables = lambda x: set(re.findall(r'[$#](\w+)', x))
            actors = set(re.findall(r'\$(\w+)\.', events))
            bound = set(re.findall(r'\.\w+\s*=\s*\$(\w+)', events))
            outputs = set(re.findall(r'\$(\w+)\s*=', outcome))
            # Sliding windows refer to an event after the grouping keys.
            keys, window = match.split(' over ', 1)
            assert variables(keys) <= bound, p
            timing = re.fullmatch(r'\d+[smhd](?: (?:before|after) \$(\w+))?', window.strip())
            assert timing and (not timing[1] or timing[1] in actors), p
            assert variables(events + outcome) <= bound | actors | outputs, p
            assert actors <= variables(condition) <= actors | outputs | bound, p
            assert all(len(re.findall(r'\$'+v+r'\b', s)) > 1 for v in bound), p
            assert '!$' not in condition or 'allow_zero_values = true' in options, p
        elif ext == 'cql':
            assert '#event_simpleName=' in s and re.search(r'(table|groupBy)\(\[[^]]*\bcid\b', s), p
            assert len(re.findall(r'(?:^|[ (|])#?\w+!?=/', s)) == len(re.findall(r'(?:^|[ (|])#?\w+!?=/((?:\\.|[^/\\])*)/[i]?', s)), p
        else:
            assert 'ObjectType' in s and s.count('"') % 2 == 0 and '\\\\' not in s, p
            assert not re.search(r'\\(?:etc|var|tmp|dev)\\', s), p
        if ext != 's1ql':
            for pattern in re.findall(r'=\s*/((?:\\.|[^/\\])*)/', s):
                re.compile(pattern)
assert sets[1] == sets[2] <= sets[0]
assert min(counts.values()) >= 10
readme = Path('README.md').read_text(encoding='utf8')
sigma = {(p.parent.name, p.stem) for p in Path('sigma-rules').rglob('*.yml')}
assert set(names) == {name for _, name in sigma}
for folder in ('sigma-rules', 'kill-chain'):
    for p in Path(folder).rglob('*.yml'):
        text = p.read_text(encoding='utf8')
        assert re.match(r'# Description: [^\n]+\n# MITRE ATT&CK: [^\n]+\n# Rule name: ' + re.escape(titles[p.stem]) + r'\n# Prerequisites: ', text), p
        assert 'title: ' + json.dumps(titles[p.stem], ensure_ascii=False) in text.splitlines(), p
assert sigma == sets[0], sigma ^ sets[0]
indexed = re.findall(r'^\| `(\w+)` \| `([\w-]+)` \| (SIEM Only|SIEM \+ EDR) \|',readme,re.M)
assert len(indexed) == len(sets[0])
assert {(cat,name) for name,cat,_ in indexed} == sets[0]
for name,category,deployment in indexed:
    paired = (category,name) in sets[1]
    assert deployment == ('SIEM + EDR' if paired else 'SIEM Only'), name
    line = next(line for line in readme.splitlines() if line.startswith(f'| `{name}` | `{category}` |'))
    expected = [f'google-secops-yaral/{category}/{name}.yaral',f'sigma-rules/{category}/{name}.yml']
    if paired:
        expected.extend([f'crowdstrike-cql/{category}/{name}.cql',f'sentinelone-dv/{category}/{name}.s1ql'])
    assert re.findall(r'\]\(([^)]+)\)',line) == expected, name
for category,total in counts.items():
    pairs = sum(c==category for c,_ in sets[1])
    assert f'| `{category}` | {total} | {total} | {pairs} | {pairs} |' in readme
a,b = len(sets[0]),len(sets[1])
assert f'| **Total** | **{a}** | **{a}** | **{b}** | **{b}** |' in readme
assert f'{a-b} SIEM Only' in readme and f'{b} SIEM + EDR' in readme
assert f'**{a}** YARA-L' in readme and f'**{a}** Sigma' in readme
print(a,'SIEM and Sigma,', b, 'paired,',len(counts),'categories')
