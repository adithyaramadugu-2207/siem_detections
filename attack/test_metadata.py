"""Check technique and severity consistency across standalone rule families."""
import csv
from pathlib import Path
import re
import yaml

root = Path(__file__).resolve().parents[1]
with (root / 'attack/families.csv').open(encoding='utf8') as stream:
    rows = list(csv.DictReader(stream))

for row in rows:
    family = row['Family']
    ids = set(filter(None, row['Enterprise IDs'].split(', ')))
    y = (root / row['YARA-L']).read_text(encoding='utf8')
    level = re.search(r'(?m)^    severity = "(\w+)"', y)[1]
    assert ('mitre_attack_tactic =' in y) == bool(ids), family
    assert ('mitre_attack_technique =' in y) == bool(ids), family
    for column in ('YARA-L', 'CQL', 'S1QL'):
        if row[column]:
            header = (root / row[column]).read_text(encoding='utf8').split('\n\n')[0]
            assert '// Severity: ' + level in header.splitlines(), (family, column)
    path = root / 'sigma-rules' / row['Category'] / (family + '.yml')
    final = list(yaml.safe_load_all(path.read_text(encoding='utf8')))[-1]
    assert final['level'] == level.lower(), family
    techniques = {tag[7:].upper() for tag in final.get('tags', [])
                  if re.fullmatch(r'attack\.t\d{4}(?:\.\d{3})?', tag)}
    assert techniques == ids, (family, techniques, ids)

print(len(rows), 'family metadata checks passed')
