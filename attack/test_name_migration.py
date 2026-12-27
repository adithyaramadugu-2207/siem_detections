"""Check the 83 renamed families and their platform references."""
import csv
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def rows(name):
    with (root / 'attack' / name).open(encoding='utf8') as stream:
        return list(csv.DictReader(stream))


names = {r['Family']: r for r in rows('rule-names.csv')}
catalog = {r['Family']: r for r in rows('families.csv')}
moves = rows('name-migration.csv')
targets = {r['Current family and Google SecOps rule'] for r in moves}
assert len(targets) == len(moves) == 83
assert len({r['Previous family'] for r in moves}) == len(moves)
assert len({r['Previous Google SecOps rule'] for r in moves}) == len(moves)
for row in moves:
    key = row['Current family and Google SecOps rule']
    assert re.fullmatch('[a-z][a-z0-9_]*', key)
    assert row['Previous family'] not in catalog
    assert names[key]['Google SecOps rule'] == key
    assert names[key]['Rule name'] == row['Rule name']
    family = catalog[key]
    assert family['Category'] == row['Category']
    for field in ('YARA-L', 'Sigma', 'CQL', 'S1QL'):
        if family[field]:
            path = root / family[field]
            assert path.stem == key and path.is_file(), path
            assert not path.with_stem(row['Previous family']).exists()
    assert (root / 'sigma-rules' / family['Category'] / (key + '.yml')).is_file()
print(len(moves), 'family migrations verified')
