"""Check display titles, sources and trigger summaries against the deployed rule text."""
import csv
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def records(filename):
    with (root / 'attack' / filename).open(encoding='utf8') as stream:
        rows = list(csv.DictReader(stream))
    assert all(None not in row and None not in row.values() for row in rows), filename
    index = {row['Family']: row for row in rows}
    assert len(index) == len(rows), filename
    return index


catalog = records('rule-names.csv')
audit = records('name-audit.csv')
families = records('families.csv')
assert catalog.keys() == audit.keys() == families.keys()
assert len({r['Current title'].casefold() for r in audit.values()}) == len(audit)
for key, row in audit.items():
    family = families[key]
    assert row['Current title'] == catalog[key]['Rule name'], key
    assert row['Evidence'] == family['Visibility'], key
    assert row['Review'] in ('Screened', 'Revised')
    if row['Review'] == 'Revised':
        assert row['Investigation note'] and row['Previous title'] and row['Previous title'] != row['Current title'], key
    for field in ('YARA-L', 'CQL', 'S1QL'):
        assert row[field] == family[field], key
    assert row['Sigma'] == f"sigma-rules/{family['Category']}/{key}.yml", key
    text = (root / row['YARA-L']).read_text(encoding='utf8')
    events, tail = text.split('  events:')[1].split('  match:')
    fields = sorted(set(re.findall(r'\$\w+\.([\w.]+)', events)))
    assert row['Event fields'] == ', '.join(fields), key
    assert row['Grouping and window'] == tail.split('  outcome:')[0].strip(), key
    condition = tail.split('  condition:')[1].split('  options:')[0]
    assert row['Alert condition'] == ' '.join(condition.split()), key

print(len(audit), 'family titles and trigger summaries checked')
