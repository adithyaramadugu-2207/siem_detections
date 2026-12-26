"""Static query inventory. Run from the repository root. Counts are not latency."""
import csv
import re
import sys
from pathlib import Path


def inventory():
    for y in sorted(Path('google-secops-yaral').glob('*/*.yaral')):
        def body(root, extension):
            p = Path(root, y.parent.name, y.stem + extension)
            return p.read_text(encoding='utf8').partition('\n\n')[2] if p.exists() else ''

        rule = y.read_text(encoding='utf8')
        events = rule.split('  events:')[1].split('  match:')[0]
        sigma = Path('sigma-rules', y.parent.name, y.stem + '.yml').read_text(encoding='utf8')
        cql = body('crowdstrike-cql', '.cql')
        dv = body('sentinelone-dv', '.s1ql')
        assert bool(cql) == bool(dv), y
        yield [
            y.stem, y.parent.name,
            len(set(re.findall(r'\$(\w+)\.', events))),
            len(re.findall(r'=\s*/|re\.regex\(', events)),
            rule.count('count_distinct('),
            sigma.count('|re:'), sigma.count('|contains'),
            cql.count('=/') if cql else '', cql.count('join(') if cql else '',
            dv.count('ContainsCIS') if dv else '',
        ]


if __name__ == '__main__':
    output = csv.writer(sys.stdout, lineterminator='\n')
    output.writerow(['Family', 'Category', 'YARA roles', 'YARA regex', 'YARA distinct',
                     'Sigma regex keys', 'Sigma contains keys', 'CQL regex', 'CQL joins',
                     'S1 contains'])
    output.writerows(inventory())
