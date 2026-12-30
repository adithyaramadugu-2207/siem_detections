"""Compile normalized event filters. The shared reducer handles cross-event state."""
import re
import json
from common import column, pattern, roles, select, source

CIDR = {'127.0.0.0/8': r'^127\.', '169.254.0.0/16': r'^169\.254\.',
        '10.0.0.0/8': r'^10\.', '192.168.0.0/16': r'^192\.168\.',
        '172.16.0.0/12': r'^172\.(1[6-9]|2[0-9]|3[01])\.'}


def quote(s):
    return json.dumps(s, ensure_ascii=False)


def combine(op, vs):
    if not vs:
        raise ValueError('Empty expression')
    if len(vs) == 1:
        return vs[0]
    return '(' + (' ' + op + ' ').join(vs) + ')'


def kql_regex(expr, pat):
    if re.compile(pat).groups > 16:
        raise ValueError(pat)
    return '(' + expr + ' matches regex @"' + pat.replace('"', '""') + '")'


class Filter:
    def __init__(self, dialect):
        self.d = dialect
        self.groks = {}

    def field(self, name):
        key = column(name)
        if self.d == 'aql':
            return '"' + key + '"'
        if self.d == 'sentinel':
            return 'tostring(evt[' + quote(name) + '])'
        return key

    def present(self, f):
        if self.d == 'sentinel':
            return 'isnotempty(' + f + ')'
        if self.d == 'spl':
            return 'isnotnull(' + f + ')'
        return '(' + f + ' IS NOT NULL)'

    def regex(self, f, pat):
        re.compile(pat)
        if self.d == 'sentinel':
            return kql_regex(f, pat)
        if self.d == 'spl':
            return 'match(' + f + ', ' + quote(pat) + ')'
        if self.d == 'aql':
            # QRadar MATCHES consumes the full property. Keep the original anchors inside.
            flag = 'I' if pat.startswith('(?i)') else ''
            body = pat.removeprefix('(?i)').replace("'", r'\x27')
            return f"({f} {flag}MATCHES '.*(?:{body}).*')"
        if '"""' in pat or '%{' in pat:
            raise ValueError(pat)
        key = self.groks.setdefault((f, pat), 'hit' + str(len(self.groks)))
        return self.present(key)

    def atom(self, field, mode, v):
        f = self.field(field)
        present = self.present(f)
        if mode == 'exists':
            if self.d != 'sentinel':
                empty = "''" if self.d == 'aql' else '""'
                present = self.join('and', [present, f'{f} != {empty}'])
            return present if v else self.negate(present)
        if mode == 'fieldref':
            rhs = self.field(v)
            eq = '==' if self.d in ('elastic', 'sentinel') else '='
            return self.join('and', [present, self.present(rhs), f'{f} {eq} {rhs}'])
        if mode == 'cidr':
            test = self.regex(f, CIDR[v])
        elif isinstance(v, (str, bool)):
            if isinstance(v, bool):
                v = str(v).lower()
            test = self.regex(f, pattern(mode, v))
        else:
            op = {'gt': '>', 'gte': '>=', 'lt': '<', '': '==' if self.d in ('elastic', 'sentinel') else '='}[mode]
            cast = {'sentinel': 'tolong', 'spl': 'tonumber', 'elastic': 'TO_LONG', 'aql': ''}[self.d]
            test = f'{cast}({f}) {op} {int(v)}' if cast else f'{f} {op} {int(v)}'
        return self.join('and', [present, test])

    def join(self, op, vs):
        return combine(op if self.d == 'sentinel' else op.upper(), vs)

    def negate(self, value):
        return ('not(' if self.d == 'sentinel' else 'NOT (') + value + ')'

    def predicates(self, docs):
        expressions = []
        for doc in docs:
            tag = source(doc)
            if not re.fullmatch(r'[\w.-]+', tag):
                raise ValueError(tag)
            scopes = {'spl': f'd_source="{tag}"', 'sentinel': f'SourceKey == "{tag}"',
                      'elastic': f'd_source == "{tag}"', 'aql': f'"d_source" = \'{tag}\''}
            pred = select(doc, self.atom, self.join, self.negate)
            expressions.append(self.join('and', [scopes[self.d], pred]))
        return expressions

    def render(self, docs):
        expr = self.join('or', self.predicates(roles(docs)))
        if self.d == 'spl':
            return 'index=detections sourcetype=dac:normalized\n| where ' + expr + '\n| table _time d_source d_body'
        if self.d == 'sentinel':
            return ('DetectionEvents_CL\n| extend evt = parse_json(EventJson)\n| where ' + expr +
                    '\n| project TimeGenerated, d_source=SourceKey, d_body=EventJson')
        if self.d == 'aql':
            return 'SELECT starttime, "d_source", "d_body"\nFROM events\nWHERE ' + expr
        grok = ''
        for (f, pat), key in self.groks.items():
            grok += f'| GROK {f} """(?<{key}>{pat})"""\n'
        return 'FROM dac-normalized-*\n' + grok + '| WHERE ' + expr + '\n| KEEP @timestamp, d_source, d_body'
