"""Independent lexer checks for the generated SPL, ES|QL and AQL predicate subset."""
import json
import re

TOKENS = re.compile(
    r"""["](?:\\.|[^"\\])*"|'[^']*'|>=|==|!=|[<>=(),]|[0-9]+|[a-zA-Z_]\w*""")
GROK = re.compile(r'\| GROK (d_\w+) """\(\?<([a-z0-9]+)>(.*)\)"""')


def check(dialect, body, allowed):
    fields = set(allowed) | {'d_source'}
    if dialect == 'elastic':
        start, *patterns, where, end = body.splitlines()
        assert start == 'FROM dac-normalized-*'
        assert end == '| KEEP @timestamp, d_source, d_body'
        assert where.startswith('| WHERE ')
        expr = where[8:]
        for line in patterns:
            match = GROK.fullmatch(line)
            assert match, line
            field, name, pattern = match.groups()
            assert field in fields and name not in fields and name in expr
            fields.add(name)
            re.compile(pattern)
    elif dialect == 'aql':
        start, table, where = body.splitlines()
        assert start == 'SELECT starttime, "d_source", "d_body"'
        assert table == 'FROM events' and where.startswith('WHERE ')
        expr = where[6:]
    else:
        start, where, end = body.splitlines()
        assert start == 'index=detections sourcetype=dac:normalized'
        assert end == '| table _time d_source d_body' and where.startswith('| where ')
        expr = where[8:]
    depth = 0
    last = 0
    words = {'AND', 'OR', 'NOT', 'NULL', 'IS'}
    words.update({'elastic': {'TO_LONG'}, 'spl': {'isnotnull', 'match', 'tonumber'},
                  'aql': {'MATCHES', 'IMATCHES'}}[dialect])
    for token in TOKENS.finditer(expr):
        assert not expr[last:token.start()].strip(), expr[last:token.start()]
        last = token.end()
        value = token.group()
        if value == '(':
            depth += 1
        elif value == ')':
            depth -= 1
            assert depth >= 0
        elif value.startswith('"'):
            name = json.loads(value)
            if dialect == 'aql':
                assert name in fields, name
            elif dialect == 'spl' and expr[:token.start()].rstrip().endswith(','):
                re.compile(name)
        elif value.startswith("'"):
            assert dialect == 'aql'
            if expr[:token.start()].rstrip().endswith('MATCHES'):
                re.compile(value[1:-1])
        elif value[0].isalpha():
            assert value in words or (dialect != 'aql' and value in fields), value
    assert depth == 0 and not expr[last:].strip()
