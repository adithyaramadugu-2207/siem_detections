"""Portable Sigma subset used by the translation compiler and event adapter."""
import ast
import csv
import ipaddress
import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LOADER = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)


def catalog():
    with (ROOT / 'attack/families.csv').open(encoding='utf8') as f:
        return {r['Family']: r for r in csv.DictReader(f)}


def load(row):
    path = ROOT / 'sigma-rules' / row['Category'] / (row['Family'] + '.yml')
    return list(yaml.load_all(path.read_text(encoding='utf8'), Loader=LOADER))


def source(doc):
    log = doc['logsource']
    return '.'.join(log[k] for k in ('product', 'category', 'service') if k in log)


def column(key):
    if key == 'ClientIP':
        return 'd_client_ip'
    return 'd_' + re.sub('[^a-z0-9_]', '_', key.lower())


def boolean(condition, selections, join, negate):
    """Allow only identifiers, parentheses, and/or/not. Never evaluate source code."""
    def walk(node):
        if isinstance(node, ast.Name):
            return selections[node.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return negate(walk(node.operand))
        if isinstance(node, ast.BoolOp):
            return join('and' if isinstance(node.op, ast.And) else 'or',
                        [walk(x) for x in node.values])
        raise ValueError(condition)
    return walk(ast.parse(condition, mode='eval').body)


def select(doc, atom, join, negate):
    detection = doc['detection']
    groups = {}
    for key, criteria in detection.items():
        if key == 'condition':
            continue
        clauses = []
        for name, value in criteria.items():
            field, *mods = name.split('|')
            mode = '|'.join(mods)
            values = value if isinstance(value, list) else [value]
            if not values:
                raise ValueError(name)
            clauses.append(join('and' if 'all' in mods else 'or',
                                [atom(field, mode, v) for v in values]))
        groups[key] = join('and', clauses)
    test = boolean(detection['condition'], groups, join, negate)
    refs = sorted({field.split('|')[0] for sel in detection.values() if isinstance(sel, dict)
                   for field in sel if field.startswith('ref.')})
    # Missing lookup results must never satisfy exclusions.
    return join('and', [atom(field, 'exists', True) for field in refs] + [test])


def pattern(mode, value):
    if mode in ('re', 're|i'):
        return ('(?i)' if mode == 're|i' and not value.startswith('(?i)') else '') + value
    if mode not in ('', 'cased', 'startswith', 'endswith', 'contains', 'contains|all'):
        raise ValueError(mode)
    # Literal Windows paths and command fragments in this catalog include literal glob tokens.
    text = re.sub(r'([\\.^$|?*+()\[\]{}])', r'\\\1', value)
    if mode in ('', 'cased', 'startswith'):
        text = '^' + text
    if mode in ('', 'cased', 'endswith'):
        text += '$'
    return ('' if mode == 'cased' else '(?i)') + text


def matches(doc, event):
    def atom(field, mode, value):
        actual = event.get(field)
        if mode == 'exists':
            return (actual not in (None, '')) == value
        if actual is None:
            return False
        if mode == 'fieldref':
            return actual == event.get(value)
        if mode == 'cidr':
            if not actual:
                return False
            return ipaddress.ip_address(actual) in ipaddress.ip_network(value)
        if mode in ('gt', 'lt', 'gte'):
            return {'gt': actual > value, 'lt': actual < value, 'gte': actual >= value}[mode]
        if isinstance(value, str):
            return bool(re.search(pattern(mode, value), str(actual)))
        return actual == value
    return select(doc, atom, lambda op, vs: (all if op == 'and' else any)(vs), lambda v: not v)


def roles(docs):
    return docs[:-1] if len(docs) > 1 else docs
