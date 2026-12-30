"""Generate optional native correlators beside the lossless collector workflow."""
from dataclasses import dataclass
from itertools import combinations
from copy import deepcopy

from common import roles, column
from events import PLANS, TIME, ID
from correlation_windows import duration
from render import Filter
from headers import comments


def plan_for(key, docs):
    if key in PLANS:
        return deepcopy(PLANS[key])
    c = docs[-1]['correlation']
    names = c['rules']
    keys = {r: [c.get('aliases', {}).get(f, {}).get(r, f) for f in c['group-by']] for r in names}
    p = dict(keys=keys, window=c['timespan'], metrics={}, thresholds={}, standard=True)
    if c['type'].startswith('temporal'):
        p['distinct'] = True
        if c['type'] == 'temporal_ordered':
            p['compare'] = [[b, TIME, '>', a, TIME] for a, b in zip(names, names[1:])]
    else:
        t = c['condition']
        method = dict(event_count='count', value_count='count_distinct', value_sum='sum')[c['type']]
        p['metrics']['total'] = [names[0], method, t.get('field', ID), '']
        op, value = [(op, t[k]) for k, op in [('gte', '>='), ('eq', '='), ('lt', '<')] if k in t][0]
        p['thresholds']['total'] = [op, value]
        p['final'] = op == '<'
    return p


def needed(p):
    for r, keys in p['keys'].items():
        yield from keys
        yield from p.get('partition', {}).get(r, [])
    yield ID
    for _, _, field, _ in p['metrics'].values():
        yield field
    for _, left, _, _, right in p.get('compare', []):
        yield left
        yield right


def clean_name(i):
    return 'key' + str(i)


@dataclass
class Native:
    key: str
    docs: list
    dialect: str

    def __post_init__(self):
        self.p = p = plan_for(self.key, self.docs)
        self.names = list(p['keys'])
        inputs = {doc['name']: doc for doc in roles(self.docs)}
        self.f = Filter(self.dialect)
        self.docs_by_role = [inputs[r if p.get('standard') else self.key + '_' + r] for r in self.names]
        self.n = len(self.names)
        self.idx = self.names.index
        self.span = duration(p['window'])
        self.width = self.span - int(bool(p.get('standard')))
        self.groups = [clean_name(i) for i in range(len(next(iter(p['keys'].values()))))]
        self.fields = [[TIME, ID] for _ in self.names]
        for r, _, field, _ in p['metrics'].values():
            self.fields[self.idx(r)].append(field)
        self.compares = list(p.get('compare', []))
        if 'anchor' in p:
            for r in self.names:
                edge = [r, TIME, '>', p['anchor'], TIME]
                if r != p['anchor'] and edge not in self.compares:
                    self.compares.append(edge)
        for a, af, _, b, bf in self.compares:
            self.fields[self.idx(a)].append(af)
            self.fields[self.idx(b)].append(bf)
        self.extra = []
        for r, fields in p.get('partition', {}).items():
            for field in fields:
                self.fields[self.idx(r)].append(field)
                self.extra.append(self.ref(r, field))
        self.fields = [list(dict.fromkeys(fs)) for fs in self.fields]
        self.many = self.n > 1
        self.absent = bool(p.get('absent'))
        if self.absent:
            assert p['absent'] == self.names[1:]
        self.tests = [f'm{i} {op} {v}' for i, (op, v) in enumerate(
            p['thresholds'][name] for name in p['metrics'])]
        self.pred = self.f.predicates(self.docs_by_role)

    def ref(self, r, field):
        i = self.idx(r)
        return f'r{i}f{self.fields[i].index(field)}'

    def constraints(self):
        checks = []
        if self.p.get('distinct'):
            checks.extend(f'r{i}f1 != r{j}f1' for i, j in combinations(range(self.n), 2))
        for a, af, op, b, bf in self.compares:
            if op == '!=':
                checks += [f'{self.ref(role, field)} != ""' for role, field in ((a, af), (b, bf))]
            checks.append(f'{self.ref(a, af)} {op} {self.ref(b, bf)}')
        return checks

    def outputs(self, i):
        role = self.names[i]
        yield from zip(self.groups, self.p['keys'][role], strict=True)
        for field in self.fields[i]:
            yield self.ref(role, field), field

    def measures(self, kql):
        for i, (r, method, field, unit) in enumerate(self.p['metrics'].values()):
            f = self.ref(r, field)
            # Role joins fan out. Count stable IDs rather than joined tuples.
            if self.many and method == 'count':
                method = 'count_distinct'
                f = self.ref(r, ID)
            if unit:
                divisor, base = (3600, 24) if unit == 'hour' else (60, 60)
                f = f'floor({f}/{divisor}) % {base}' if not kql else f'({f} / {divisor}) % {base}'
            if method in ('avg', 'stddev', 'sum'):
                f = f'todouble({f})' if kql else f'eval(tonumber({f}))'
            elif unit and not kql:
                f = f'eval({f})'
            fn = {'count_distinct': 'count_distinct' if kql else 'dc',
                  'stddev': 'stdevp'}.get(method, method)
            if kql and method == 'count_distinct' and not unit:
                expr = f'count_distinctif({f}, isnotempty({f}))'
            else:
                expr = 'count()' if method == 'count' else f'{fn}({f})'
            if not kql and method == 'count':
                expr = 'count'
            yield f'm{i}={expr}' if kql else f'{expr} AS m{i}'

    def kql(self):
        group = ', '.join(self.groups)
        lines = ['let cutoff = tolong(datetime_diff("second", now(), datetime(1970-01-01)));']
        for i, predicate in enumerate(self.pred):
            lines.extend([f'let role{i} = DetectionEvents_CL', '| extend evt = parse_json(EventJson)',
                          '| where ' + predicate])
            projection, required = [], []
            for alias, field in self.outputs(i):
                expr = self.f.field(field)
                if field == TIME:
                    expr = f'tolong({expr})'
                projection.append(alias + '=' + expr)
                if alias in self.groups or field == ID:
                    required.append(f'isnotempty({alias})')
            lines.append('| project ' + ', '.join(projection))
            lines.append('| where ' + ' and '.join(required) + f' and r{i}f0 <= cutoff')
            lines.append(f'| summarize arg_min(r{i}f0, *) by r{i}f1;')
        if self.absent:
            lines += [f'let blocked = role0 | join kind=inner (role1) on {group}',
                      f'| where r1f0 between (r0f0 - {self.span} .. r0f0) | distinct r0f1;',
                      f'role0 | where r0f0 <= cutoff - {self.span}',
                      '| join kind=leftanti (blocked) on r0f1', '| extend window_end=r0f0 + ' + str(self.span)]
        elif self.many:
            lines.append('role0')
            for i in range(1, self.n):
                lines.append(f'| join kind=inner (role{i}) on {group}')
            times = ', '.join(f'r{i}f0' for i in range(self.n))
            lines += [f'| extend window_end=max_of({times})',
                      f'| where window_end - min_of({times}) <= {self.width}']
            for check in self.constraints():
                lines.append('| where ' + check)
            if self.tests:
                # Each eligible pair contributes to all later endpoints still containing both events.
                lines += ['| extend first_time=min_of(' + times + ')',
                          '| join kind=inner (' + 'union ' + ', '.join(
                              f'(role{i} | project {group}, endpoint=r{i}f0)' for i in range(self.n)) +
                          f' | distinct {group}, endpoint) on {group}',
                          f'| where endpoint >= window_end and endpoint - first_time <= {self.width}',
                          '| extend window_end=endpoint']
        elif self.p.get('final'):
            lines += ['role0', f'| where r0f0 > cutoff - {self.span}', '| extend window_end=cutoff']
        else:
            lines += [f'role0 | project {group}, window_end=r0f0',
                      f'| distinct {group}, window_end',
                      f'| extend time_slot=window_end / {self.span}',
                      f'| join kind=inner (role0 | extend slot0=r0f0 / {self.span}',
                      f'    | mv-expand time_slot=pack_array(slot0, slot0+1) to typeof(long)) on {group}, time_slot',
                      f'| where r0f0 between (window_end - {self.width} .. window_end)']
        by = group + ', window_end' + ''.join(', ' + f for f in self.extra)
        if self.tests:
            lines += ['| summarize ' + ', '.join(self.measures(True)) + ' by ' + by,
                      '| where ' + ' and '.join(t.replace(' = ', ' == ') for t in self.tests)]
        else:
            lines.append('| distinct ' + by)
        return '\n'.join(lines + ['| extend TimeGenerated=unixtime_seconds_todatetime(window_end)'])

    def spl(self):
        lines = ['index=detections sourcetype=dac:normalized', '| where ' + self.f.join('or', self.pred)]
        group = ' '.join(self.groups)
        if self.many:
            options = ', '.join(f'if({p},"{i}",null())' for i, p in enumerate(self.pred))
            lines += [f'| eval role=mvappend({options})', '| mvexpand role']
        else:
            lines.append('| eval role="0"')
        for j, name in enumerate(self.groups):
            cases = ', '.join(f'role="{i}",{column(self.p["keys"][r][j])}' for i, r in enumerate(self.names))
            lines.append(f'| eval {name}=case({cases})')
        lines += ['| where ' + ' AND '.join(f'len({g})>0' for g in self.groups + ['d_metadata_id']),
                  '| dedup role d_metadata_id', '| eval stamp=floor(_time)']
        if not self.p.get('final'):
            lines += [f'| eval slot0=floor(stamp/{self.span})',
                      '| eval slot=mvappend(tostring(slot0),tostring(slot0+1))', '| mvexpand slot']
            group += ' slot'
        if self.p.get('final') or self.absent:
            lines += ['| addinfo', '| eval cutoff=floor(info_max_time)-1']
        if self.many:
            for i in range(1, self.n):
                args = ', '.join(f'"r{i}f{j}",' + ('stamp' if f == TIME else column(f))
                                 for j, f in enumerate(self.fields[i]))
                lines += [f'| eval item{i}=if(role="{i}",json_object({args}),null())',
                          f'| eventstats values(item{i}) AS matches{i} BY {group}']
        if self.tests and not self.p.get('final'):
            lines.append(f'| eventstats values(stamp) AS window_end BY {group}')
        lines.append('| where role="0"')
        for j, field in enumerate(self.fields[0]):
            lines.append(f'| eval r0f{j}=' + ('stamp' if field == TIME else column(field)))
        for i in range(1, self.n):
            if self.absent:
                lines += ['| where slot=slot0', f'| where stamp + {self.span} <= cutoff',
                          '| eval matches1=mvappend(matches1,"{}")']
            lines.append(f'| mvexpand matches{i}')
            for j, field in enumerate(self.fields[i]):
                alias = f'r{i}f{j}'
                lines.append(f'| spath input=matches{i} path={alias} output={alias}')
        if self.absent:
            lines += [f'| eval seen=if(r1f0>=stamp-{self.span} AND r1f0<=stamp,1,0)',
                      '| eventstats max(seen) AS blocked BY r0f1', '| where blocked=0',
                      f'| eval window_end=stamp+{self.span}']
        else:
            if self.tests:
                if self.p.get('final'):
                    lines.append('| eval window_end=cutoff')
                else:
                    lines.append('| mvexpand window_end')
            else:
                times = ', '.join(f'tonumber(r{i}f0)' for i in range(self.n))
                lines.append(f'| eval window_end=max({times})')
            if not self.p.get('final'):
                lines.append(f'| where floor(window_end/{self.span})=slot')
            for i in range(self.n):
                lines.append(f'| where r{i}f0<=window_end AND r{i}f0>=window_end-{self.width}')
            for test in self.constraints():
                lines.append('| where ' + test)
        by = ' '.join(self.groups + ['window_end'] + self.extra)
        if self.tests:
            lines += ['| stats ' + ' '.join(self.measures(False)) + ' BY ' + by,
                      '| where ' + ' AND '.join(self.tests)]
        else:
            lines += ['| dedup ' + by, '| table ' + by]
        return '\n'.join(lines + ['| eval _time=window_end'])

    def elastic(self):
        # Keep fields from the same event together while expanding role combinations.
        lines = ['FROM dac-normalized-*']
        for (f, pat), name in self.f.groks.items():
            lines.append(f'| GROK {f} """(?<{name}>{pat})"""')
        lines += ['| WHERE ' + self.f.join('or', self.pred),
                  '| EVAL stamp = TO_LONG(@timestamp) / 1000, cutoff = TO_LONG(NOW()) / 1000',
                  '| WHERE stamp <= cutoff AND d_metadata_id IS NOT NULL AND d_metadata_id != ""']
        if self.many:
            lines += ['| EVAL role = [' + ', '.join(map(str, range(self.n))) + ']', '| MV_EXPAND role',
                      '| WHERE ' + ' OR '.join(f'(role == {i} AND {v})' for i, v in enumerate(self.pred))]
        else:
            lines.append('| EVAL role = 0')
        group = ', '.join(self.groups)
        for j, name in enumerate(self.groups):
            fields = [column(self.p['keys'][r][j]) for r in self.names]
            expr = fields[-1]
            for i in reversed(range(self.n - 1)):
                expr = f'CASE(role == {i}, {fields[i]}, {expr})'
            lines += [f'| EVAL {name} = {expr}', f'| WHERE {name} IS NOT NULL AND {name} != ""']
        if not self.p.get('final'):
            lines += [f'| EVAL slot0 = stamp / {self.span}',
                      '| EVAL slot = MV_APPEND(slot0, slot0 + 1)', '| MV_EXPAND slot']
            group += ', slot'
        aggs = []
        for i, fields in enumerate(self.fields):
            parts = ['TO_STRING(stamp)'] + [f'TO_BASE64(COALESCE({column(f)}, ""))' for f in fields[1:]]
            packed = 'CONCAT(' + ', ":", '.join(parts) + ')'
            aggs.append(f'rows{i} = VALUES({packed}) WHERE role == {i}')
        if self.tests and not self.p.get('final'):
            aggs.append('window_end = VALUES(stamp)')
        lines.append('| STATS ' + ', '.join(aggs) + ' BY ' + group + ', cutoff')
        for i, fields in enumerate(self.fields):
            if self.absent and i == 1:
                lines.append('| EVAL rows1 = COALESCE(rows1, "-1:eA==")')
            lines.append(f'| MV_EXPAND rows{i}')
            fmt = ':'.join('%{part' + str(i) + '_' + str(j) + '}' for j in range(len(fields)))
            lines.append(f'| DISSECT rows{i} "{fmt}"')
            for j, field in enumerate(fields):
                fn = 'TO_LONG' if j == 0 else 'FROM_BASE64'
                alias = f'r{i}f{j}'
                lines.append(f'| EVAL {alias} = {fn}(part{i}_{j})')
            lines.append(f'| WHERE r{i}f0 IS NOT NULL')
        if self.absent:
            lines += [f'| WHERE r0f0 / {self.span} == slot', f'| WHERE r0f0 + {self.span} <= cutoff',
                      f'| EVAL seen = CASE(r1f0 >= r0f0 - {self.span} AND r1f0 <= r0f0, 1, 0)',
                      '| STATS blocked = MAX(seen) BY ' + ', '.join(self.groups + ['r0f0', 'r0f1'] + self.extra),
                      '| WHERE blocked == 0', f'| EVAL window_end = r0f0 + {self.span}']
        else:
            if self.tests:
                lines.append('| EVAL window_end = cutoff' if self.p.get('final') else '| MV_EXPAND window_end')
            else:
                lines.append('| EVAL window_end = GREATEST(' + ', '.join(f'r{i}f0' for i in range(self.n)) + ')')
            if not self.p.get('final'):
                lines.append(f'| WHERE window_end / {self.span} == slot')
            for i in range(self.n):
                lines.append(f'| WHERE r{i}f0 <= window_end AND r{i}f0 >= window_end - {self.width}')
            for test in self.constraints():
                lines.append('| WHERE ' + test)
        by = ', '.join(self.groups + ['window_end'] + self.extra)
        if not self.tests:
            return '\n'.join(lines + ['| STATS tuples = COUNT(*) BY ' + by])
        aggs, counts = [], []
        for i, (r, method, field, unit) in enumerate(self.p['metrics'].values()):
            f = self.ref(r, field)
            if method == 'count':
                method, f = 'count_distinct', self.ref(r, ID)
            if unit:
                divisor, base = (3600, 24) if unit == 'hour' else (60, 60)
                f = f'({f} / {divisor}) % {base}'
            if method == 'count_distinct':
                guard = '' if unit else f' WHERE {f} != ""'
                aggs.append(f'vals{i} = VALUES({f})' + guard)
                counts.append(f'| EVAL m{i} = MV_COUNT(vals{i})')
            else:
                fn = dict(sum='SUM', avg='AVG', stddev='STD_DEV')[method]
                aggs.append(f'm{i} = {fn}(TO_DOUBLE({f}))')
        lines += ['| STATS ' + ', '.join(aggs) + ' BY ' + by] + counts
        lines += ['| WHERE ' + ' AND '.join(t.replace(' = ', ' == ') for t in self.tests),
                  '| KEEP ' + by + ', ' + ', '.join('m' + str(i) for i in range(len(self.tests)))]
        return '\n'.join(lines)

    def aql(self):
        # Ariel returns one aggregate per key for the selected time range.
        if self.absent:
            return None, 'Requires per-login absence and a completed ingestion watermark'
        if self.n > 2:
            return None, 'Requires three independently matched events'
        if self.extra:
            return None, 'Requires a partition on only one side of the join'
        if any(edge[2] != '>' for edge in self.compares):
            return None, 'Requires a cross-event field inequality'
        if self.tests and self.many and self.compares:
            return None, 'Requires thresholds after sequence filtering'
        if self.many and any(m[1] == 'count_distinct' for m in self.p['metrics'].values()):
            return None, 'Requires role-specific distinct sets'
        if any(m[3] for m in self.p['metrics'].values()):
            return None, 'Requires UTC calendar components independent of console timezone'
        keys = list(self.p['keys'].values())
        conditions = [self.f.join('or', self.pred)]
        fields, group, tests = [], [], []
        field = self.f.field
        if self.many and keys[0] != keys[1]:
            # These inputs have mutually exclusive UDM event types.
            if self.key not in {
                'rocket_rte_web_open_proxy_pivot', 'barracuda_esg_cmd_injection', 'cisco_expressway_event_with_outbound_connection',
                'cisco_fmc_auth_bypass_rce', 'fortimail_path_traversal_null_byte_file_write',
                'geoserver_url_markers_with_outbound_connection', 'ivanti_connect_secure_chain',
                'ivanti_sentry_cmd_injection_outbound_egress', 'juniper_session_smart_cmd_injection_egress',
                'pingam_url_markers_with_login_or_egress', 'privileged_installer_replacement',
                'privileged_service_replacement', 'suspicious_voice_call_then_quick_assist',
            }:
                return None, 'Role-specific group keys may overlap on one event'
        for j, name in enumerate(self.groups):
            a, b = field(keys[0][j]), field(keys[-1][j])
            expr = a if a == b else f'IF {self.pred[0]} THEN {a} ELSE {b}'
            fields.append(f'{expr} AS {name}')
            group.append(name)
        for i, ks in enumerate(keys):
            valid = ' AND '.join(field(k) + ' IS NOT NULL' for k in ks)
            conditions.append(f'(NOT ({self.pred[i]}) OR ({valid}))' if self.many else valid)
        if self.many:
            for i, predicate in enumerate(self.pred):
                fields.append(f'SUM(IF {predicate} THEN 1 ELSE 0) AS hits{i}')
                tests.append(f'hits{i} > 0')
            if self.compares:
                (later, _, _, earlier, _), = self.compares
                fields += [f'MIN(IF {self.pred[self.idx(earlier)]} THEN starttime ELSE 9999999999999) AS firsttime',
                           f'MAX(IF {self.pred[self.idx(later)]} THEN starttime ELSE 0) AS lasttime']
                tests.append('lasttime > firsttime')
            elif self.p.get('distinct'):
                fields.append(f'UNIQUECOUNT({field(ID)}) AS identities')
                tests.append('identities >= 2')
        for i, (role, method, f, _) in enumerate(self.p['metrics'].values()):
            if self.many:
                assert method == 'count'
                expr = f'SUM(IF {self.pred[self.idx(role)]} THEN 1 ELSE 0)'
            else:
                fn = dict(count_distinct='UNIQUECOUNT', count='COUNT', stddev='STDEVP',
                          avg='AVG', sum='SUM')[method]
                expr = f'{fn}({field(f)})'
            fields.append(f'{expr} AS m{i}')
        tests.extend(self.tests)
        # Use an extra minute of retrieval, then trim to whole event seconds.
        conditions += [f'{field(ID)} IS NOT NULL', 'starttime <= NOW()',
                       f'starttime > NOW() - {(self.width + 1) * 1000}']
        return ('SELECT ' + ',\n  '.join(fields) + '\nFROM events\nWHERE ' + '\n  AND '.join(conditions) +
                '\nGROUP BY ' + ', '.join(group) + '\nHAVING ' + ' AND '.join(tests) +
                f'\nLAST {self.span // 60 + 1} MINUTES'), 'snapshot'

    def render(self, row):
        mode = 'watermark' if self.absent or self.p.get('final') else 'rolling'
        if self.dialect == 'aql':
            text, mode = self.aql()
            if not text:
                return None, mode
        else:
            text = {'sentinel': self.kql, 'spl': self.spl, 'elastic': self.elastic}[self.dialect]()
        header = comments(row, self.dialect, True).replace('Correlation required:', 'Native correlation (' + mode + '):')
        if mode == 'snapshot':
            header = header.replace(' at the final watermark', ' at query time')
        if self.dialect == 'spl':
            first, rest = text.split('\n', 1)
            text = first + '\n' + header + rest
        else:
            text = header + text
        return text + '\n', mode
