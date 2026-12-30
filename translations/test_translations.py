"""Offline regression suite. Run after build.py without --write."""
from collections import Counter
import csv
from dialect_checks import check

from sigma.collection import SigmaCollection

from common import ROOT, catalog, load, matches, roles, source
from events import PLANS, TIME, ID, correlate, dispatch, normalize, unpack
from build import TARGETS, SHARED
from headers import comments

rows = catalog()
here = ROOT / 'translations'


def verify_inventory():
    with (here / 'index.csv').open(encoding='utf8') as f:
        index = list(csv.DictReader(f))
    assert len(index) == len(rows) and {r['Family'] for r in index} == set(rows)
    with (here / 'fields.csv').open(encoding='utf8') as f:
        fields = {r['Projected property'] for r in csv.DictReader(f)}
    queries = Counter()
    for entry in index:
        key = entry['Family']
        row = rows[key]
        assert entry['Collector'] == key or frozenset((entry['Collector'], key)) in SHARED
        for target in TARGETS:
            if target == 'mde' and not row['CQL']:
                assert not entry[target]
                continue
            query = (ROOT / entry[target]).read_text(encoding='utf8')
            header = comments(row, target, entry['Mode'] != 'single' and target != 'mde')
            offset = query.index('\n') + 1 if target == 'spl' else 0
            assert query.startswith(header, offset), entry[target]
            expected = entry['Mode'] != 'single' and target != 'mde'
            assert query.count('Correlation required:') == int(expected), entry[target]
            if expected:
                plan = PLANS.get(key) or load(row)[-1]['correlation']
                span = plan.get('window') or plan['timespan']
                line = next(x for x in header.splitlines() if 'Correlation required:' in x)
                assert span in line and 'Description:' not in line, entry[target]
            query = query[:offset] + query[offset + len(header):]
            body = '\n'.join(x for x in query.splitlines() if not x.startswith('//'))
            assert body and '\x00' not in body and '\uFFFD' not in body, entry[target]
            assert body.startswith(dict(mde=('Device', 'union ', 'let '), sentinel='DetectionEvents_CL\n',
                                        spl='index=detections ', aql='SELECT ', elastic='FROM dac-normalized-*')[target])
            if target == 'mde':
                assert 'TimeGenerated' not in body and 'Device' in body
                assert 'RemoteIP' not in body or 'DeviceNetworkEvents' in body
                assert 'RegistryKey' not in body or 'DeviceRegistryEvents' in body
            else:
                assert 'd_body' in body and 'd_source' in body
                for doc in roles(load(row)):
                    assert source(doc) in body
            if target in ('elastic', 'spl', 'aql'):
                check(target, body, fields)
            queries[target] += 1
    print('Translated inventory:', dict(queries))
    files = [p for root in ('sigma-rules', 'kill-chain') for p in (ROOT / root).rglob('*.yml')]
    for p in files:
        SigmaCollection.from_yaml(p.read_text(encoding='utf8'))
    print(len(files), 'Sigma files parsed')


def check_correlations():
    counts = Counter()
    for key, row in rows.items():
        docs = load(row)
        if 'correlation' not in docs[-1]:
            continue
        corr = docs[-1]['correlation']
        kind = corr['type']
        counts[kind] += 1
        # Isolate the window from the detector. Use the real group, aliases, metric and duration.
        for d in docs[:-1]:
            d['detection'] = {'role': {'role': d['name']}, 'condition': 'role'}
        span = int(corr['timespan'][:-1]) * {'m': 60, 'h': 3600}[corr['timespan'][-1]]
        condition = corr.get('condition', {})
        limit = condition.get('gte', condition.get('eq', condition.get('lt', len(docs)-1)))

        def inputs(count, distinct=True):
            result = []
            for i in range(count):
                doc = docs[i % (len(docs)-1)]
                name = doc['name']
                e = {'role': name, ID: str(i), TIME: 1000 + i if 'temporal' in kind else 1000}
                for f in corr['group-by']:
                    e[corr.get('aliases', {}).get(f, {}).get(name, f)] = 'group'
                if 'field' in condition:
                    e[condition['field']] = limit if kind == 'value_sum' else str(i if distinct else 0)
                result.append((source(doc), e))
            return result

        def run(data):
            return list(correlate(key, docs, data, 1000 if 'lt' in condition else None))

        if 'lt' in condition:
            assert run(inputs(limit-1)) and not run(inputs(limit)), key
            continue
        data = inputs(1 if kind == 'value_sum' else limit)
        assert run(data), key
        assert not run(data[:-1]), key
        if len(data) > 1:
            assert not run(data[:-1] + [data[-2]]), key
            data[-1][1][TIME] = 1000 + span
            assert not run(data), key
        if kind == 'value_count' and limit > 1:
            assert not run(inputs(limit, False)), key
        if kind == 'temporal_ordered':
            reverse = inputs(limit)[::-1]
            for i, (_, event) in enumerate(reverse):
                event[TIME] = i + 1
            assert not run(reverse), key
    print('Window boundaries:', dict(counts))


def fixtures():
    def blocks(n, accounts):
        for i in range(n):
            yield 'udm.normalized', {TIME: 895+i, ID: str(i), 'principal.ip': '192.0.2.1',
                'target.user.userid': str(i % accounts), 'metadata.event_type': 'USER_LOGIN',
                'security_result.action': 'BLOCK'}

    def alerts(key, n, accounts):
        return {x['family'] for x in dispatch(key, rows, blocks(n, accounts))}

    login = 'idp_brute_force_single_account_lockout'
    assert alerts(login, 10, 1) == {login} and not alerts(login, 9, 1)
    assert not alerts(login, 10, 2)
    low = 'blocked_logins_15_events_ten_accounts'
    high = 'blocked_logins_50_events_25_accounts'
    assert alerts(low, 15, 10) == {low}
    assert alerts(low, 50, 25) == {low, high}
    assert not alerts(low, 50, 9)
    tag, event = next(blocks(1, 1))
    assert unpack(normalize(tag, event, event)) == (tag, event)
    key = 'windows_shell_explorer_external_smb_coercion'
    doc = load(rows[key])[0]
    smb = {'metadata.event_type': 'NETWORK_CONNECTION', 'network.direction': 'OUTBOUND',
           'principal.process.file.full_path': r'C:\Windows\explorer.exe',
           'target.port': 445, 'target.ip': '192.0.2.4'}
    assert matches(doc, smb)
    assert not matches(doc, {**smb, 'target.ip': '172.31.0.5'})
    assert not matches(doc, {**smb, 'target.port': 443})
    mde = (ROOT / 'mde-kql/windows-endpoint' / (key+'.kql')).read_text(encoding='utf8')
    assert 'RemotePort == 445' in mde and 'RemotePort == 139' in mde and 'not((RemoteIP' in mde
    doc = {'detection': {'include': {'CommandLine|contains|all': ['abc', 'def']},
                         'exclude': {'ref.allowed': True}, 'condition': 'include and not exclude'}}
    assert matches(doc, {'CommandLine':'ABC DEF', 'ref.allowed':False})
    assert not matches(doc, {'CommandLine':'ABC DEF'})
    assert not matches(doc, {'CommandLine':'ABC', 'ref.allowed':False})
    print('Collector routing, normalization, negation and endpoint fixtures passed')



def appliance_and_endpoint_fixtures():
    host, target, kind = 'principal.hostname', 'target.hostname', 'metadata.event_type'
    ip, port = 'principal.ip', 'target.port'
    vendor, desc = 'metadata.vendor_name', 'metadata.description'
    user, actor = 'principal.user.userid', 'target.user.userid'
    flow = {kind: 'NETWORK_CONNECTION', 'network.direction': 'OUTBOUND', port: 22}
    shell = {kind: 'PROCESS_LAUNCH', host: 'app', 'target.process.file.full_path': 'cmd.exe'}

    def pair(key, first, second, benign):
        docs = load(rows[key])

        def hit(a, b):
            return list(correlate(key, docs, [
                (source(docs[0]), {TIME: 100, ID: '1', **a}),
                (source(docs[1]), {TIME: 101, ID: '2', **b})], None))

        assert hit(first, second), key
        assert not hit(first, {**second, **benign}), key
        assert not hit(first, {**second, host: 'other', target: 'other', ip: '192.0.2.2'}), key

    pair('vmware_vcenter_syslog_traversal_rce_egress',
         {vendor: 'VMware', 'metadata.product_name': 'vCenter', desc: 'syslog ../', ip: '192.0.2.1'},
         {**flow, ip: '192.0.2.1'}, {port: 443})
    pair('fortinet_forticloud_sso_rogue_admin',
         {vendor: 'Fortinet', target: 'fw', kind: 'USER_LOGIN', desc: 'FortiCloud SSO'},
         {vendor: 'Fortinet', target: 'fw', kind: 'USER_CREATION'}, {kind: 'USER_LOGIN'})
    pair('rocket_rte_web_open_proxy_pivot',
         {target: 'web', kind: 'NETWORK_HTTP', 'target.url': '/terminal', 'network.http.response_code': 101},
         {**flow, host: 'web'}, {'network.direction': 'INBOUND'})
    pair('windows_defender_bluehammer_redsun_lpe',
         {host: 'app', kind: 'FILE_MOVE', user: 'alice',
          'src.file.full_path': r'C:\ProgramData\Microsoft\Windows Defender\example'},
         {**shell, user: 'SYSTEM', actor: 'S-1-5-18'}, {actor: 'alice'})
    doc = load(rows['fortinet_forticlient_ems_sqli_rce'])[0]
    parent = 'principal.process.file.full_path'
    assert matches(doc, {**shell, parent: r'C:\EMS\FcmService.exe'})
    assert not matches(doc, {**shell, parent: 'notpostgres.exe'})


if __name__ == '__main__':
    appliance_and_endpoint_fixtures()
    verify_inventory()
    check_correlations()
    fixtures()
