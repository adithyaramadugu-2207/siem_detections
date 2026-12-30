"""Defender Advanced Hunting. Specialize each role to observable sensor events."""
import re
from common import pattern, select, roles
from render import combine, kql_regex, quote

TABLES = {
    'PROCESS_LAUNCH': ('DeviceProcessEvents', 'ProcessCreated'),
    'FILE_CREATION': ('DeviceFileEvents', 'FileCreated'),
    'FILE_MODIFICATION': ('DeviceFileEvents', 'FileModified'),
    'FILE_DELETION': ('DeviceFileEvents', 'FileDeleted'),
    'FILE_MOVE': ('DeviceFileEvents', 'FileRenamed'),
    'NETWORK_CONNECTION': ('DeviceNetworkEvents', 'ConnectionSuccess', 'ConnectionFailed'),
    'REGISTRY_MODIFICATION': ('DeviceRegistryEvents', 'RegistryValueSet', 'RegistryKeyCreated'),
    'THREAD': ('DeviceEvents', 'CreateRemoteThreadApiCall'),
    'PROCESS_OPEN': ('DeviceEvents', 'OpenProcessApiCall'),
}


def join(op, clauses):
    stop = op == 'or'
    if stop in clauses:
        return stop
    kept = [v for v in clauses if not isinstance(v, bool)]
    return combine(op, kept) if kept else not stop


def negate(x):
    return not x if isinstance(x, bool) else 'not(' + x + ')'


def path(prefix):
    folder = prefix + 'FolderPath'
    name = prefix + 'FileName'
    return (f'iif({folder} endswith {name}, {folder}, '
            f'strcat({folder}, iif({folder} startswith "/", "/", "\\\\"), {name}))')


def branch(kind, doc):
    table, *actions = TABLES[kind]
    proc = kind == 'PROCESS_LAUNCH'
    target = proc or kind in ('THREAD', 'PROCESS_OPEN')
    columns = {
        'principal.hostname': 'DeviceName', 'metadata.id': 'tostring(ReportId)',
        'principal.user.userid': 'InitiatingProcessAccountName',
        'principal.process.file.full_path': path('InitiatingProcess'),
        'principal.process.command_line': 'InitiatingProcessCommandLine',
        'target.process.file.full_path': path('') if target else None,
        'target.process.command_line': 'ProcessCommandLine' if proc else None,
        'target.user.userid': 'AccountName' if proc else None,
        'src.file.full_path': path('Previous') if kind == 'FILE_MOVE' else None,
        'target.file.full_path': path('') if table == 'DeviceFileEvents' else None,
        'target.registry.registry_key': 'RegistryKey' if table == 'DeviceRegistryEvents' else None,
        'target.ip': 'RemoteIP' if table == 'DeviceNetworkEvents' else None,
        'target.port': 'RemotePort' if table == 'DeviceNetworkEvents' else None,
        'Image': path(''), 'ParentImage': path('InitiatingProcess'), 'CommandLine': 'ProcessCommandLine',
    }

    if doc.get('name', '').startswith('windows_defender_bluehammer_redsun_lpe_'):
        if proc:
            columns['target.user.userid'] = 'iif(AccountSid == "S-1-5-18", "SYSTEM", AccountName)'
        else:
            columns['principal.user.userid'] = 'iif(InitiatingProcessAccountSid == "S-1-5-18", "SYSTEM", InitiatingProcessAccountName)'

    def atom(field, mode, value):
        if field == 'metadata.event_type':
            return kind == value
        if field == 'metadata.log_type':
            return kind == 'THREAD' and value == 'WINDOWS_SYSMON'
        if field == 'metadata.product_event_type':
            return kind == 'THREAD' and str(value) == '8'
        if field == 'network.direction':
            return kind == 'NETWORK_CONNECTION' and value == 'OUTBOUND'
        if field in ('metadata.description', 'metadata.product_name'):
            return False
        key = columns[field]
        if key is None:
            return False
        if mode == 'cidr':
            return 'ipv4_is_in_range(RemoteIP, ' + quote(value) + ')'
        if field == 'target.port':
            return f'RemotePort == {int(value)}'
        if value == '.+' and mode == 're':
            return 'isnotempty(' + key + ')'
        if mode in ('contains', 'contains|all', 'endswith', 'startswith'):
            return f'({key} {mode.split("|")[0]} {quote(value)})'
        return kql_regex(key, pattern(mode, value))

    predicate = select(doc, atom, join, negate)
    if predicate is False:
        return None
    if predicate is True:
        raise ValueError('Unrestricted event branch')
    where = 'ActionType in (' + ', '.join(map(quote, actions)) + ')'
    if kind == 'NETWORK_CONNECTION':
        where += ' and isnotempty(RemoteIP)'
    return table + '\n| where ' + where + '\n| where ' + predicate


def render(key, docs):
    branches = []
    gaps = set()
    for doc in roles(docs):
        text = str(doc['detection'])
        if key == 'ai_coordinated_multi_plane_orchestration' and 'PROCESS_LAUNCH' not in text:
            gaps.add('identity and cloud roles require SIEM')
            continue
        kinds = [k for k in TABLES if k in text]
        if 'WINDOWS_SYSMON' in text:
            kinds.append('THREAD')
        if not kinds:
            kinds = ['PROCESS_LAUNCH']
        for flag in ('FILE_READ', 'FILE_OPEN', 'SYSTEM_AUDIT_LOG_WIPE', '4662', 'PROCESS_OPEN', 'WINDOWS_SYSMON'):
            if flag in text:
                gaps.add(flag + ' requires SIEM confirmation')
        for kind in kinds:
            result = branch(kind, doc)
            if result:
                branches.append(result)
    if not branches:
        raise ValueError(key)
    query = branches[0] if len(branches) == 1 else 'union ' + ',\n'.join('(' + x + ')' for x in branches)
    corr = docs[-1].get('correlation')
    if corr and corr['type'] == 'event_count':
        who = ', InitiatingProcessAccountName' if 'principal.user.userid' in corr['group-by'] else ''
        query = ('let hits = materialize(\n' + query + '\n| project Timestamp, DeviceId, DeviceName, ReportId' + who +
                 ');\nhits\n| join kind=inner (hits | project DeviceId' + who +
                 ', Prior=Timestamp) on DeviceId' + who + '\n| where Prior <= Timestamp and Prior > Timestamp - ' +
                 corr['timespan'] + '\n| summarize Attempts=count() by Timestamp, DeviceId, DeviceName, ReportId' +
                 who + '\n| where Attempts >= ' + str(corr['condition']['gte']))
    elif key == 'windows_defender_bluehammer_redsun_lpe':
        files = 'union ' + ',\n'.join('(' + x + ')' for x in branches[:-1])
        query = ('let writes = ' + files + '\n| project DeviceId, WriteTime=Timestamp, WrittenFile=FileName;\n' +
                 branches[-1] + '\n| join kind=inner (writes) on DeviceId\n| where abs(Timestamp - WriteTime) < 5m')
    elif key == 'windows_blf_write_and_system_shell':
        query = ('let writes = ' + branches[0] + '\n| project DeviceId, WriteTime=Timestamp, FileName;\n' +
                 branches[1] + '\n| join kind=inner (writes) on DeviceId\n| where abs(Timestamp - WriteTime) < 5m')
    if gaps:
        query = '// Endpoint evidence only. ' + '. '.join(sorted(gaps)) + '.\n' + query
    return query, sorted(gaps)
