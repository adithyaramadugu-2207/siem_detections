"""Native comments for family descriptions and Enterprise ATT&CK mappings."""
import csv
import re

from common import ROOT, catalog
from requirements_text import requirement

with (ROOT / 'kill-chain/pack-coverage.csv').open(encoding='utf8') as stream:
    TECHNIQUES = {r['ATT&CK 20.1 ID']: r['Name'] for r in csv.DictReader(stream)}


def mapping(row):
    ids = row['Enterprise IDs'].split(', ') if row['Enterprise IDs'] else []
    if not ids:
        assert row['Visibility'] == 'Context'
        return 'Context only (no Enterprise technique assigned)'
    return ' | '.join(k + ' ' + TECHNIQUES[k] for k in ids) + ' (' + row['Visibility'] + ')'


def comments(row, target, candidates=False):
    if target == 'mde' and row['Family'] == 'ai_coordinated_multi_plane_orchestration':
        row = dict(row, Signal='A shell runs an IAM command. Correlate cloud and identity changes in the SIEM.',
                   Visibility='Partial', **{'Enterprise IDs': 'T1059'})
    if target == 'mde':
        signals = {
            'linux_passwd_shadow_credential_access': 'A process command references the Linux shadow password file.',
            'adfs_dkm_container_access_or_enum': 'A command references AD FS secrets, certificate retrieval or DKM enumeration.',
            'infostealer_browser_cookie_cred_access': 'A non-browser command references browser credentials or session stores.',
            'lsass_process_event_or_dump_command_markers': 'A command line contains LSASS or credential dumping markers.',
            'win_audit_log_cleared_wevtutil': 'A process runs a Windows event log clearing command.',
        }
        if row['Family'] in signals:
            row = dict(row, Signal=signals[row['Family']])
    description = re.split(r'(?<=\.) (?=[A-Z])', row['Signal'], maxsplit=1)[0]
    if candidates and row['Family'] == 'telemetry_critical_log_source_silence':
        description = 'A vendor feed reports one to four events in the last hour.'
    lines = ['Description: ' + description]
    if candidates:
        lines.append('Correlation required: ' + requirement(row['Family'], row['Category']))
    lines.append('MITRE ATT&CK: ' + mapping(row))
    left, right = {'Sigma': ('# ', ''), 'spl': ('``` ', ' ```'),
                   'aql': ('/* ', ' */')}.get(target, ('// ', ''))
    assert all('\n' not in line and '*/' not in line and '```' not in line for line in lines)
    return ''.join(left + line + right + '\n' for line in lines)


def annotate(row, target, body, candidates=False):
    header = comments(row, target, candidates)
    if target == 'spl':
        search, tail = body.split('\n', 1)
        return search + '\n' + header + tail
    return header + body


def check_sources(write=False):
    count = 0
    for key, row in catalog().items():
        for target in ('YARA-L', 'CQL', 'S1QL', 'Sigma'):
            if not row[target]:
                continue
            path = ROOT / row[target]
            if target == 'Sigma':
                standalone = ROOT / 'sigma-rules' / row['Category'] / (key + '.yml')
                if path != standalone:
                    alternate = path.read_text(encoding='utf8')
                    header = comments(row, target)
                    if not alternate.startswith(header):
                        if not write:
                            raise ValueError('Stale header: ' + str(path))
                        path.write_text(header + alternate[alternate.index('# Rule name: '):],
                                        encoding='utf8', newline='\n')
                    count += 1
                path = standalone
            original = path.read_text(encoding='utf8')
            if target == 'Sigma':
                body = original[original.index('# Rule name: '):]
                expected = annotate(row, target, body)
            else:
                # Keep the platform-specific signal, CVE and machine-readable ID list.
                head, body = original.split('\n\n', 1)
                lines = [s for s in head.splitlines() if not s.startswith('// Technique scope: ')]
                assert lines[0].startswith('// Description: ') and lines[1].startswith('// CVE: '), key
                label = next(s for s in lines if s.startswith('// MITRE ATT&CK: '))
                lines.remove(label)
                ids = re.findall(r'\bT\d{4}(?:\.\d{3})?\b', label)
                visibility = next((s.split(': ')[1] for s in lines if s.startswith('// Enterprise visibility: ')), row['Visibility'])
                scope = ' | '.join(TECHNIQUES[i] for i in ids) + ' (' + visibility + ')' if ids else 'Context only (no Enterprise technique assigned)'
                lines[2:2] = [label, '// Technique scope: ' + scope]
                expected = '\n'.join(lines) + '\n\n' + body
            if expected != original:
                if not write:
                    raise ValueError('Stale header: ' + str(path))
                path.write_text(expected, encoding='utf8', newline='\n')
            count += 1
    print(count, 'source headers checked')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    check_sources(parser.parse_args().write)
