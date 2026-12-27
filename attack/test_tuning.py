"""Check every base rule and exercise each routing boundary without live traffic."""
import csv
from pathlib import Path
import re
from triage_score import POLICY, TESTS, priority

root = Path(__file__).resolve().parents[1]
with (root / 'attack/families.csv').open(encoding='utf8') as f:
    families = {r['Family']: r for r in csv.DictReader(f)}
assert set(families) == set(POLICY)
ranges = {'LOW': (20, 39), 'MEDIUM': (40, 69), 'HIGH': (70, 89), 'CRITICAL': (90, 100)}
cases = 0
for key, entry in families.items():
    r = POLICY[key]
    y = (root / entry['YARA-L']).read_text(encoding='utf8')
    assert r['Benign activity and triage'].strip(), key
    assert r['Match'] == y.split('  match:')[1].split('  outcome:')[0].strip(), key
    assert r['Base condition'] == y.split('  condition:')[1].split('  options:')[0].strip(), key
    assert 'severity = "' + r['Base severity'] + '"' in y, key
    base = int(r['Base score'])
    lo, hi = ranges[r['Base severity']]
    assert lo <= base <= hi and priority(key, {}) == base, key
    expected = str(base)
    if TESTS[key]:
        upper = int(r['Escalated score'])
        assert base < upper <= 100, key
        expected = f"if({r['Escalation condition']}, {upper}, {base})"
        metrics = {name: minimum for name, op, minimum in TESTS[key]}
        assert priority(key, metrics) == upper, key
        for name, op, minimum in TESTS[key]:
            assert '$' + name + ' = ' in y.split('$risk_score =')[0], key
            for bad in [minimum - 1, None, False, 'unknown', float('nan')]:
                assert priority(key, {**metrics, name: bad}) == base, key
            above = priority(key, {**metrics, name: minimum + 1})
            assert above == (base if op == '=' else upper), key
            cases += 1
        for definition in r['Metric definitions'].split(' | '):
            assert definition and definition in y, (key, definition)
    assert re.findall(r'(?m)^    \$risk_score = (.+)$', y) == [expected], key

samples = {
    'cloud_root_account_console_login': ('arn:aws:iam::123456789012:root', 'grassroots'),
    'db_new_sysadmin_or_superuser_created': ('CREATE ROLE analyst SUPERUSER', 'CREATE LOGIN analyst'),
    'db_mssql_xp_cmdshell_enabled_or_exec': ('EXEC xp_cmdshell', "sp_configure 'xp_cmdshell', 0"),
    'idp_ad_domain_admin_group_addition': ('Domain Admins', 'Test Domain Admins'),
    'idp_ad_kerberoasting_rc4_tgs_burst': ('Ticket Encryption Type: 0x17', 'Failure Code: 0x17'),
    'blocked_logins_mfa_or_denial_markers': ('MFA push denied', 'session timeout'),
    'vpn_local_admin_account_created_on_gateway': ('role=admin', 'role=guest'),
    'idp_conditional_access_policy_modified': ('policy disabled', 'policy description updated'),
}
for family, (hit, miss) in samples.items():
    rx = POLICY[family]['Metric definitions'].split(chr(96))[1]
    assert re.search(rx, hit) and not re.search(rx, miss), family
print(len(families), 'base checks,', cases, 'routing boundaries,', len(samples), 'positive/negative regex pairs')
