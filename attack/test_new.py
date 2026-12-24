"""Offline predicate and placement checks, no telemetry or commands executed."""
from pathlib import Path
import csv
import json
import re

ROOT = Path(__file__).resolve().parents[1]
Y = ROOT / 'google-secops-yaral'
C = ROOT / 'crowdstrike-cql'
S = ROOT / 'sentinelone-dv'
def paths(root, extension):
    return {p.stem:p for p in root.glob('*/*.' + extension) if p.stem in expected}

tests = {
    'mfa_push_denials':('Okta','Entra'),
    'asrep_no_preauth':('PreAuthType: 0','PreAuthType: 2'),
    'gpo_extension_change':('groupPolicyContainer','gPCFileSysPath','gPCFileSysPathOther'),
    's3_lifecycle_expiry':('PutBucketLifecycle','ExpirationDays=1','ExpirationDays=10'),
    'aws_bucket_listing':('ListObjectsV2','GetObject'),
    'azure_snapshot_fanout':('Microsoft.Compute/snapshots/write','Microsoft.Compute/snapshots/read'),
    'gcp_compute_delete':('v1.compute.instances.delete','v1.compute.instances.get'),
    'webhook_upload':('discord.com','/api/webhooks/','/help?next=/api/webhooks/'),
    'network_config_sweep':('Cisco IOS','show running-config','show clock'),
    'rdp_success_fanout':('LogonType=10','LogonType=3'),
    'ssh_success_fanout':('sshd','sshd-other'),
    'msiexec_remote_quiet':('msiexec.exe','https://','.msi','/q','/help'),
    'msbuild_temp_project':('MSBuild.exe',r'\Temp','.proj','.txt'),
    'netsh_helper':('netsh.exe','add helper','.dll','.txt'),
    'firewall_all_off':('netsh.exe','advfirewall','allprofiles','state off','state on'),
    'safeboot_config':('bcdedit.exe','/set','safeboot','minimal','normal'),
    'ide_tunnel_service':('code.exe','tunnel','service','install','status'),
    'keychain_dump':('security','dump-keychain',' -d',' -h'),
    'archive_sensitive_files':('7z.exe',' a ',' -p','.7z','Documents','Downloads'),
    'udev_rule_copy':('cp','/tmp/','.rules','/etc/udev/rules.d','/usr/share/doc'),
    'xdg_autostart_copy':('cp','/tmp/','.desktop','/.config/autostart','/.config/example')
}
required_terms = {'direct_prompt_injection':'%ai_direct_injection_verdicts','indirect_prompt_injection':'%ai_indirect_injection_verdicts','external_repo_upload':'%external_repo_sensitive_upload_rules','exchange_multi_mailbox':'"MailItemsAccessed"','mfa_push_denials':'"user.mfa.okta_verify.deny_push"'}
expected = set(tests) | set(required_terms)
ys, cs, ss = paths(Y,'yaral'), paths(C,'cql'), paths(S,'s1ql')
assert set(ys)==expected and len(ys)==25 and cs.keys()==ss.keys() and len(cs)==10
# Synthetic selectors, never full commands. The final value is a near miss.

def patterns(body):
    return re.findall(r'=\s*/((?:\\.|[^/\\])*)/',body)
n = 0
for key,p in ys.items():
    text = p.read_text(encoding='utf8')
    events = text.split('  events:\n')[1].split('  match:')[0]
    assert ('"PROCESS_LAUNCH"' in events)==(key in cs)
    if key=='mfa_push_denials':assert 'user.mfa.okta_verify.deny_push' in events
    pats = patterns(events)
    if pats:
        case = tests[key]
        assert len(pats)==len(case)-1, key
        for rx, sample in zip(pats,case):
            assert re.search(rx,sample,re.I),(key,rx)
            n+=1
        assert not re.search(pats[-1],case[-1],re.I),key
        n+=1
    else:
        term = required_terms[key]
        assert term in events
        n+=1
    if key in cs:
        cql=cs[key].read_text(encoding='utf8')
        s1=ss[key].read_text(encoding='utf8')
        assert pats==patterns(cql) and 'CommandLine' not in cql.split('table(')[-1]
        assert f'TgtProcName = "{case[0]}"' in s1
        for part in case[1:-1]:
            assert f'ContainsCIS "{part}"' in s1
with (ROOT/'kill-chain/coverage.csv').open(encoding='utf8') as f:
    matrix={r['ATT&CK 20.1 ID']:r for r in csv.DictReader(f)}
layer=json.loads((ROOT/'kill-chain/navigator.json').read_text(encoding='utf8'))
assert {x['techniqueID'] for x in layer['techniques']}=={k for k,v in matrix.items() if v['Repository coverage']!='None'}
for path in [ROOT/'README.md',ROOT/'attack/README.md',ROOT/'kill-chain/README.md']:
    for link in re.findall(r'\]\(([^)]+)\)',path.read_text(encoding='utf8')):
        if not link.startswith('https://'):
            assert (path.parent/link.split('#')[0]).exists(),link
print('Checked',n,'selector examples and required terms,',len(cs),'endpoint pairs and matrix/layer parity.')
