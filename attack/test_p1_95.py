"""Offline checks for the 95-ID review. Never execute event fragments."""
import csv
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def rows(name, key):
    with (root / name).open(encoding='utf8') as f:
        records = list(csv.DictReader(f))
    index = {r[key]: r for r in records}
    assert len(records) == len(index)
    return index


import json
from collections import defaultdict

prior = rows('attack/p1-followup.csv','ID')
review = rows('attack/p1-95.csv','ID')
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))
entries = {r['techniqueID']: r for r in layer['techniques']}
assert len(review) == 95 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
for k,r in review.items():
    assert r['Decision'] and r['Technique'] == matrix[k]['Name']
    if r['Disposition']=='Deferred':
        assert not r['Family']
        if matrix[k]['Repository coverage']=='None':
            assert r['Decision'] in matrix[k]['Review']
    else:
        assert r['Family'] in entries[k]['comment']
        assert r['Visibility'] == families[r['Family']]['Visibility']
        assert r['Family'] in matrix[k][r['Visibility']+' families'].split(', ')
assert families['mavinject_library']['Enterprise IDs']=='T1218.013, T1055.001'
assert review['T1055.001']['Disposition']=='Remapped'

examples = {
    'shim_install':[' -q ', '\\Temp\\', '.sdb'],
    'profile_append':['Add-Content', '\\WindowsPowerShell\\','profile.ps1','FromBase64String'],
    'user_com_library':[' add ',r'HKCU\Software\Classes\CLSID',r'\InprocServer32',' /ve ',' /d ','\\Users\\Public\\','.dll'],
    'reg_lsa_authentication_packages_write_request':[' add ',r'\Control\Lsa','/v ','Authentication Packages','REG_MULTI_SZ',' /d '],
    'print_processor_library':[' add ',r'\Control\Print\Environments','\\Print Processors\\','/v Driver',' /d ','.dll'],
    'network_provider_library':[' add ','\\Services\\',r'\NetworkProvider','/v ProviderPath',' /d ','\\Users\\','.dll'],
    'powershell_recursive_downloads_unblock_file':['Get-ChildItem',r'\Downloads','-Recurse','Unblock-File'],
    'extension_insecure_update':[' add ',r'\Google\Chrome\ExtensionInstallForcelist',' /d ','a'*32+';http://'],
    'temporary_vsix':['--install-extension','\\Temp\\','.vsix','--force'],
    'outlook_addin_load':[' add ','\\Microsoft\\Office\\Outlook\\Addins\\','/v LoadBehavior','REG_DWORD',' /d 3'],
    'appcmd_public_dll_module_install_request':[' install module ','/image:','\\Users\\Public\\','.dll'],
    'privileged_restart_container':[' run ','--restart=always','--privileged',' -v /:/'],
}
central = {
    'external_logon_script':['"5136"','scriptPath:ValueAdded:UNC','not $e.target.hostname in %approved_logon_script_hosts'],
    'domain_federation_change':['Set federation settings on domain','%protected_federated_domains','%federation_change_operators'],
    'factory_admin_session':['%factory_admin_remote_logins','%production_appliances','%appliance_admin_bastions'],
    'delegated_partner_role':['%delegated_partner_tenants','%managed_customer_tenants','administrative_domain != $e.target.administrative_domain'],
    'hybrid_cloud_role_change':['$actor, $session over 15m after $login','$login and $grant','%protected_directory_roles'],
    'exchange_transport_install':['Install-TransportAgent','%protected_exchange_servers','%transport_deployers'],
    'bluetooth_sensitive_transfer':['%completed_bluetooth_sends','%sensitive_unmanaged_bluetooth_policies','target.file.size > 0'],
    'uniform_sensitive_uploads':['$actor, $site, $object_id, $size over 10m','count_distinct($e.metadata.product_log_id)','%sensitive_unmanaged_upload_policies'],
}
selected={r['Family']:k for k,r in review.items() if r['Disposition']=='Added'}
assert set(selected)==(examples.keys() | central.keys())
for name,key in selected.items():
    entry=families[name]
    y=(root/entry['YARA-L']).read_text(encoding='utf8')
    if name in central:
        assert not entry['CQL'] and not entry['S1QL']
        assert all(term in y for term in central[name]), name
        if name!='external_logon_script':
            assert 'action = "ALLOW"' in y
        if name=='hybrid_cloud_role_change':
            for field in ['network.session_id = $session','principal.user.userid = $actor','action = "ALLOW"']:
                assert y.count(field)==2
        if name=='uniform_sensitive_uploads':
            low,high,minimum=map(int,re.findall(r'(?:sent_bytes >= |sent_bytes < |parts >= )(\d+)',y))
            def triggers(records):
                groups=defaultdict(set)
                for obj,size,part in records:
                    if low<=size<high:
                        groups[obj,size].add(part)
                return any(len(v)>=minimum for v in groups.values())
            parts=[('a',65536,i) for i in range(12)]
            assert triggers(parts) and not triggers(parts[:-1]+parts[:1])
            assert not triggers(parts[:-1]+[('b',65536,11)])
            assert not triggers(parts[:-1]+[('a',65537,11)])
            for size in (65535,1048576):
                assert not triggers([('a',size,i) for i in range(12)])
        continue
    c = (root / entry['CQL']).read_text(encoding='utf8')
    s = (root / entry['S1QL']).read_text(encoding='utf8')
    patterns = re.findall(r'(?m)^    \$e.target.process.command_line = /(.+)/ nocase', y)
    assert patterns == re.findall(r'CommandLine=/(.+)/i', c)
    assert len(patterns) == len(examples[name])
    for pat, sample in zip(patterns, examples[name]):
        assert re.search(pat, sample, re.I) and not re.search(pat, 'neutral', re.I), (name, pat)
    image = re.search(r'TgtProcName = "([^"]+)"', s)[1]
    for pat in (re.search(r'full_path = /(.+)/ nocase', y)[1], re.search(r'ImageFileName=/(.+)/i', c)[1]):
        assert re.search(pat, image) and not re.search(pat, 'other'+image)
    fragments = ''.join(examples[name]).lower()
    literals = re.findall(r'AND TgtProcCmdLine ContainsCIS "([^"]+)"', s)
    assert literals and all(term.lower() in fragments for term in literals), name
    if name=='shim_install':
        assert 'not $e.target.process.command_line' in y and 'CommandLine!=' in c and 'AND NOT' in s
    if name=='extension_insecure_update':
        assert not re.search(patterns[-1],'a'*32+';https://')
    if name=='privileged_restart_container':
        assert not re.search(patterns[-1],' -v /data:/app')
print('95 P1 decisions, 12 endpoint pairs, eight SIEM selections and one remapping checked')
