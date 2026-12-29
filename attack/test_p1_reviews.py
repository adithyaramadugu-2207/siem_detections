"""Offline checks for P1 reviews. Never execute event fragments."""


import json
import re
from collections import defaultdict


if __package__:
    from .review_checks import families, matrix, root, rows, run_reviews
else:
    from review_checks import families, matrix, root, rows, run_reviews


layer = json.loads((root/'kill-chain/navigator.json').read_text(encoding='utf8'))


entries = {r['techniqueID']: r for r in layer['techniques']}


def check_decisions(review):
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


def check_95():
    prior = rows('attack/p1-followup.csv','ID')
    review = rows('attack/p1-95.csv','ID')
    assert len(review) == 95 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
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


def check_74():
    prior = rows('attack/p1-95.csv','ID')
    review = rows('attack/p1-74.csv','ID')
    assert len(review) == 74 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    examples = {
        'test_signing_enabled':[' /set ', ' testsigning on'],
        'sip_provider_redirect':[' add ',r'\Cryptography\OID\EncodingType 0\CryptSIPDllGetSignedDataMsg','/v Dll',' /d ',r'\Users\Public','.dll'],
        'user_settings_redirect':[' add ',r'HKCU\Software\Classes\ms-settings\shell\open\command',' /ve ',' /d ','powershell.exe'],
        'domain_manager_override':['APPDOMAIN_MANAGER_ASM',' /M'],
        'user_text_handler':[' add ',r'HKCU\Software\Classes\txtfile\shell\open\command',' /ve ',' /d ','powershell.exe'],
        'privacy_database_update':['com.apple.TCC/TCC.db','update access','auth_value','kTCCService'],
        'temporary_login_item':['make login item','/tmp/','hidden:true'],
        'emond_rule_stage':[' /tmp/',' /etc/emond.d/rules/','.plist'],
        'legacy_startup_copy':[' -R ',' /tmp/',' /Library/StartupItems/'],
        'privileged_applescript_temp':['do shell script','with administrator privileges','/tmp/'],
    }
    central = {
        'device_aaa_fallback':['%applied_aaa_changes','%production_appliances','%aaa_change_operators',' none$'],
        'esxi_unapproved_vib':['%completed_vib_signature_overrides','%protected_esxi_hosts','not $e.target.file.sha256 in %approved_vib_sha256'],
        'certificate_identity_conflict':['"4887"','%authentication_templates','%protected_certificate_subjects','userid != $e.target.user.userid','%delegated_enrollment_agents'],
        'access_token_device_conflict':['$actor, $audience, $token_id over 5m','%accepted_delegated_token_events','count_distinct($e.principal.asset_id)','count_distinct($e.principal.ip)'],
        'hourly_sensitive_transfer':['$actor, $site, $policy over 150m','%completed_upload_events','timestamp.get_hour','timestamp.get_minute','sent_bytes > 0'],
    }
    selected={r['Family']:k for k,r in review.items() if r['Disposition']=='Added'}
    assert set(selected)==(examples.keys() | central.keys())
    for name,key in selected.items():
        entry=families[name]
        y=(root/entry['YARA-L']).read_text(encoding='utf8')
        if name in central:
            assert not entry['CQL'] and not entry['S1QL']
            assert all(term in y for term in central[name]), name
            if name!='certificate_identity_conflict':
                assert 'action = "ALLOW"' in y
            if name=='hourly_sensitive_transfer':
                hours, minutes = map(int, re.search(r'\$hours >= (\d+) and \$minutes = (\d+)',y).groups())
                def cadence(times):
                    return len({h for h,m in times}) >= hours and len({m for h,m in times}) == minutes
                assert cadence([(23,5),(0,5),(1,5)])
                assert not cadence([(23,5),(0,5),(1,6)])
                assert not cadence([(23,5),(0,5),(0,5)])
            if name=='access_token_device_conflict':
                thresholds = list(map(int,re.findall(r'>= (\d+)',y)))
                assert thresholds == [2,2,2]
                def conflict(events):
                    return all(len(set(column)) >= limit for column,limit in zip(zip(*events),thresholds))
                assert conflict([('a','x',1),('b','y',2)])
                assert not conflict([('a','x',1),('a','y',2)])
                assert not conflict([('a','x',1),('b','x',2)])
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
        if name=='test_signing_enabled':
            assert not re.search(patterns[-1], ' testsigning off', re.I)
        if name=='emond_rule_stage':
            assert not re.search(patterns[1], ' /etc/emond.d/rules.old')
    print('74 decisions, ten endpoint pairs and five central selections checked')


def check_59():
    prior = rows('attack/p1-74.csv','ID')
    review = rows('attack/p1-59.csv','ID')
    assert len(review) == 59 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    examples = {
        'word_template_replace':['Copy-Item',r'\Downloads',r'-Destination C:\Microsoft\Templates\Normal.dotm',r'\Microsoft\Templates\Normal.dotm','-Force'],
        'powershell_encoded_startup_shortcut_markers':['CreateShortcut',r'\Start Menu\Programs\Startup','.lnk','.TargetPath','.Arguments','-EncodedCommand','.Save()'],
        'public_path_prepend':[' PATH C:\\Users\\Public\\sample;',r'C:\Users\Public',' /M'],
        'shell_exit_trap':[' -c ','trap ','/tmp/','curl ','https://',' EXIT'],
        'temporary_dylib_insert':[' /tmp/sample.dylib ','/Applications/','.app/Contents/MacOS/'],
    }
    central = {
        'remote_com_shell':['$host, $pid over 2m after $rpc','$rpc and $child','%completed_remote_mmc_activations','%approved_com_clients'],
        'unmanaged_remote_console':['$asset over 30m after $device','$device and $session','%verified_remote_kvm_attachments','%established_external_console_sessions'],
        'external_sftp_delivery':['%completed_sftp_public_key_exchange','%sensitive_unmanaged_upload_policies','%approved_sftp_partners','sent_bytes >= 1048576'],
        'chat_secret_reads':['%confirmed_message_reads','%chat_credential_classifiers','count_distinct($e.target.resource.name)','count_distinct($e.network.session_id)','$messages >= 5 and $conversations >= 2'],
    }
    selected={r['Family']:k for k,r in review.items() if r['Disposition']=='Added'}
    assert set(selected)==(examples.keys() | central.keys())
    for name,key in selected.items():
        entry=families[name]
        y=(root/entry['YARA-L']).read_text(encoding='utf8')
        if name in central:
            assert not entry['CQL'] and not entry['S1QL']
            assert all(term in y for term in central[name]), name
            assert 'action = "ALLOW"' in y
            if name=='remote_com_shell':
                assert y.count('hostname = $host') == y.count('process.pid = $pid') == 2
            if name=='unmanaged_remote_console':
                assert y.count('asset_id = $asset') == 2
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
        if name=='public_path_prepend':
            assert not re.search(patterns[0],r' PATH C:\Windows;C:\Users\Public\sample;',re.I)
        if name=='word_template_replace':
            assert not re.search(patterns[2],r'-Destination C:\Backup\Normal.dotm',re.I)
    print('59 P1 decisions, five endpoint pairs and four central selections checked')


def check_50():
    prior = rows('attack/p1-59.csv','ID')
    review = rows('attack/p1-50.csv','ID')
    assert len(review) == 50 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    examples = {
        'proc_memory_write':[' of=/proc/123/mem ',' if=/tmp/example'],
        'outlook_remote_homepage':[' add ',r'\Microsoft\Office',r'\Outlook\WebView\Inbox','/v URL ','/d http://example.invalid'],
        'temporary_app_signing':['--force','--sign','Developer ID Application:','/tmp/sample.app'],
        'untrusted_installer_package':['-allowUntrusted',' -pkg /tmp/sample.pkg',' -target /'],
        'applescript_terminal_keystroke_curl_markers':['System Events','keystroke','Terminal','curl ','https://'],
    }
    central = {
        'replaced_image_control_channel':['"WINDOWS_SYSMON"','"25"','"Image is replaced"','$host, $guid over 10m after $image','%confirmed_c2_rules','$image and $flow','sent_bytes > 0'],
        'unexpected_saml_signer':['%successful_signed_saml_logins','%privileged_saml_users','%protected_saml_apps','not $e.target.resource.name in %authorized_saml_signers'],
    }
    selected={r['Family']:k for k,r in review.items() if r['Disposition']=='Added'}
    assert set(selected)==(examples.keys() | central.keys())
    for name,key in selected.items():
        entry=families[name]
        y=(root/entry['YARA-L']).read_text(encoding='utf8')
        if name in central:
            assert not entry['CQL'] and not entry['S1QL']
            assert all(term in y for term in central[name]), name
            assert 'action = "ALLOW"' in y
            if name=='replaced_image_control_channel':
                assert y.count('hostname = $host') == y.count('product_specific_process_id = $guid') == 2
            else:
                fingerprint = re.search(r'resource.name = /(.+)/',y)[1]
                assert re.fullmatch(fingerprint,'a'*64) and not re.fullmatch(fingerprint,'unknown')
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
        if name=='proc_memory_write':
            assert not re.search(patterns[0], ' if=/proc/123/mem ')
            assert not re.search(patterns[0], ' of=/proc/self/mem ')
        if name=='temporary_app_signing':
            assert not re.search(patterns[-1], '/Applications/sample.app')
    print('50 decisions, five endpoint pairs and two central rules checked')


def check_43():
    prior = rows('attack/p1-50.csv','ID')
    review = rows('attack/p1-43.csv','ID')
    assert len(review) == 43 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1574.009': ([r'C:\Windows\services.exe', r'C:\Program.exe'], ['other.exe', r'C:\Apps\Program.exe']),
        'T1555.004': (['vaultcmd.exe', 'excel.exe', '/listcreds:'], ['cmd.exe', 'explorer.exe', '/list']),
        'T1547.007': (['/usr/bin/defaults', '-currentHost', ' write ', 'com.apple.loginwindow', 'TALAppsToRelaunchAtLogin', '/tmp/', '.app'],
                      ['sh', '-globalDomain', ' read ', 'com.apple.other', 'OtherKey', '/Applications/', '.txt'])
    }
    central = {
        'T1048.001': ['%completed_symmetric_only_transfers', '%sensitive_unmanaged_upload_policies', 'not $e.target.hostname in %approved_shared_key_destinations'],
        'T1137.005': ['%committed_inbox_rule_changes', '%enabled_executable_rule_findings', '$rule_id'],
        'T1606.001': ['$issue.target.user.userid != $use.target.user.userid', '%privileged_cookie_subjects', '%accepted_signed_cookie_events', '%successful_cookie_issuance']
    }
    assert set(cases) | set(central) == {k for k,r in review.items() if r['Family']}
    for k in set(cases) | set(central):
        rule = families[review[k]['Family']]
        body = (root/rule['YARA-L']).read_text(encoding='utf8')
        assert bool(rule['CQL']) == bool(rule['S1QL']) == (k in cases)
        if k in central:
            assert all(token in body for token in central[k])
            if k == 'T1606.001':
                assert body.count('network.session_id = $issuance') == 2
                assert body.count('target.application = $app') == 2
            continue
        positive, negative = cases[k]
        patterns = re.findall(r' = /(.+)/ nocase', body)
        assert len(patterns) == len(positive)
        for pattern, yes, no in zip(patterns, positive, negative):
            assert re.search(pattern, yes, re.I) and not re.search(pattern, no, re.I)
    print('43 review decisions and six detection contracts verified')


def check_37():
    prior = rows('attack/p1-43.csv','ID')
    review = rows('attack/p1-37.csv','ID')
    assert len(review) == 37 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1110.002': (['hashcat.exe',' -m 1000 ',' -a 0 ','.ntds'], ['other.exe',' -m 10000 ',' -a 3 ','.txt']),
        'T1620': (['powershell.exe','Reflection.Assembly]::Load(','FromBase64String(','.EntryPoint.Invoke('],
                  ['other.exe','Reflection.Assembly]::LoadFile(','ToBase64String(','.GetName('])
    }
    central = {
        'T1055.008': ['%successful_ptrace_poke_operations','%protected_linux_service_images','$victim'],
        'T1134.004': ['$kernel and $tree','product_specific_process_id != $tree.principal.process.product_specific_process_id','%actual_creator_events','%assigned_parent_events']
    }
    assert set(cases) | set(central) == {k for k,r in review.items() if r['Family']}
    for k in set(cases) | set(central):
        rule = families[review[k]['Family']]
        body = (root/rule['YARA-L']).read_text(encoding='utf8')
        assert bool(rule['CQL']) == bool(rule['S1QL']) == (k in cases)
        if k in central:
            assert all(token in body for token in central[k])
            if k == 'T1134.004':
                assert body.count('product_specific_process_id = $child') == 2
                assert body.count('principal.hostname = $host') == 2
            else:
                temp = re.search(r'full_path = /(.+)/',body)[1]
                assert re.search(temp, '/dev/shm/sample') and not re.search(temp, '/usr/bin/sample')
            continue
        positive, negative = cases[k]
        dv = (root/rule['S1QL']).read_text(encoding='utf8')
        assert all(term in dv for term in positive)
        falcon = (root/rule['CQL']).read_text(encoding='utf8')
        for key in ['ImageFileName', 'CommandLine']:
            for pattern in re.findall(key+r'=/([^\n]+)/i',falcon):
                assert any(re.search(pattern,v,re.I) for v in positive)
                assert not any(re.search(pattern,v,re.I) for v in negative)
        patterns = re.findall(r' = /(.+)/ nocase', body)
        assert len(patterns) == len(positive)
        for pattern, yes, no in zip(patterns, positive, negative):
            assert re.search(pattern, yes, re.I) and not re.search(pattern, no, re.I)
    print('37 review decisions and four detection contracts verified')


def check_33():
    prior = rows('attack/p1-37.csv','ID')
    review = rows('attack/p1-33.csv','ID')
    assert len(review) == 33 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1055.004': ['powershell.exe','QueueUserAPC','VirtualAllocEx','WriteProcessMemory'],
        'T1134.002': ['powershell.exe','DuplicateTokenEx','CreateProcessWithTokenW','cmd.exe'],
        'T1555.002': ['lldb',' -n securityd ','process save-core'],
        'T1129': ['python3',' -c ','ctypes.CDLL(','/dev/shm/','.so']
    }
    assert set(cases) == {k for k,r in review.items() if r['Family']}
    for k, terms in cases.items():
        rule = families[review[k]['Family']]
        assert rule['Visibility'] == 'Partial'
        yara, falcon, dv = [(root/rule[f]).read_text(encoding='utf8') for f in ('YARA-L','CQL','S1QL')]
        assert re.findall(r'(?:TgtProcName =|ContainsCIS) "([^"]+)"', dv) == terms
        for patterns in [re.findall(r' = /(.+)/ nocase', yara),
                         re.findall(r'(?:ImageFileName|CommandLine)=/(.+)/i', falcon)]:
            assert len(patterns) == len(terms)
            for i,(pattern,term) in enumerate(zip(patterns,terms)):
                assert re.search(pattern,term,re.I)
                assert not re.search(pattern,' '.join(terms[:i]+terms[i+1:]),re.I)
            if k == 'T1129':
                assert re.search(patterns[0],'/usr/bin/python3.12')
                assert not re.search(patterns[0],'/usr/bin/python3-config')
    print('33 review decisions and four endpoint families verified')


def check_29():
    prior = rows('attack/p1-33.csv','ID')
    review = rows('attack/p1-29.csv','ID')
    assert len(review) == 29 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1055.003': ['powershell.exe','SuspendThread','::SetThreadContext(','ResumeThread','WriteProcessMemory'],
        'T1106': ['powershell.exe','NtAllocateVirtualMemory','NtWriteVirtualMemory','::NtCreateThreadEx('],
        'T1134.001': ['powershell.exe','OpenProcessToken','DuplicateTokenEx','::ImpersonateLoggedOnUser('],
        'T1134.003': ['powershell.exe','::LogonUser','LOGON32_LOGON_NEW_CREDENTIALS','::ImpersonateLoggedOnUser('],
        'T1547.008': ['reg.exe',' add ',r'\CurrentControlSet\Control\Lsa',' /v ','Security Packages',' /d ',r'\Users\Public','.dll']
    }
    assert set(cases) == {k for k,r in review.items() if r['Family']}
    for k, terms in cases.items():
        rule = families[review[k]['Family']]
        assert rule['Visibility'] == 'Partial'
        yara, falcon, dv = [(root/rule[f]).read_text(encoding='utf8') for f in ('YARA-L','CQL','S1QL')]
        assert re.findall(r'(?:TgtProcName =|ContainsCIS) "([^"]+)"', dv) == terms
        for patterns in [re.findall(r' = /(.+)/ nocase', yara),
                         re.findall(r'(?:ImageFileName|CommandLine)=/(.+)/i', falcon)]:
            assert len(patterns) == len(terms)
            for i,(pattern,term) in enumerate(zip(patterns,terms)):
                assert re.search(pattern,term,re.I)
                assert not re.search(pattern,' '.join(terms[:i]+terms[i+1:]),re.I)
    print('29 review decisions and five endpoint families verified')


def check_24():
    prior = rows('attack/p1-29.csv','ID')
    review = rows('attack/p1-24.csv','ID')
    assert len(review) == 24 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1574.011': ['reg.exe',' add ',r'\CurrentControlSet\Services',' /v ImagePath ',' /d ',r'\Users\Public','.exe'],
        'T1554': ['install_name_tool',' -change @rpath/','.dylib /tmp/','/Applications/','.app/Contents/MacOS/'],
        'T1055.013': ['powershell.exe','CreateFileTransacted','NtCreateSection','RollbackTransaction','::NtCreateProcessEx('],
        'T1574.013': ['powershell.exe','KernelCallbackTable','::WriteProcessMemory(','WM_COPYDATA','SendMessage']
    }
    assert set(cases) == {k for k,r in review.items() if r['Family']}
    for k, terms in cases.items():
        rule = families[review[k]['Family']]
        assert rule['Visibility'] == 'Partial'
        yara, falcon, dv = [(root/rule[f]).read_text(encoding='utf8') for f in ('YARA-L','CQL','S1QL')]
        assert re.findall(r'(?:TgtProcName =|ContainsCIS) "([^"]+)"', dv) == terms
        for patterns in [re.findall(r' = /(.+)/ nocase', yara),
                         re.findall(r'(?:ImageFileName|CommandLine)=/(.+)/i', falcon)]:
            assert len(patterns) == len(terms)
            for i,(pattern,term) in enumerate(zip(patterns,terms)):
                assert re.search(pattern,term,re.I)
                assert not re.search(pattern,' '.join(terms[1:i]+terms[i+1:]),re.I)
    print('24 review decisions and four endpoint families verified')


def check_20():
    prior = rows('attack/p1-24.csv','ID')
    review = rows('attack/p1-20.csv','ID')
    assert len(review) == 20 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1055.002': ["powershell.exe","IMAGE_NT_HEADERS","VirtualAllocEx","::WriteProcessMemory(","CreateRemoteThread"],
        'T1055.011': ["powershell.exe","GetWindowLongPtr","::SetWindowLongPtr","Shell_TrayWnd","WriteProcessMemory"],
        'T1055.015': ["powershell.exe","SysListView32","LVM_SORTITEMS","::SendMessage","WriteProcessMemory"],
    }
    assert set(cases) == {k for k,r in review.items() if r['Family']}
    for k, terms in cases.items():
        rule = families[review[k]['Family']]
        assert rule['Visibility'] == 'Partial'
        yara, falcon, dv = [(root/rule[f]).read_text(encoding='utf8') for f in ('YARA-L','CQL','S1QL')]
        assert re.findall(r'(?:TgtProcName =|ContainsCIS) "([^"]+)"', dv) == terms
        for patterns in [re.findall(r' = /(.+)/ nocase', yara),
                         re.findall(r'(?:ImageFileName|CommandLine)=/(.+)/i', falcon)]:
            assert len(patterns) == len(terms)
            for i,(pattern,term) in enumerate(zip(patterns,terms)):
                assert re.search(pattern,term,re.I)
                assert not re.search(pattern,' '.join(terms[1:i]+terms[i+1:]),re.I)
    print('20 review decisions and three endpoint families verified')


def check_17():
    prior = rows('attack/p1-20.csv','ID')
    review = rows('attack/p1-17.csv','ID')
    assert len(review) == 17 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1055.005': ["powershell.exe","IMAGE_TLS_DIRECTORY","AddressOfCallBacks","::WriteProcessMemory(","ResumeThread"],
        'T1528': ["curl","--data-binary @/var/run/secrets/","kubernetes.io/serviceaccount/token","://"],
    }
    assert set(cases) == {k for k,r in review.items() if r['Family']}
    for k, terms in cases.items():
        rule = families[review[k]['Family']]
        assert rule['Visibility'] == 'Partial'
        yara, falcon, dv = [(root/rule[f]).read_text(encoding='utf8') for f in ('YARA-L','CQL','S1QL')]
        assert re.findall(r'(?:TgtProcName =|ContainsCIS) "([^"]+)"', dv) == terms
        for patterns in [re.findall(r' = /(.+)/ nocase', yara),
                         re.findall(r'(?:ImageFileName|CommandLine)=/(.+)/i', falcon)]:
            assert len(patterns) == len(terms)
            for i,(pattern,term) in enumerate(zip(patterns,terms)):
                assert re.search(pattern,term,re.I)
                assert not re.search(pattern,' '.join(terms[1:i]+terms[i+1:]),re.I)
    print('17 review decisions and two endpoint families verified')


def check_15():
    prior = rows('attack/p1-17.csv','ID')
    review = rows('attack/p1-15.csv','ID')
    assert len(review) == 15 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1556.001': ('Suspected skeleton key attack (encryption downgrade)', 'mdi_domain_controllers'),
        'T1558.002': ('Suspicious Kerberos authentication (AP-REQ)', 'mdi_sensitive_services')
    }
    assert set(cases) == {k for k,r in review.items() if r['Family']}
    for k,(title,inventory) in cases.items():
        rule = families[review[k]['Family']]
        assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
        events = (root/rule['YARA-L']).read_text(encoding='utf8').split('events:')[1].split('match:')[0]
        assert f'$e.security_result.rule_name = "{title}" nocase' in events
        assert f'$e.target.hostname in %{inventory}' in events
        assert 'product_name in %mdi_alert_products' in events
        assert 'product_event_type in %mdi_alert_types' in events
        assert 'metadata.product_log_id = $alert' in events
    print('15 decisions and two SIEM-only alert selections verified')


def check_13():
    prior = rows('attack/p1-15.csv','ID')
    review = rows('attack/p1-13.csv','ID')
    assert len(review) == 13 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1111': ['%entra_enriched_products','"attackerinTheMiddle" nocase','"ALLOW"','%entra_successful_otp_steps','product_log_id = $request','target.user.userid = $subject'],
        'T1574.001': ['%sysmon_enriched_products','product_event_type = "7"','%system_version_dll_loaders','not $e.target.file.sha256 in %approved_version_dll_hashes']
    }
    assert set(cases)=={k for k,r in review.items() if r['Family']}
    for k,tokens in cases.items():
        rule = families[review[k]['Family']]
        assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
        events = (root/rule['YARA-L']).read_text(encoding='utf8').split('events:')[1].split('match:')[0]
        assert all(token in events for token in tokens)
        if k=='T1574.001':
            path = re.compile(re.search(r'full_path = /(.+)/ nocase',events)[1],re.I)
            assert path.search(r'C:\Users\Public\test\VERSION.dll')
            assert path.search(r'C:\Windows\Temp\version.dll')
            assert not path.search(r'C:\Windows\System32\version.dll')
            assert not path.search(r'C:\Windows\Temp\other.dll')
    print('13 decisions and two centralized rules verified')


def check_11():
    prior = rows('attack/p1-13.csv','ID')
    review = rows('attack/p1-11.csv','ID')
    assert len(review) == 11 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {'T1574.005': ('installer','msiexec'), 'T1574.010': ('service','services')}
    assert set(cases)=={k for k,r in review.items() if r['Family']}
    for k,(kind,parent) in cases.items():
        rule = families[review[k]['Family']]
        assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
        body = (root/rule['YARA-L']).read_text(encoding='utf8')
        for field,key in [('hostname','host'),('full_path','path'),('sha256','digest')]:
            assert body.count(f'.{field} = ${key}')==2
        assert f'in %tracked_{kind}_executables' in body
        assert f'not $change.target.file.sha256 in %approved_{kind}_digests' in body
        assert '%confirmed_low_privilege_writes' in body
        assert '$launch.target.user.userid = "S-1-5-18"' in body
        assert '$host, $path, $digest over 30m after $change' in body
        assert '$launch.metadata.event_timestamp.seconds > $change.metadata.event_timestamp.seconds' in body
        pattern = re.compile(re.search(r'process.file.full_path = /(.+)/ nocase',body)[1],re.I)
        assert pattern.search(fr'C:\Windows\System32\{parent}.exe')
        assert not pattern.search(fr'C:\Temp\{parent}.exe')
        assert not pattern.search(r'C:\Windows\System32\cmd.exe')
    print('11 review decisions and two privileged launch correlations checked')


def check_9():
    prior = rows('attack/p1-11.csv','ID')
    review = rows('attack/p1-9.csv','ID')
    assert len(review) == 9 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1574.004': ('tracked_libcrypto_consumers','approved_libcrypto_hashes','/private/tmp/test/libcrypto.3.dylib','/usr/lib/libcrypto.dylib'),
        'T1574.008': ('tracked_system_net_callers','approved_system_net_hashes',r'C:\Users\Public\net.exe',r'C:\Windows\System32\net.exe')
    }
    assert set(cases)=={k for k,r in review.items() if r['Family']}
    for k,(caller,approved,yes,no) in cases.items():
        rule = families[review[k]['Family']]
        assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
        body = (root/rule['YARA-L']).read_text(encoding='utf8')
        assert 'principal.process.file.sha256 in %'+caller in body
        assert re.search(r'not \$e.target.*sha256 in %'+approved,body)
        path = re.compile(re.search(r'full_path = /(.+)/ nocase',body)[1],re.I)
        assert path.search(yes) and not path.search(no) and not path.search(yes+'.bak')
        if k=='T1574.008':
            cmd = re.compile(re.search(r'command_line = /(.+)/ nocase',body)[1],re.I)
            assert cmd.search('"net.exe" help') and not cmd.search(no) and not cmd.search('net.exe.bak')
        else:
            assert '%confirmed_dylib_loads' in body and '%mac_image_sensors' in body
    print('Nine decisions and two resolution leads verified')


def check_7():
    prior = rows('attack/p1-9.csv','ID')
    review = rows('attack/p1-7.csv','ID')
    assert len(review) == 7 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1137.003': ['%outlook_form_auditors','%committed_form_publications','%form_handler_process_actions','not $e.target.file.sha256 in %approved_form_hashes','$mailbox, $form, $digest'],
        'T1685.007': ['%defense_input_scanners','%indirect_injection_findings','%defense_workflow_auditors','%terminal_required_check_omissions','%autonomous_defense_apps','$scan.security_result.action = "ALLOW"','$scan and $audit','$run, $digest over 30m after $scan','$audit.metadata.event_timestamp.seconds > $scan.metadata.event_timestamp.seconds']
    }
    assert set(cases)=={k for k,r in review.items() if r['Family']}
    for k,tokens in cases.items():
        rule = families[review[k]['Family']]
        assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
        body = (root/rule['YARA-L']).read_text(encoding='utf8')
        assert all(token in body for token in tokens)
        if k=='T1685.007':
            for actor in ('$scan','$audit'):
                assert actor+'.target.resource.name = $run' in body
                assert actor+'.target.file.sha256 = $digest' in body
    print('Seven decisions and two central selections verified')


def check_5():
    prior = rows('attack/p1-7.csv','ID')
    review = rows('attack/p1-5.csv','ID')
    assert len(review) == 5 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1697': ['%identity_incident_sources','%confirmed_account_compromises','%workspace_asp_collectors','%new_used_asp_events','$account over 24h after $incident','$asp.metadata.event_timestamp.seconds > $incident.metadata.event_timestamp.seconds','$incident and $asp'],
        'T1563.001': ['%ssh_channel_auditors','%accepted_ssh_mux_sessions','%protected_ssh_master_owners','$e.principal.user.userid != $e.target.user.userid','$e.network.session_id = $session','$host, $caller, $owner, $session']
    }
    assert set(cases)=={k for k,r in review.items() if r['Family']}
    for k,tokens in cases.items():
        rule = families[review[k]['Family']]
        assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
        body = (root/rule['YARA-L']).read_text(encoding='utf8')
        assert all(token in body for token in tokens)
        if k=='T1697':
            assert body.count('target.user.userid = $account')==2
    print('Five decisions and two central selections verified')


def check_3():
    prior = rows('attack/p1-5.csv','ID')
    review = rows('attack/p1-3.csv','ID')
    assert len(review) == 3 and review.keys() == {k for k,r in prior.items() if r['Disposition']=='Deferred'}
    check_decisions(review)
    cases = {
        'T1055.014': ['%successful_ptrace_poke_operations','not $page.target.file.sha256 in %trusted_vdso_hashes','$poke and $page','5m after $poke','%vdso_executable_snapshots'],
        'T1185': ['%authenticated_browser_activity','%protected_browser_apps','$web.network.session_id != ""','$thread.metadata.product_event_type = "8"','$web and $thread','5m after $web'],
        'T1685.003': ['%defender_active_required_hosts','%defender_ui_protected_readings','$before_state and $ui and $after_state','15m after $before_state']
    }
    assert set(cases)==set(review)
    for k,tokens in cases.items():
        rule = families[review[k]['Family']]
        assert not rule['CQL'] and not rule['S1QL'] and rule['Visibility']=='Partial'
        body = (root/rule['YARA-L']).read_text(encoding='utf8')
        assert all(token in body for token in tokens)
        assert body.count('principal.hostname = $host') == (3 if k=='T1685.003' else 2)
        assert body.count('event_timestamp.seconds >') == (2 if k=='T1685.003' else 1)
        if k=='T1055.014':
            assert body.count('target.resource.name = "[vdso]"')==2
            assert body.count('product_specific_process_id = $victim')==2
        elif k=='T1185':
            assert body.count('product_specific_process_id = $browser')==2
            browser,source = [re.compile(x,re.I) for x in re.findall(r'full_path = /(.+)/ nocase',body)]
            assert browser.search(r'C:\Apps\chrome.exe') and not browser.search(r'C:\Apps\other.exe')
            assert source.search(r'C:\Windows\Temp\sample.exe') and not source.search(r'C:\Windows\System32\sample.exe')
        else:
            assert body.count('in %defender_inactive_readings')==2
    print('Three conditional P1 mappings verified')


REVIEWS = {
    95: check_95,
    74: check_74,
    59: check_59,
    50: check_50,
    43: check_43,
    37: check_37,
    33: check_33,
    29: check_29,
    24: check_24,
    20: check_20,
    17: check_17,
    15: check_15,
    13: check_13,
    11: check_11,
    9: check_9,
    7: check_7,
    5: check_5,
    3: check_3,
}


if __name__ == '__main__':
    run_reviews(REVIEWS)
