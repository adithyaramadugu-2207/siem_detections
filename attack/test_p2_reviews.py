"""Offline checks for P2 reviews. Never execute event fragments."""


import json
import re


if __package__:
    from .review_checks import families, matrix, root, rows, run_reviews
else:
    from review_checks import families, matrix, root, rows, run_reviews


def matches_exact_regex(filters, event):
    for field,value in filters.items():
        key,_,op=field.partition('|')
        if key not in event:
            return False
        if op=='re':
            if not re.search(value,event[key]):
                return False
        elif value!=event[key]:
            return False
    return True


def matches_with_flags(filters, event):
    for field,value in filters.items():
        key,_,op=field.partition('|')
        if key not in event:
            return False
        if op.startswith('re'):
            if not re.search(value,event[key],re.I if op.endswith('|i') else 0):
                return False
        elif value!=event[key]:
            return False
    return True


def check_230():
    fixtures = {
        "T1218.004": [
            "InstallUtil.exe",
            [
                " /u ",
                "\\Temp\\",
                ".dll"
            ]
        ],
        "T1218.003": [
            "cmstp.exe",
            [
                " /s ",
                "\\Temp\\",
                ".inf"
            ]
        ],
        "T1218.009": [
            "RegAsm.exe",
            [
                "\\Users\\Public\\",
                ".dll",
                "/codebase"
            ]
        ],
        "T1218.002": [
            "control.exe",
            [
                "\\Users\\Public\\",
                ".cpl"
            ]
        ],
        "T1218.001": [
            "hh.exe",
            [
                "\\Downloads\\",
                ".chm::/"
            ]
        ],
        "T1216.002": [
            "SyncAppvPublishingServer.exe",
            [
                "powershell",
                "downloadstring"
            ]
        ],
        "T1220": [
            "wmic.exe",
            [
                "/format:https://",
                ".xsl"
            ]
        ],
        "T1482": [
            "nltest.exe",
            [
                "/domain_trusts",
                "/all_trusts"
            ]
        ],
        "T1070.005": [
            "net.exe",
            [
                " use ",
                " * ",
                "/delete",
                "/y"
            ]
        ],
        "T1114.001": [
            "robocopy.exe",
            [
                "\\Outlook",
                "\\Users\\Public\\",
                "*.pst"
            ]
        ],
        "T1564.002": [
            "dscl",
            [
                " -create ",
                "/Users/",
                "IsHidden 1"
            ]
        ],
        "T1113": [
            "screencapture",
            [
                " -x ",
                "/tmp/",
                ".png"
            ]
        ],
        "T1564.009": [
            "cp",
            [
                "/tmp/",
                "/..namedfork/rsrc"
            ]
        ],
        "T1070.006": [
            "touch",
            [
                " -r ",
                "/bin/",
                "/tmp/"
            ]
        ],
        "T1040": [
            "tcpdump",
            [
                " -i any ",
                " -w ",
                "/dev/shm/"
            ]
        ],
        "T1569.003": [
            "systemctl",
            [
                " enable ",
                "--now",
                "/tmp/",
                ".service"
            ]
        ],
        "T1059.006": [
            "python3",
            [
                " -c ",
                "exec(",
                "urlopen(",
                "read("
            ]
        ],
        "T1564.014": [
            "xattr",
            [
                " -wx ",
                "/tmp/",
                "com.apple.FinderInfo"
            ]
        ]
    }
    prior = rows('attack/gap-review.csv','ID')
    review = rows('attack/p2-230.csv','ID')
    assert len(review)==230 and set(review)=={k for k,r in prior.items() if r['Priority']=='P2'}
    cloud={'T1069.003':'ListGroups','T1087.004':'ListUsers'}
    assert set(fixtures)|set(cloud)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in cloud:
            assert not family['CQL'] and not family['S1QL']
            assert cloud[k] in y and cloud[k] in sigma and 'iam.amazonaws.com' in y
            arn=re.search(r'userid = /(.+)/',y)[1]
            assert re.search(arn,'arn:aws:iam::123456789012:root')
            assert not re.search(arn,'arn:aws:iam::123456789012:role/test')
            continue
        image,terms=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        for regex in [re.search(r'full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('230 P2 decisions, 18 endpoint pairs and two AWS selections checked')


def check_210():
    fixtures = {
        "T1047": [
            "wmic.exe",
            [
                "/node:",
                "process call create",
                "powershell"
            ]
        ],
        "T1059.005": [
            "cscript.exe",
            [
                "//nologo",
                "\\Users\\Public\\",
                ".vbs"
            ]
        ],
        "T1059.007": [
            "wscript.exe",
            [
                "//b",
                "\\Downloads\\",
                ".js"
            ]
        ],
        "T1216.001": [
            "cscript.exe",
            [
                "pubprn.vbs",
                "script:http"
            ]
        ],
        "T1218.014": [
            "mmc.exe",
            [
                "\\Downloads\\",
                ".msc"
            ]
        ],
        "T1202": [
            "forfiles.exe",
            [
                " /c ",
                "powershell",
                "-enc"
            ]
        ],
        "T1222.001": [
            "icacls.exe",
            [
                "/grant",
                "Everyone:F",
                "/T",
                "\\Program Files"
            ]
        ],
        "T1518.001": [
            "wmic.exe",
            [
                "/namespace:",
                "SecurityCenter2",
                "AntiVirusProduct",
                "displayName"
            ]
        ],
        "T1615": [
            "gpresult.exe",
            [
                " /h ",
                "\\Users\\Public\\",
                ".html"
            ]
        ],
        "T1652": [
            "driverquery.exe",
            [
                " /s ",
                " /v ",
                " /fo csv"
            ]
        ],
        "T1115": [
            "powershell.exe",
            [
                "Get-Clipboard",
                "Invoke-RestMethod",
                "-Body"
            ]
        ],
        "T1056.001": [
            "powershell.exe",
            [
                "GetAsyncKeyState",
                "GetForegroundWindow",
                "AppendAllText"
            ]
        ],
        "T1070.007": [
            "reg.exe",
            [
                " delete ",
                "NetworkList\\Profiles",
                " /f"
            ]
        ],
        "T1564.003": [
            "powershell.exe",
            [
                "-WindowStyle Hidden",
                "DownloadString",
                "http"
            ]
        ],
        "T1027.004": [
            "csc.exe",
            [
                "/out:",
                "\\Temp\\",
                ".exe",
                ".cs"
            ]
        ],
        "T1569.001": [
            "launchctl",
            [
                " bootstrap ",
                "system ",
                "/tmp/",
                ".plist"
            ]
        ],
        "T1647": [
            "PlistBuddy",
            [
                " -c ",
                "Set :ProgramArguments",
                "LaunchAgents/",
                ".plist"
            ]
        ],
        "T1222.002": [
            "chmod",
            [
                " u+s ",
                "/tmp/"
            ]
        ],
        "T1564.013": [
            "mount",
            [
                "--bind",
                "/dev/null",
                "/proc/"
            ]
        ],
        "T1564.011": [
            "nohup",
            [
                " /dev/shm/"
            ]
        ],
        "T1059.013": [
            "kubectl",
            [
                " exec ",
                " -it ",
                "-- /bin/sh",
                " -n kube-system"
            ]
        ],
        "T1612": [
            "docker",
            [
                " build ",
                " -t ",
                "/dev/shm/"
            ]
        ]
    }
    prior = rows('attack/p2-230.csv','ID')
    review = rows('attack/p2-210.csv','ID')
    assert len(review)==210 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    cloud={'T1648':'Invoke','T1578.004':'CreateReplaceRootVolumeTask'}
    assert set(fixtures)|set(cloud)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in cloud:
            assert not family['CQL'] and not family['S1QL']
            assert cloud[k] in y and cloud[k] in sigma and ('lambda.amazonaws.com' if k=='T1648' else 'ec2.amazonaws.com') in y
            arn=re.search(r'userid = /(.+)/',y)[1]
            assert re.search(arn,'arn:aws:iam::123456789012:root')
            assert not re.search(arn,'arn:aws:iam::123456789012:role/test')
            continue
        image,terms=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        for regex in [re.search(r'full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('210 P2 decisions, 22 endpoint pairs and two AWS selections checked')


def check_186():
    fixtures = {'T1007': ['sc.exe', [' query ', 'state= all'], True],
     'T1010': ['tasklist.exe', [' /v'], True],
     'T1012': ['reg.exe', [' query ', '\\CurrentVersion\\Run'], True],
     'T1016.002': ['netsh.exe', ['wlan show profiles'], True],
     'T1033': ['whoami.exe', [' /all'], True],
     'T1049': ['netstat.exe', [' -ano'], True],
     'T1057': ['wmic.exe', ['process get', 'processid', 'name'], True],
     'T1069.001': ['net.exe', [' localgroup administrators'], True],
     'T1069.002': ['net.exe', [' group ', 'Domain Admins', '/domain'], True],
     'T1074.001': ['robocopy.exe', ['\\Documents', '\\Users\\Public\\', '*.docx', '/s'], False],
     'T1082': ['systeminfo.exe', [' /fo csv'], True],
     'T1087.001': ['wmic.exe', ['useraccount', 'localaccount=true', ' get ', 'name'], True],
     'T1087.002': ['net.exe', [' user ', '/domain'], True],
     'T1123': ['arecord', [' -d ', '/tmp/', '.wav'], False],
     'T1125': ['ffmpeg', [' -f v4l2 ', '/dev/video', '/tmp/'], False],
     'T1135': ['net.exe', [' view ', '/all'], True],
     'T1201': ['net.exe', [' accounts ', '/domain'], True],
     'T1518.002': ['vssadmin.exe', [' list writers'], True],
     'T1564.001': ['cp', ['/dev/shm/', '/tmp/.'], False],
     'T1654': ['wevtutil.exe', [' el'], True]}
    prior = rows('attack/p2-210.csv','ID')
    review = rows('attack/p2-186.csv','ID')
    assert len(review)==186 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    cloud={'T1525':'PutImage','T1070.008':'HardDelete'}
    assert set(fixtures)|set(cloud)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in cloud:
            assert not family['CQL'] and not family['S1QL']
            assert cloud[k] in y and cloud[k] in sigma
            if k=='T1070.008':
                assert 'fields["LogonType"] = "Admin"' in y and 'LogonType: 1' in sigma
                assert 'action = "ALLOW"' in y and 'ResultStatus: "Succeeded"' in sigma
                continue
            assert 'ecr.amazonaws.com' in y and 'ecr.amazonaws.com' in sigma
            arn=re.search(r'userid = /(.+)/',y)[1]
            assert re.search(arn,'arn:aws:iam::123456789012:root')
            assert not re.search(arn,'arn:aws:iam::123456789012:role/test')
            continue
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('186 P2 decisions, 20 endpoint pairs and two central selections checked')


def check_164():
    fixtures = {'T1036.007': ['wscript.exe', ['\\Downloads\\', '.pdf.js'], False],
     'T1056.002': ['powershell.exe', ['Get-Credential', ' -Message '], True],
     'T1059.010': ['AutoIt3.exe', ['\\Downloads\\', '.au3'], False],
     'T1059.011': ['lua', [' /dev/shm/', '.lua'], False],
     'T1070.004': ['shred', [' -u ', '/var/log/'], False],
     'T1070.009': ['schtasks.exe', ['/Delete', '/TN ', '/F'], True],
     'T1083': ['cmd.exe', ['dir ', '/s', '/b', '\\Users\\Public'], True],
     'T1090.001': ['netsh.exe', ['portproxy add', 'connectport=3389', 'connectaddress='], False],
     'T1112': ['reg.exe', [' add ', '\\CurrentVersion\\Run', ' /d '], True],
     'T1120': ['wmic.exe', ['Win32_USBControllerDevice', ' get ', 'Dependent'], True],
     'T1124': ['net.exe', [' time ', '/domain'], True],
     'T1127.002': ['rundll32.exe', ['dfshim', 'ShOpenVerbApplication', 'https://', '.application'], False],
     'T1218.012': ['verclsid.exe', ['/S', '/C', '{'], True],
     'T1559.001': ['powershell.exe', ['New-Object', ' -ComObject ', 'Shell.Application', 'ShellExecute'], True],
     'T1560.002': ['powershell.exe',
                   ['System.IO.Compression.ZipFile', 'CreateFromDirectory', '\\Users\\Public'],
                   False],
     'T1564.004': ['powershell.exe', ['Set-Content', ' -Stream ', '\\Users\\Public'], False],
     'T1614.001': ['powershell.exe', ['Get-WinSystemLocale', 'Name'], True],
     'T1653': ['powercfg.exe', ['standby-timeout-ac 0'], True],
     'T1673': ['powershell.exe', ['Get-VM ', 'Select-Object', 'State'], True],
     'T1680': ['wmic.exe', ['logicaldisk get', 'FreeSpace', 'Size'], True]}
    prior = rows('attack/p2-186.csv','ID')
    review = rows('attack/p2-164.csv','ID')
    assert len(review)==164 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==20 and sum(x[2] for x in fixtures.values())==12
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        combined=' '.join(terms)
        assert all(re.search(pattern,combined,re.I) for pattern in patterns)
        for i,pattern in enumerate(patterns):
            control=' '.join(terms[:i]+terms[i+1:])
            assert not re.search(pattern,control,re.I), (k,pattern)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('164 P2 decisions, 20 endpoint pairs checked')


def check_144():
    fixtures = {'T1005': ['robocopy.exe', ['C:\\Users', 'Documents', '*.pdf', '\\AppData\\Local\\Temp', ' /s'], False],
     'T1027.002': ['upx', ['--best', '/tmp/'], False],
     'T1027.003': ['steghide', [' embed ', ' -cf ', ' -ef ', '/tmp/'], False],
     'T1027.007': ['powershell.exe',
                   ['GetProcAddress', 'GetDelegateForFunctionPointer', 'GetModuleHandle'],
                   False],
     'T1027.008': ['strip', ['--strip-all', '/dev/shm/'], False],
     'T1027.011': ['powershell.exe',
                   ['Get-ItemProperty', 'HKCU:', 'FromBase64String', 'Invoke-Expression'],
                   False],
     'T1027.015': ['powershell.exe', ['GZipStream', 'FromBase64String', 'Decompress'], True],
     'T1039': ['powershell.exe', ['Get-ChildItem', '\\C$\\Users', '-Recurse', '*.txt', 'Get-Content'], True],
     'T1087.003': ['powershell.exe', ['Get-Mailbox', 'ResultSize Unlimited'], True],
     'T1119': ['powershell.exe', ['Get-ChildItem', '-Recurse', 'Copy-Item', '*.xlsx', '\\Users\\Public'], True],
     'T1217': ['powershell.exe', ['Get-ChildItem', 'Google\\Chrome\\User Data', 'Profile'], True],
     'T1497.001': ['powershell.exe', ['Win32_ComputerSystem', 'Model', 'Manufacturer', 'Virtual'], True],
     'T1497.002': ['powershell.exe', ['GetLastInputInfo', 'TickCount'], True],
     'T1564.006': ['qemu-system-x86_64', ['-nographic', '-drive', '/dev/shm/'], False],
     'T1569.002': ['sc.exe', [' start '], True],
     'T1570': ['robocopy.exe', ['\\ADMIN$', '*.exe', ' /s'], False],
     'T1622': ['powershell.exe', ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent'], True],
     'T1678': ['powershell.exe', ['Start-Sleep', 'DownloadString', 'https://'], True]}
    prior = rows('attack/p2-164.csv','ID')
    review = rows('attack/p2-144.csv','ID')
    assert len(review)==144 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==18 and sum(x[2] for x in fixtures.values())==10
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert not any(term.endswith(chr(92)) for term in terms)
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        combined=' '.join(terms)
        assert all(re.search(pattern,combined,re.I) for pattern in patterns)
        for i,pattern in enumerate(patterns):
            control=' '.join(terms[:i]+terms[i+1:])
            assert not re.search(pattern,control,re.I), (k,pattern)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('144 P2 decisions, 18 endpoint pairs checked')


def check_126():
    fixtures = {'T1027.010': ['powershell.exe', [' -join ', '[char]', 'Invoke-Expression'], True],
     'T1027.013': ['powershell.exe', ['ReadAllText', 'FromBase64String', 'WriteAllBytes', '\\Temp'], True],
     'T1036.004': ['schtasks.exe', ['/create', '/tn ', 'WindowsUpdate', '/tr ', '\\Users\\Public'], False],
     'T1036.005': ['cmd.exe', [' copy ', '\\Users\\Public\\svchost.exe'], False],
     'T1074.002': ['robocopy.exe', ['\\Documents', '\\C$\\Users\\Public', '*.xlsx', ' /s'], False],
     'T1127.003': ['jam.exe', [' -f ', '\\Downloads', '.jam'], False],
     'T1218.015': ['electron.exe', ['\\AppData\\Local\\Temp', '.js'], False],
     'T1221': ['powershell.exe', ['Word.Application', 'AttachedTemplate', 'https://'], True],
     'T1480.002': ['powershell.exe', ['Threading.Mutex', 'OpenExisting', 'exit'], True],
     'T1497.003': ['powershell.exe', ['Stopwatch', 'Start-Sleep', 'ElapsedMilliseconds'], True],
     'T1561.002': ['powershell.exe', ['Clear-Disk', '-RemoveData', '-Confirm:$false'], False],
     'T1675': ['powershell.exe', ['Invoke-VMScript', '-ScriptText', '-VM ', 'EncodedCommand'], False]}
    prior = rows('attack/p2-144.csv','ID')
    review = rows('attack/p2-126.csv','ID')
    assert len(review)==126 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==12 and sum(x[2] for x in fixtures.values())==5
    central={'T1072','T1059.008','T1059.012'}
    assert set(fixtures)|central=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in central:
            assert not family['CQL'] and not family['S1QL']
            if k=='T1072':
                assert all(t in y and t in sigma for t in ('ssm.amazonaws.com','SendCommand'))
                pat=re.search(r'userid = /(.+)/',y)[1]
                assert re.search(pat,'arn:aws:iam::123456789012:root')
                assert not re.search(pat,'arn:aws:iam::123456789012:role/admin')
            else:
                event='CFGLOG_LOGGEDCMD' if k=='T1059.008' else 'shell.log'
                assert event in sigma and event in y
                terms=json.loads(re.search(r'Message\|contains\|all: (.+)',sigma)[1])
                pats=re.findall(r'metadata.description = /(.+)/ nocase',y)
                assert len(pats)==len(terms)>=2
                for i,pat in enumerate(pats):
                    assert re.search(pat,' '.join(terms),re.I)
                    assert not re.search(pat,' '.join(terms[:i]+terms[i+1:]),re.I)
            continue
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert not any(term.endswith(chr(92)) for term in terms)
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        combined=' '.join(terms)
        assert all(re.search(pattern,combined,re.I) for pattern in patterns)
        for i,pattern in enumerate(patterns):
            control=' '.join(terms[:i]+terms[i+1:])
            assert not re.search(pattern,control,re.I), (k,pattern)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('126 P2 decisions, 12 endpoint pairs and three centralized rules checked')


def check_111():
    fixtures = {'T1027.001': ['fsutil.exe',
                   ['file seteof', '\\AppData\\Local\\Temp', '.exe '],
                   False],
     'T1036.002': ['powershell.exe',
                   ['Rename-Item', '[char]0x202E', '.exe'],
                   False],
     'T1036.003': ['powershell.exe',
                   ['Copy-Item',
                    'certutil.exe',
                    '-Destination',
                    '\\Users\\Public\\svchost.exe'],
                   False],
     'T1036.008': ['rundll32.exe', ['\\Downloads', '.jpg,'], False],
     'T1559.002': ['powershell.exe',
                   ['Excel.Application', 'DDEInitiate', 'DDEExecute'],
                   True]}
    prior = rows('attack/p2-126.csv','ID')
    review = rows('attack/p2-111.csv','ID')
    assert len(review)==111 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==5 and sum(x[2] for x in fixtures.values())==1
    central={'T1090.003': ['UnauthorizedAccess:EC2/TorClient', 'archived'],
     'T1204.001': ['Email', 'Malware', 'ClickAllowed'],
     'T1498.001': ['Backdoor:EC2/DenialOfService.Tcp', 'archived'],
     'T1557.002': ['SW_DAI-4-DHCP_SNOOPING_DENY', 'Invalid ARPs (Rep)'],
     'T1557.003': ['DHCP_SNOOPING_UNTRUSTED_PORT', 'DHCPOFFER'],
     'T1566.003': ['Teams', 'Phish', 'ClickAllowed']}
    assert set(fixtures)|set(central)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in central:
            assert not family['CQL'] and not family['S1QL']
            for term in central[k]:
                assert term in sigma
                if k.startswith('T1557') and term==central[k][-1]:
                    pat=re.search(r'metadata.description = /(.+)/',y)[1]
                    assert re.search(pat,term) and not re.search(pat,'DHCPREQUEST Invalid ARPs (Req)')
                else:
                    assert term in y
            continue
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert not any(term.endswith(chr(92)) for term in terms)
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        combined=' '.join(terms)
        assert all(re.search(pattern,combined,re.I) for pattern in patterns)
        for i,pattern in enumerate(patterns):
            control=' '.join(terms[:i]+terms[i+1:])
            assert not re.search(pattern,control,re.I), (k,pattern)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('111 P2 decisions, five endpoint pairs and six centralized rules checked')


def check_100():
    fixtures = {'T1025': ['powershell.exe',
               ['Get-CimInstance',
                'Win32_LogicalDisk',
                'DriveType=2',
                'DeviceID',
                'Copy-Item',
                '*.docx',
                '-Destination $env:TEMP'],
               False],
     'T1027.009': ['powershell.exe',
                   ['GetManifestResourceStream', 'ReadBytes', 'Assembly]::Load'],
                   False],
     'T1027.018': ['powershell.exe',
                   ['[char]0x200B',
                    '[char]0x200C',
                    'FromBase64String',
                    'Invoke-Expression'],
                   False],
     'T1036.010': ['powershell.exe',
                   ['New-LocalUser',
                    '-Name Administrat0r',
                    'Add-LocalGroupMember',
                    'Administrators'],
                   False],
     'T1052.001': ['powershell.exe',
                   ['Get-Disk',
                    'BusType',
                    'USB',
                    'Get-Partition',
                    'DriveLetter',
                    'Copy-Item',
                    '*.zip',
                    '-Destination'],
                   False],
     'T1187': ['powershell.exe',
               ['CreateShortcut',
                '.lnk',
                'IconLocation',
                '@SSL',
                'DavWWWRoot',
                '.Save('],
               False],
     'T1491.001': ['powershell.exe',
                   ['Set-ItemProperty',
                    'Control Panel\\Desktop',
                    'WallPaper',
                    'decrypt',
                    'UpdatePerUserSystemParameters'],
                   False],
     'T1564.012': ['powershell.exe',
                   ['Get-MpPreference',
                    'ExclusionPath',
                    'Invoke-WebRequest',
                    '-OutFile',
                    '.exe'],
                   False]}
    prior = rows('attack/p2-111.csv','ID')
    review = rows('attack/p2-100.csv','ID')
    assert len(review)==100 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==8 and sum(x[2] for x in fixtures.values())==0
    central={'T1542.005'}
    assert set(fixtures)|set(central)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in central:
            assert not family['CQL'] and not family['S1QL']
            assert 'CFGLOG_LOGGEDCMD' in sigma and 'CFGLOG_LOGGEDCMD' in y
            pat=re.search(r'metadata.description = /(.+)/',y)[1]
            assert pat in sigma and re.search(pat,'logged command: boot system tftp image.bin',re.I)
            for control in ('no boot system tftp image.bin','boot system flash image.bin','show boot system tftp image.bin'):
                assert not re.search(pat,'logged command: '+control,re.I)
            continue
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert not any(term.endswith(chr(92)) for term in terms)
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        combined=' '.join(terms)
        assert all(re.search(pattern,combined,re.I) for pattern in patterns)
        for i,pattern in enumerate(patterns):
            control=' '.join(terms[:i]+terms[i+1:])
            assert not re.search(pattern,control,re.I), (k,pattern)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('100 P2 decisions, eight endpoint pairs and one centralized rule checked')


def check_91():
    fixtures = {'T1001.002': ['powershell.exe',
                   ['System.Drawing.Bitmap',
                    'GetPixel',
                    ' -band 1',
                    'DownloadData',
                    'Invoke-Expression'],
                   False],
     'T1071.002': ['powershell.exe',
                   ['ftp://',
                    'DownloadString',
                    'Invoke-Expression',
                    'UploadString',
                    'Start-Sleep'],
                   False],
     'T1071.003': ['powershell.exe',
                   ['SslStream',
                    ' FETCH ',
                    'BODY.PEEK[',
                    'FromBase64String',
                    'Invoke-Expression'],
                   False],
     'T1091': ['powershell.exe',
               ['Get-Disk',
                'BusType',
                'USB',
                'Get-Partition',
                'DriveLetter',
                'Copy-Item',
                '.exe',
                'CreateShortcut',
                '.lnk',
                'TargetPath'],
               False],
     'T1132.001': ['powershell.exe',
                   ['TcpClient',
                    'GetStream',
                    'FromBase64String',
                    'Invoke-Expression',
                    'ToBase64String',
                    '.Write('],
                   False],
     'T1480.001': ['powershell.exe',
                   ['$env:USERDOMAIN',
                    'Rfc2898DeriveBytes',
                    'CreateDecryptor',
                    'TransformFinalBlock',
                    'Assembly]::Load'],
                   False]}
    prior = rows('attack/p2-100.csv','ID')
    review = rows('attack/p2-91.csv','ID')
    assert len(review)==91 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==6 and sum(x[2] for x in fixtures.values())==0
    central={'T1496.003'}
    assert set(fixtures)|set(central)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in central:
            assert not family['CQL'] and not family['S1QL']
            assert 'product_name = "Verify"' in y and '"service": "verify"' in sigma
            assert 'vendor_name = "Twilio"' in y and '"product": "twilio"' in sigma
            assert 'product_event_type = "60410"' in y and 'code: 60410' in sigma
            assert 'ServiceSid|exists: true' in sigma and '$service over 5m' in y
            continue
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert not any(term.endswith(chr(92)) for term in terms)
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        assert all(not re.search(r'(?<!\\)/', pat) for pat in patterns), k
        combined=' '.join(terms)
        assert all(re.search(pattern,combined,re.I) for pattern in patterns)
        for i,pattern in enumerate(patterns):
            control=' '.join(terms[:i]+terms[i+1:])
            assert not re.search(pattern,control,re.I), (k,pattern)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('91 P2 decisions, six endpoint pairs and one centralized rule checked')


def check_84():
    fixtures = {'T1090.002': ['powershell.exe',
                   ['Net.WebProxy',
                    'http://',
                    '.Proxy',
                    'DownloadString',
                    'Invoke-Expression',
                    'UploadString'],
                   False],
     'T1102.001': ['powershell.exe',
                   ['pastebin.com/raw/',
                    'DownloadString',
                    'TcpClient',
                    '.Connect(',
                    'Invoke-Expression'],
                   False],
     'T1573.001': ['powershell.exe',
                   ['TcpClient',
                    'GetStream',
                    'Aes]::Create',
                    'CreateDecryptor',
                    'CreateEncryptor',
                    'Invoke-Expression'],
                   False]}
    prior = rows('attack/p2-91.csv','ID')
    review = rows('attack/p2-84.csv','ID')
    assert len(review)==84 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3 and sum(x[2] for x in fixtures.values())==0
    central={'T1213.004','T1535','T1564.007'}
    assert set(fixtures)|set(central)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in central:
            assert not family['CQL'] and not family['S1QL']
            if k=='T1213.004':
                assert 'RowsProcessed|gte: 10000' in sigma
                pat=re.search(r'RowsProcessed"\] = /(.+)/',y)[1]
                assert all(re.fullmatch(pat,str(i)) for i in (10000,200000))
                assert not any(re.fullmatch(pat,x) for x in ('9999','0','01000',''))
                assert all(x in y and x in sigma for x in ('Email','ExportFileFormat','ColumnHeaders'))
            elif k=='T1535':
                assert all(x in y and x in sigma for x in ('RunInstances','ec2.amazonaws.com','Root','regionHistory','unused'))
                pat=re.search(r'resource.name = /(.+)/',y)[1]
                assert re.fullmatch(pat,'i-12345678') and not re.fullmatch(pat,'ami-12345678')
            else:
                assert all(x in y and x in sigma for x in ('VBA Stomping','olevba','InboundAttachment'))
                pat=re.search(r'sha256 = /(.+)/',y)[1]
                assert re.fullmatch(pat,'a'*64) and not re.fullmatch(pat,'a'*63)
            continue
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert not any(term.endswith(chr(92)) for term in terms)
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        assert all(not re.search(r'(?<!\\)/', pat) for pat in patterns), k
        combined=' '.join(terms)
        assert all(re.search(pattern,combined,re.I) for pattern in patterns)
        for i,pattern in enumerate(patterns):
            control=' '.join(terms[:i]+terms[i+1:])
            assert not re.search(pattern,control,re.I), (k,pattern)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('84 P2 decisions, three endpoint pairs and three centralized rules checked')


def check_78():
    fixtures = {'T1132.002': ['powershell.exe',
                   ['TcpClient',
                    'GetStream',
                    'ToCharArray',
                    'IndexOf(',
                    ' -shl 6',
                    ' -bor ',
                    'Invoke-Expression'],
                   False],
     'T1573.002': ['powershell.exe',
                   ['TcpClient',
                    'GetStream',
                    'RSACryptoServiceProvider',
                    '.Decrypt(',
                    '.Encrypt(',
                    'Invoke-Expression'],
                   False]}
    prior = rows('attack/p2-84.csv','ID')
    review = rows('attack/p2-78.csv','ID')
    assert len(review)==78 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==2 and sum(x[2] for x in fixtures.values())==0
    central={'T1213.005','T1027.006','T1027.017'}
    assert set(fixtures)|set(central)=={k for k,r in review.items() if r['Family']}
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if not r['Family']:
            assert r['Disposition']=='Deferred'
            if matrix[k]['Repository coverage']=='None' and k not in {'T1195.003','T1560.002'}:
                assert r['Decision'] in matrix[k]['Review'], k
            continue
        family=families[r['Family']]
        assert family['Visibility']==r['Visibility'] and family['Enterprise IDs']==k
        assert r['Family'] in matrix[k][r['Visibility']+' families']
        y,sigma=[(root/family[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        if k in central:
            assert not family['CQL'] and not family['S1QL']
            if k=='T1213.005':
                assert 'ResponseSizeBytes|gte: 100000' in sigma and 'response_code = 200' in y
                assert all(s in sigma and s in y for s in ('unapproved','ExportApproval','GET'))
                size=re.search(r'ResponseSizeBytes"\] = /(.+)/',y)[1]
                assert re.fullmatch(size,'100000') and not re.fullmatch(size,'99999')
                url=json.loads(re.search(r'RequestUri\|re: (.+)',sigma)[1])
                assert url==re.search(r'target.url = /(.+)/',y)[1].replace(r'\/','/')
                sample='https://graph.microsoft.com/v1.0/users/example/chats/getAllMessages'
                assert re.search(url,sample) and re.search(url,sample+'?$top=50')
                assert not re.search(url,sample+'Extra') and not re.search(url,sample.replace('/chats/','/mail/'))
            else:
                mime='text/html' if k=='T1027.006' else 'image/svg+xml'
                assert all(x in sigma and x in y for x in ('InboundAttachmentDetonation',mime,'blob','download','"PE"'))
                assert ('image/svg+xml' in y)==(k=='T1027.017')
                pat=re.search(r'sha256 = /(.+)/',y)[1]
                assert re.fullmatch(pat,'a'*64) and not re.fullmatch(pat,'a'*63)
            continue
        image,terms,office=fixtures[k]
        c,dv=[(root/family[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
        assert not any(term.endswith(chr(92)) for term in terms)
        assert f'TgtProcName = "{image}"' in dv
        assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
        assert json.loads(re.search(r'CommandLine\|contains\|all: (.+)',sigma)[1])==terms
        assert ('ParentImage|endswith' in sigma)==('ParentBaseFileName=' in c)==('SrcProcName In' in dv)==office
        if office:
            parent = re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            base = re.search(r'ParentBaseFileName=/(.+)/i',c)[1]
            names=json.loads(re.search(r'ParentImage\|endswith: (.+)',sigma)[1])
            assert len(names)==4
            for name in names:
                assert re.search(parent,'C:'+name,re.I) and re.search(base,name[1:],re.I) and name[1:] in dv
            assert not re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(base,'explorer.exe',re.I)
        for regex in [re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1],re.search(r'ImageFileName=/(.+)/i',c)[1]]:
            assert re.search(regex,image,re.I) and not re.search(regex,'other'+image,re.I)
        patterns=re.findall(r'command_line = /(.+)/ nocase',y)
        assert patterns==re.findall(r'CommandLine=/(.+)/i',c) and len(patterns)==len(terms)
        assert all(not re.search(r'(?<!\\)/', pat) for pat in patterns), k
        combined=' '.join(terms)
        assert all(re.search(pattern,combined,re.I) for pattern in patterns)
        for i,pattern in enumerate(patterns):
            control=' '.join(terms[:i]+terms[i+1:])
            assert not re.search(pattern,control,re.I), (k,pattern)
        for pattern,sample in zip(patterns,terms):
            assert re.search(pattern,sample,re.I) and not re.search(pattern,'neutral',re.I),k
    print('78 P2 decisions, two endpoint pairs and three centralized rules checked')


def check_73():
    fixtures = {'T1027.012': {'ChildAction': 'download',
                   'ChildFormat': 'PE',
                   'ChildOrigin': 'IconLocation',
                   'ChildSHA256|re': '^[a-fA-F0-9]{64}$',
                   'EventType': 'InboundAttachmentDetonation',
                   'IconLocation|re': '^https?://[^/]+',
                   'ParentFormat': 'LNK'},
     'T1090.004': {'AuthorityVerdict': 'malicious',
                   'Authority|re': '^[a-z0-9.-]+$',
                   'ClientIp|re': '.+',
                   'ConnectionReuse': 'false',
                   'EventType': 'DecryptedCdnRequest',
                   'NameRelation': 'different_registered_domains',
                   'SNI|re': '.+',
                   'SniTrust': 'trusted',
                   'StatusClass': '2xx'},
     'T1213.001': {'ActorId|re': '.+',
                   'EventType': 'Space export',
                   'ExportApproval': 'unapproved',
                   'SpaceKey|re': '.+',
                   'SpaceSensitivity': 'restricted'},
     'T1684.001': {'DeliveryAction': 'Delivered',
                   'DeliveryLocation': 'Inbox/folder',
                   'DetectionMethod': 'Impersonation user',
                   'EmailDirection': 'Inbound',
                   'EventType': 'EmailEvents',
                   'NetworkMessageId|re': '.+',
                   'RecipientEmailAddress|re': '.+',
                   'ThreatTypes': 'Phish'}}
    prior = rows('attack/p2-78.csv','ID')
    review = rows('attack/p2-73.csv','ID')
    assert len(review)==73 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==4
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_exact_regex
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]={'ChildSHA256|re':'a'*64,'IconLocation|re':'https://example.org/icon','Authority|re':'example.org'}.get(name,'sample')
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1027.012':{'ChildFormat':'PNG','ChildOrigin':'LinkTarget','IconLocation':'local.ico'},
                  'T1090.004':{'ConnectionReuse':'true','StatusClass':'4xx','AuthorityVerdict':'unknown'},
                  'T1213.001':{'ExportApproval':'approved','SpaceSensitivity':'public'},
                  'T1684.001':{'DeliveryAction':'Blocked','DeliveryLocation':'Quarantine'}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('73 review decisions and four centralized selections checked')


def check_69():
    fixtures = {'T1498.002': {'AttackId|re': '.+',
                   'EventType': 'ShieldAttackVector',
                   'ResourceArn|re': '^arn:.+',
                   'VectorType': 'DNS_REFLECTION'},
     'T1499.003': {'AttackId|re': '.+',
                   'EventType': 'ShieldAttackVector',
                   'ResourceArn|re': '^arn:.+',
                   'RouteCost': 'high',
                   'RouteRate': 'surge',
                   'VectorType': 'REQUEST_FLOOD',
                   'WorkerPool': 'saturated'},
     'T1568.001': {'ChangedSets|re': '^([4-9]|[1-9][0-9]+)$',
                   'DistinctASNs|re': '^([5-9]|[1-9][0-9]+)$',
                   'DistinctIPs|re': '^([2-9][0-9]|[1-9][0-9]{2,})$',
                   'EventType': 'DnsAnswerWindow',
                   'MaxTTL|re': '^([1-9]|[1-5][0-9]|60)$',
                   'ProviderClass': 'non_cdn',
                   'QueryName|re': '.+',
                   'RecordType': 'A',
                   'Window': '10m'},
     'T1598.003': {'ActionDomain': 'different_registered_domain',
                   'ActionTrust': 'untrusted',
                   'Delivery': 'delivered',
                   'Direction': 'inbound',
                   'EventType': 'MailLinkAnalysis',
                   'FormInput': 'password',
                   'FormMethod': 'POST',
                   'LandingUrl|re': '^https?://[^/]+',
                   'MessageId|re': '.+',
                   'RecipientCount': '1'}}
    prior = rows('attack/p2-73.csv','ID')
    review = rows('attack/p2-69.csv','ID')
    assert len(review)==69 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==4
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_exact_regex
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]={'ResourceArn|re':'arn:sample','LandingUrl|re':'https://example.org/','DistinctIPs|re':'20','DistinctASNs|re':'5','MaxTTL|re':'60','ChangedSets|re':'4'}.get(name,'sample')
                if k=='T1568.001':
                    assert '/'+value+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1498.002':{'VectorType':'REQUEST_FLOOD','ResourceArn':'unknown'},
                  'T1499.003':{'VectorType':'DNS_REFLECTION','RouteRate':'normal','WorkerPool':'healthy','RouteCost':'low'},
                  'T1568.001':{'MaxTTL':'61','DistinctIPs':'19','DistinctASNs':'4','ChangedSets':'3','ProviderClass':'cdn'},
                  'T1598.003':{'Delivery':'blocked','RecipientCount':'2','ActionTrust':'trusted','FormInput':'text'}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('69 review decisions and four centralized selections checked')


def check_65():
    fixtures = {'T1499.001': {'AddressBinding': 'direct_linux_host',
                   'AttackId|re': '.+',
                   'EventType': 'ShieldAttackVector',
                   'ResourceArn|re': '^arn:.+',
                   'ResourceKind': 'elastic_ip',
                   'TCPReqQFullDropDelta|re': '^[1-9][0-9]*$',
                   'VectorType': 'SYN_FLOOD'},
     'T1499.002': {'AttackId|re': '.+',
                   'EventType': 'ShieldAttackVector',
                   'RejectedConnectionCount|re': '^[1-9][0-9]*$',
                   'ResourceArn|re': '^arn:.+',
                   'ResourceKind': 'application_load_balancer',
                   'VectorType': 'REQUEST_FLOOD'},
     'T1598.001': {'ActionTrust': 'untrusted',
                   'DeliveryAction': 'Delivered',
                   'EventType': 'MessageEvents',
                   'FormActionUrl|re': '^https?://[^/]+',
                   'FormInput': 'password',
                   'SenderScope': 'external',
                   'TeamsMessageId|re': '.+',
                   'ThreatTypes': 'Phish'},
     'T1598.002': {'ActionScope': 'external',
                   'ActionTrust': 'untrusted',
                   'AttachmentMime': 'text/html',
                   'AttachmentSHA256|re': '^[a-fA-F0-9]{64}$',
                   'Delivery': 'delivered',
                   'Direction': 'inbound',
                   'EventType': 'MailAttachmentAnalysis',
                   'FormActionUrl|re': '^https?://[^/]+',
                   'FormInput': 'password',
                   'FormMethod': 'POST',
                   'MessageId|re': '.+',
                   'RecipientCount': '1'}}
    prior = rows('attack/p2-69.csv','ID')
    review = rows('attack/p2-65.csv','ID')
    assert len(review)==65 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==4
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_exact_regex
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]={'ResourceArn|re':'arn:sample','FormActionUrl|re':'https://example.org/','TCPReqQFullDropDelta|re':'1','RejectedConnectionCount|re':'10','AttachmentSHA256|re':'a'*64}.get(name,'sample')
                if name!='FormActionUrl|re':
                    assert '/'+value+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1499.001':{'VectorType':'REQUEST_FLOOD','AddressBinding':'unknown','TCPReqQFullDropDelta':'0'},
                  'T1499.002':{'VectorType':'SYN_FLOOD','RejectedConnectionCount':'0','ResourceKind':'elastic_ip'},
                  'T1598.001':{'SenderScope':'internal','DeliveryAction':'Blocked','ActionTrust':'trusted','ThreatTypes':'Spam'},
                  'T1598.002':{'Delivery':'blocked','RecipientCount':'2','ActionTrust':'trusted','FormInput':'text','AttachmentSHA256':'a'*63}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('65 review decisions and four centralized selections checked')


def check_61():
    fixtures = {'T1036.001': {'AttachmentFormat': 'PE',
                   'AttachmentSHA256|re': '^[a-fA-F0-9]{64}$',
                   'Delivery': 'delivered',
                   'Direction': 'inbound',
                   'EventType': 'MailAttachmentAnalysis',
                   'MessageId|re': '.+',
                   'PublisherClaim': 'allowlisted',
                   'SignatureStatus': 'HashMismatch',
                   'SignatureType': 'embedded'},
     'T1538': {'ReadResult': 'success',
               'eventName': 'GetDashboard',
               'eventSource': 'monitoring.amazonaws.com',
               'requestParameters.dashboardName|re': '.+',
               'sessionCredentialFromConsole': 'true',
               'userIdentity.arn|re': '^arn:aws:iam::[0-9]{12}:root$',
               'userIdentity.type': 'Root'},
     'T1557.004': {'AssociationResult': 'success',
                   'BSSID|re': '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$',
                   'BssidApproval': 'unauthorized',
                   'ClientInventory': 'managed',
                   'ClientMac|re': '.+',
                   'EventType': 'WirelessAssociation',
                   'ExpectedSecurity': 'enterprise',
                   'ObservedSecurity': 'open',
                   'SSID|re': '.+'}}
    prior = rows('attack/p2-65.csv','ID')
    review = rows('attack/p2-61.csv','ID')
    assert len(review)==61 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_exact_regex
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]={'BSSID|re':'02:00:00:00:00:01','userIdentity.arn|re':'arn:aws:iam::123456789012:root','AttachmentSHA256|re':'a'*64}.get(name,'sample')
                if value!='.+':
                    assert '/'+value+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1036.001':{'Delivery':'blocked','SignatureStatus':'Valid','AttachmentSHA256':'a'*63,'PublisherClaim':'unknown'},
                  'T1557.004':{'AssociationResult':'probe','BssidApproval':'authorized','ObservedSecurity':'enterprise','BSSID':'invalid'},
                  'T1538':{'ReadResult':'failure','sessionCredentialFromConsole':'false','eventSource':'cloudtrail.amazonaws.com','userIdentity.type':'IAMUser','userIdentity.arn':'arn:aws:iam::123456789012:user/example'}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('61 review decisions and three centralized selections checked')


def check_58():
    fixtures = {'T1491.002': {'BaselineMatch': 'false',
                   'ChangeApproval': 'unapproved',
                   'EventType': 'PublicPageComparison',
                   'Headline|re': '^(hacked|defaced|owned) by .+',
                   'Hostname|re': '.+',
                   'PageRole': 'homepage',
                   'ProbeAgreement': 'independent_match',
                   'ResponseStatus': '200',
                   'VisibleTextHash|re': '^[a-f0-9]{64}$'},
     'T1602.001': {'EventType': 'SnmpSession',
                   'ManagerApproval': 'unapproved',
                   'TargetClass': 'network_device',
                   'get_bulk_requests|re': '^[1-9][0-9]+$',
                   'get_responses|re': '^[1-9][0-9]{3,}$',
                   'id.orig_h|re': '.+',
                   'id.resp_h|re': '.+'},
     'T1677': {'BuildScript': 'modified_in_pr',
               'CheckoutRevision': 'pr_head',
               'ContentsPermission': 'write',
               'EventType': 'ActionsJobExecution',
               'Repository|re': '.+',
               'ReviewState': 'unapproved',
               'RunId|re': '^[1-9][0-9]*$',
               'ScriptExecution': 'observed',
               'SourceTrust': 'untrusted_fork',
               'Trigger': 'pull_request_target'}}
    prior = rows('attack/p2-61.csv','ID')
    review = rows('attack/p2-58.csv','ID')
    assert len(review)==58 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_exact_regex
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]={'get_bulk_requests|re':'10','get_responses|re':'1000','RunId|re':'1234','Headline|re':'defaced by example','VisibleTextHash|re':'a'*64}.get(name,'sample')
                if value!='.+':
                    assert '/'+value+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1602.001':{'ManagerApproval':'approved','get_bulk_requests':'9','get_responses':'999','TargetClass':'unknown'},
                  'T1677':{'ReviewState':'approved','ContentsPermission':'read','CheckoutRevision':'base','ScriptExecution':'skipped','SourceTrust':'trusted'},
                  'T1491.002':{'ResponseStatus':'503','ProbeAgreement':'disagree','ChangeApproval':'approved','VisibleTextHash':'a'*63,'Headline':'maintenance'}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('58 review decisions and three centralized selections checked')


def check_55():
    fixtures = {'T1056.003': {'ActionChanged': 'true',
                   'ActionUrl|re|i': '^https?://[^/]+',
                   'DestinationApproval': 'unapproved',
                   'DestinationScope': 'external',
                   'EventType': 'PortalFormComparison',
                   'InputType': 'password',
                   'Method': 'POST',
                   'PageRole': 'public_login',
                   'PortalHost|re': '.+'},
     'T1080': {'ObjectId|re|i': '^https://[a-z0-9-]+\\.sharepoint\\.com/(sites|teams)/[^/?]+/Shared( '
                                '|%20)Documents/[^?]+',
               'Operation': 'FileMalwareDetected',
               'Workload': 'SharePoint'},
     'T1601.002': {'ActiveImageSHA256|re': '^[a-fA-F0-9]{64}$',
                   'ActiveImageVerification': 'digest_match',
                   'ChangeApproval': 'unapproved',
                   'DeviceName|re': '.+',
                   'EventType': 'NetworkDeviceBoot',
                   'MinimumRelease': 'below_floor',
                   'ReleaseOrder': 'older'}}
    prior = rows('attack/p2-58.csv','ID')
    review = rows('attack/p2-55.csv','ID')
    assert len(review)==55 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_with_flags
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]={'ObjectId|re|i':'https://example.sharepoint.com/sites/hr/Shared%20Documents/sample','ActionUrl|re|i':'https://example.org/','ActiveImageSHA256|re':'a'*64}.get(name,'sample')
                assert '/'+value.replace('/',r'\/')+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1080':{'Operation':'FileUploaded','Workload':'OneDrive','ObjectId':'https://example.sharepoint.com/personal/hr/Shared%20Documents/sample'},
                  'T1056.003':{'ActionChanged':'false','DestinationApproval':'approved','InputType':'text','ActionUrl':'relative'},
                  'T1601.002':{'ReleaseOrder':'newer','MinimumRelease':'compliant','ChangeApproval':'approved','ActiveImageSHA256':'a'*63}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('55 review decisions and three centralized selections checked')


def check_52():
    fixtures = {'T1542.004': {'BaselineScope': 'exact_release',
                   'BootStage': 'ROMMON',
                   'ChangeApproval': 'unapproved',
                   'DeviceName|re': '.+',
                   'EventType': 'BootIntegrityMeasurement',
                   'MeasuredDigest|re': '^([a-fA-F0-9]{64}|[a-fA-F0-9]{128})$',
                   'MeasurementStatus': 'mismatch',
                   'ReportVerification': 'verified'},
     'T1557.001': {'AlertId|re': '.+',
                   'ServiceSource': 'Microsoft Defender for Identity',
                   'Title': 'Suspected NTLM relay attack (Exchange account)'},
     'T1601.001': {'BaselineScope': 'exact_release',
                   'BootStage': 'OS',
                   'ChangeApproval': 'unapproved',
                   'DeviceName|re': '.+',
                   'EventType': 'BootIntegrityMeasurement',
                   'LoaderStatus': 'match',
                   'MeasuredDigest|re': '^([a-fA-F0-9]{64}|[a-fA-F0-9]{128})$',
                   'MeasurementStatus': 'mismatch',
                   'ReportVerification': 'verified'}}
    prior = rows('attack/p2-55.csv','ID')
    review = rows('attack/p2-52.csv','ID')
    assert len(review)==52 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_with_flags
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]='a'*64 if name=='MeasuredDigest|re' else 'sample'
                assert '/'+value.replace('/',r'\/')+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1542.004':{'ReportVerification':'failed','BootStage':'OS','MeasurementStatus':'match','MeasuredDigest':'a'*63,'ChangeApproval':'approved'},
                  'T1601.001':{'BaselineScope':'unknown','BootStage':'ROMMON','LoaderStatus':'mismatch','ChangeApproval':'approved','MeasuredDigest':'a'*96},
                  'T1557.001':{'ServiceSource':'Other','Title':'Unrelated alert','AlertId':''}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('52 review decisions and three centralized selections checked')


def check_49():
    fixtures = {'T1200': {'DeviceApproval': 'unauthorized',
               'DeviceName|re': '.+',
               'EnabledCapability': 'bridge',
               'EventType': 'AccessPortObservation',
               'LearnedMacCount|re': '^([2-9]|[1-9][0-9]+)$',
               'LinkTransition': 'up',
               'NewNeighbor': 'true',
               'PortId|re': '.+',
               'PortPolicy': 'single_device'},
     'T1542.001': {'ChangeApproval': 'unapproved',
                   'CollectionStatus': 'complete',
                   'DeviceName|re': '.+',
                   'EventType': 'BiosLiveScan',
                   'IntegrityResult': 'mismatch',
                   'PreviousResult': 'pass'},
     'T1542.002': {'ChangeApproval': 'unapproved',
                   'ComponentId|re': '.+',
                   'ComponentType': 'NIC',
                   'DeviceName|re': '.+',
                   'DigestComparison': 'mismatch',
                   'EventType': 'ComponentMeasurement',
                   'EvidenceVerification': 'verified',
                   'MeasurementType': 'firmware',
                   'ReferenceScope': 'exact_release'}}
    prior = rows('attack/p2-52.csv','ID')
    review = rows('attack/p2-49.csv','ID')
    assert len(review)==49 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_with_flags
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]='2' if name=='LearnedMacCount|re' else 'sample'
                assert '/'+value.replace('/',r'\/')+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1542.001':{'CollectionStatus':'failed','PreviousResult':'unknown','IntegrityResult':'pass','ChangeApproval':'approved'},
                  'T1542.002':{'ReferenceScope':'unknown','ComponentType':'BIOS','EvidenceVerification':'failed','ChangeApproval':'approved','DigestComparison':'match'},
                  'T1200':{'DeviceApproval':'unknown','PortPolicy':'trunk','LearnedMacCount':'1','NewNeighbor':'false','EnabledCapability':'telephone'}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('49 review decisions and three centralized selections checked')


def check_46():
    fixtures = {'T1495': {'BootOutcome': 'halted',
               'ChangeApproval': 'unapproved',
               'Component': 'BIOS',
               'DeviceName|re': '.+',
               'EventType': 'FirmwareBootSequence',
               'NextBootIntegrity': 'failed',
               'WriteResult': 'completed'},
     'T1598.004': {'CallId|re': '.+',
                   'CallStatus': 'answered',
                   'CallerClaim': 'IT_support',
                   'Direction': 'inbound',
                   'EventType': 'VerifiedCallReport',
                   'Exercise': 'false',
                   'RequestedData': 'verification_code',
                   'SupportConfirmation': 'denied'},
     'T1657': {'BankAgeMinutes|re': '^([1-9]|[1-5][0-9]|60)$',
               'BankEvent': 'account.external_account.created',
               'BeneficiaryApproval': 'unapproved',
               'ConnectedAccountId|re': '.+',
               'DestinationType': 'bank_account',
               'EventType': 'payout.paid',
               'PayoutId|re': '.+',
               'automatic': 'false',
               'livemode': 'true'}}
    prior = rows('attack/p2-49.csv','ID')
    review = rows('attack/p2-46.csv','ID')
    assert len(review)==46 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_with_flags
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']
        assert not f['CQL'] and not f['S1QL']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]='60' if name=='BankAgeMinutes|re' else 'sample'
                assert '/'+value.replace('/',r'\/')+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1495':{'WriteResult':'attempted','NextBootIntegrity':'unknown','BootOutcome':'recovered','ChangeApproval':'approved'},
                  'T1598.004':{'CallStatus':'missed','Direction':'outbound','SupportConfirmation':'unknown','Exercise':'true','RequestedData':'none'},
                  'T1657':{'BankAgeMinutes':'61','automatic':'true','livemode':'false','BeneficiaryApproval':'approved','EventType':'payout.failed'}}
        if k=='T1657':
            assert matches(filters,{**event,'BankAgeMinutes':'1'})
            assert not matches(filters,{**event,'BankAgeMinutes':'0'})
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('46 review decisions and three centralized selections checked')


def check_43():
    fixtures = {'T1204.002': {'Image|contains': '\\Downloads',
                   'Image|endswith': '.pdf.exe',
                   'ParentImage|endswith': '\\explorer.exe'},
     'T1669': {'Authentication': 'success',
               'ClientMac|re': '.+',
               'DeviceApproval': 'unauthorized',
               'EventType': 'WirelessLease',
               'LeaseIp|re': '.+',
               'LeaseScope': 'production',
               'NetworkScope': 'corporate'},
     'T1696.001': {'AssessmentName|re': '.+',
                   'EventType': 'RecaptchaAssessment',
                   'riskAnalysis.challenge': 'PASSED',
                   'riskAnalysis.reasons': 'AUTOMATION',
                   'riskAnalysis.score|re': '^0[.][0-3]$',
                   'tokenProperties.action': 'login',
                   'tokenProperties.valid': 'true'}}
    prior = rows('attack/p2-46.csv','ID')
    review = rows('attack/p2-43.csv','ID')
    assert len(review)==43 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_with_flags
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']

        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        if k=='T1204.002':
            c,dv=[(root/f[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
            child=re.search(r'target.process.file.full_path = /(.+)/ nocase',y)[1]
            assert child==re.search(r'ImageFileName=/(.+)/i',c)[1]
            parent=re.search(r'principal.process.file.full_path = /(.+)/ nocase',y)[1]
            assert re.search(parent,r'C:\Windows\explorer.exe',re.I) and not re.search(parent,'iexplorer.exe',re.I)
            assert 'SrcProcName = "explorer.exe"' in dv and r'ParentBaseFileName=/^explorer\.exe$/i' in c
            assert all(x in dv for x in (filters['Image|contains'],filters['Image|endswith']))
            assert re.search(child,r'C:\Downloads\report.PDF.EXE',re.I)
            for sample in (r'C:\Temp\report.pdf.exe',r'C:\Downloads\report.pdf',r'C:\Downloads\report.pdf.exe.txt'):
                assert not re.search(child,sample,re.I)
            continue
        assert not f['CQL'] and not f['S1QL']
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]='0.3' if name=='riskAnalysis.score|re' else 'sample'
                assert '/'+value.replace('/',r'\/')+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1669':{'Authentication':'failed','LeaseScope':'guest','DeviceApproval':'unknown','NetworkScope':'guest'},
                  'T1696.001':{'riskAnalysis.score':'0.4','tokenProperties.valid':'false','riskAnalysis.challenge':'NOCAPTCHA','riskAnalysis.reasons':'OTHER'}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('43 review decisions, one endpoint pair and two centralized selections checked')


def check_40():
    fixtures = {'T1036.012': {'ApprovedAutomation': 'false',
                   'BotScore': '1',
                   'ClientIP|re': '.+',
                   'ClientRequestMethod': 'POST',
                   'DetectionReason': 'browser_header_order_mismatch',
                   'EventType': 'EdgeRequest',
                   'RayID|re': '.+',
                   'RouteClass': 'login'},
     'T1204.003': {'ActorId|re': '.+',
                   'ApiAction': 'RunTask',
                   'ContainerStatus': 'RUNNING',
                   'EventType': 'EcsContainerStart',
                   'ImageDigest|re': '^sha256:[a-f0-9]{64}$',
                   'ImageVerdict': 'malicious',
                   'Initiator': 'interactive_user',
                   'TaskArn|re': '.+'},
     'T1204.005': {'ActorId|re': '.+',
                   'ArtifactVerdict': 'malicious',
                   'EventType': 'WorkflowPackageInstall',
                   'Initiator': 'interactive_user',
                   'InputMatch': 'exact',
                   'InstallResult': 'installed',
                   'PackageType': 'wheel',
                   'Requested': 'true',
                   'RunId|re': '.+',
                   'Trigger': 'workflow_dispatch',
                   'WheelSHA256|re': '^[a-f0-9]{64}$'}}
    prior = rows('attack/p2-43.csv','ID')
    review = rows('attack/p2-40.csv','ID')
    assert len(review)==40 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==3
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    matches = matches_with_flags
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']

        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        assert not f['CQL'] and not f['S1QL']
        event={name.split('|')[0]:value for name,value in filters.items()}
        for name,value in filters.items():
            if '|re' in name:
                event[name.split('|')[0]]={'ImageDigest|re':'sha256:'+'a'*64,'WheelSHA256|re':'b'*64}.get(name,'sample')
                assert '/'+value.replace('/',r'\/')+'/' in y
            else:
                assert '"'+value+'"' in y
        assert matches(filters,event)
        for field in event:
            assert not matches(filters,{a:b for a,b in event.items() if a!=field})
        controls={'T1204.003':{'ApiAction':'CreateService','ContainerStatus':'PENDING','ImageVerdict':'unknown','ImageDigest':'latest','Initiator':'automation'},
                  'T1204.005':{'InputMatch':'unknown','Requested':'false','InstallResult':'dry_run','WheelSHA256':'a'*63,'ArtifactVerdict':'vulnerable'},
                  'T1036.012':{'BotScore':'0','DetectionReason':'other','ApprovedAutomation':'true','ClientRequestMethod':'GET'}}
        for field,value in controls[k].items():
            assert not matches(filters,{**event,field:value})
    print('40 review decisions and three centralized selections checked')


def check_37():
    fixtures = {'T1036.006': {'Image|contains': '/Downloads/',
                   'Image|endswith': '.pdf ',
                   'Image|startswith': '/Users/'},
     'T1205.001': {'DestinationIp|re': '.+',
                   'DestinationPort|exists': True,
                   'DistinctIntermediatePorts': '3',
                   'EventType': 'FirewallPortSequence',
                   'FinalAction': 'ALLOW',
                   'PriorAction': 'BLOCK',
                   'SourceIp|re': '.+',
                   'Window': '60s'}}
    prior = rows('attack/p2-40.csv','ID')
    review = rows('attack/p2-37.csv','ID')
    assert len(review)==37 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==2
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    if __package__:
        from .firewall_sequence import sequences
    else:
        from firewall_sequence import sequences
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']

        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        if k=='T1036.006':
            c,dv=[(root/f[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
            pat=re.search(r'full_path = /(.+)/ nocase',y)[1]
            assert pat==re.search(r'ImageFileName=/(.+)/i',c)[1]
            assert 'event_platform=Mac' in c and 'EndsWithCIS ".pdf "' in dv
            for value in filters.values():
                assert '"'+value+'"' in dv
            for name,hit in [('invoice.pdf ',True),('file.PDF ',True),('file.pdf',False),('file.pdf  ',False),('file.pdf .app',False)]:
                path='/Users/example/Downloads/'+name
                assert bool(re.search(pat,path,re.I))==hit
                assert path.lower().endswith(filters['Image|endswith'])==hit
            assert not re.search(pat,'/tmp/report.pdf ')
            continue
        assert not f['CQL'] and not f['S1QL']
        events=[dict(Timestamp=i*15,Sensor='fw',SourceIp='192.0.2.1',DestinationIp='192.0.2.2',
                     Protocol='TCP',DestinationPort=p,Action='ALLOW' if i==4 else 'BLOCK')
                for i,p in enumerate([10001,10002,10003,10004,10001])]
        result,=sequences(events)
        for field,value in filters.items():
            if '|' in field:
                assert result[field.split('|')[0]]
            else:
                assert result[field]==value and '"'+value+'"' in y
        for i,change in [(4,dict(Timestamp=61)),(4,dict(DestinationPort=10002)),(1,dict(Sensor='other')),
                         (2,dict(SourceIp='192.0.2.3')),(1,dict(Action='ALLOW')),(2,dict(Protocol='UDP')),
                         (3,dict(DestinationPort=10003)),(3,dict(Timestamp=30))]:
            sample=events.copy()
            sample[i]={**sample[i],**change}
            assert not list(sequences(sample))
    print('37 decisions, macOS translations and firewall sequence controls checked')


def check_35():
    fixtures = {'T1008': {'Confidence': 'high',
               'DistinctDomains': 'true',
               'EventType': 'ProxyChannelPair',
               'FirstAction': 'BLOCK',
               'FirstRole': 'tasking',
               'NextAction': 'ALLOW',
               'NextResult': '2xx',
               'NextRole': 'tasking'},
     'T1104': {'Confidence': 'high',
               'DistinctDomains': 'true',
               'EventType': 'ProxyChannelPair',
               'FirstAction': 'ALLOW',
               'FirstResult': '2xx',
               'FirstRole': 'bootstrap',
               'NextAction': 'ALLOW',
               'NextResult': '2xx',
               'NextRole': 'tasking'}}
    prior = rows('attack/p2-37.csv','ID')
    review = rows('attack/p2-35.csv','ID')
    assert len(review)==35 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==2
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    if __package__:
        from .proxy_channels import pairs
    else:
        from proxy_channels import pairs
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']

        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        assert not f['CQL'] and not f['S1QL']
        assert 'over 5m after $first' in y and '$first.target.hostname != $next_event.target.hostname' in y
        assert '$first.metadata.event_timestamp.seconds < $next_event.metadata.event_timestamp.seconds' in y
        role,action=('tasking','BLOCK') if k=='T1008' else ('bootstrap','ALLOW')
        assert f'$first.additional.fields["Role"] = "{role}"' in y
        assert f'$first.security_result.action = "{action}"' in y
        first=dict(EventType='ProxyCampaignHit',Timestamp=1,Client='test',Campaign='sample',
                   Domain='a.example',Role=role,Action=action,Status=200,Confidence='high')
        second=dict(first,Timestamp=301,Role='tasking',Action='ALLOW',Domain='b.example')
        result,=pairs([first,second])
        assert all(result[key]==value for key,value in filters.items())
        for change in (dict(Timestamp=302),dict(Timestamp=1),dict(Client='other'),dict(Campaign='other'),
                       dict(Confidence='low'),dict(Domain='A.EXAMPLE.'),dict(Status=302),dict(Status=None),
                       dict(Action='BLOCK'),dict(Role='bootstrap')):
            assert not list(pairs([first,dict(second,**change)]))
        if action=='ALLOW':
            assert not list(pairs([dict(first,Status=500),second]))
        try:
            list(pairs([second,first]))
        except ValueError:
            pass
        else:
            raise AssertionError('Unsorted input accepted')
    print('35 decisions and both proxy channel sequences checked')


def check_33():
    fixtures = {'T1102.003': {'ActiveMinutes|re': '^([5-9]|10)$',
                   'Client|re': '.+',
                   'EventType': 'ServiceReadWindow',
                   'OtherRequests': '0',
                   'RepeatedReads': 'true',
                   'Role': 'confirmed_tasking',
                   'Service|re': '.+'},
     'T1496.002': {'ActiveMinutes|re': '^([5-9]|10)$',
                   'Approval': 'unapproved',
                   'BidirectionalVolume': 'high',
                   'Client|re': '.+',
                   'EventType': 'RelayTrafficWindow',
                   'Role': 'residential_relay',
                   'Service|re': '.+'}}
    prior = rows('attack/p2-35.csv','ID')
    review = rows('attack/p2-33.csv','ID')
    assert len(review)==33 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==2
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    if __package__:
        from .proxy_windows import aggregate, LIMIT
    else:
        from proxy_windows import aggregate, LIMIT
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']

        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        assert not f['CQL'] and not f['S1QL']
        base=dict(Client='client',Service='service.example')
        if k=='T1102.003':
            base.update(Kind='http',Method='GET',Status=200,RequestBodyBytes=0,ResponseBodyBytes=100,
                        Role='confirmed_tasking',ResourceId='opaque')
            changes=[dict(Status=403),dict(ResourceId='different'),dict(ResponseBodyBytes=0),dict(Role='unknown')]
        else:
            base.update(Kind='flow',Role='residential_relay',Approval='unapproved',
                        SentBytes=LIMIT//5,ReceivedBytes=LIMIT//5)
            changes=[dict(SentBytes=LIMIT//5-1),dict(ReceivedBytes=0),dict(Approval='approved'),dict(Role='unknown')]
        events=[dict(base,Timestamp=i*60) for i in range(5)]
        result,=aggregate(events,0)
        for field,value in filters.items():
            name,_,op=field.partition('|')
            if op:
                assert re.fullmatch(value,result[name])
            else:
                assert result[name]==value and '"'+value+'"' in y
        for change in changes+[dict(Client='other'),dict(Service='other'),dict(Timestamp=60)]:
            assert not list(aggregate([dict(events[0],**change)]+events[1:],0))
        if k=='T1102.003':
            for extra in [dict(Method='POST'),dict(RequestBodyBytes=1),dict(Kind='unknown')]:
                assert not list(aggregate(events+[dict(events[0],**extra)],0))
        try:
            list(aggregate(events+[dict(base,Timestamp=600)],0))
        except ValueError:
            pass
        else:
            raise AssertionError('Mixed windows accepted')
    print('33 decisions and both proxy window controls checked')


def check_31():
    fixtures = {'T1565.002': {'DigestChanged': 'true',
                   'EventType': 'BoundaryComparison',
                   'Immutable': 'true',
                   'Kind': 'file',
                   'ObjectId|re': '.+',
                   'Result': 'accepted',
                   'TransferId|re': '.+',
                   'TransformPolicy': 'none'},
     'T1659': {'DigestChanged': 'true',
               'EventType': 'BoundaryComparison',
               'Kind': 'html',
               'NewMaliciousScript': 'true',
               'ObjectId|re': '.+',
               'Result': 'delivered',
               'TransferId|re': '.+',
               'TransformPolicy': 'none'}}
    prior = rows('attack/p2-33.csv','ID')
    review = rows('attack/p2-31.csv','ID')
    assert len(review)==31 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert len(fixtures)==2
    assert set(fixtures)=={k for k,r in review.items() if r['Family']}
    if __package__:
        from .boundary_pairs import compare
    else:
        from boundary_pairs import compare
    for k,r in review.items():
        assert r['Validation gate'] and r['Decision'] and r['Technique']==matrix[k]['Name']
        if k not in fixtures:
            assert r['Disposition']=='Deferred' and not r['Family']
            continue
        f=families[r['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert r['Family'] in matrix[k]['Partial families']

        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w.|]+): (.+)$',sigma,re.M)}
        assert filters==fixtures[k]
        assert not f['CQL'] and not f['S1QL']
        a=dict(Tenant='test',TransferId='one',ObjectId='item',Revision='v1',Complete=True,
               TransformPolicy='none',Side='send',Sensor='up',Timestamp=1,Digest='a'*64)
        if k=='T1659':
            a.update(Kind='html',Scripts=[])
            extra=dict(Scripts=['c'*64],MaliciousScripts=['c'*64],Result='delivered')
        else:
            a.update(Kind='file',Immutable=True)
            extra=dict(Result='accepted')
        dest=dict(a,**extra)
        dest.update(Side='receive',Sensor='down',Digest='b'*64,Timestamp=301)
        result,=compare([dest,a])
        for field,value in filters.items():
            name,_,op=field.partition('|')
            if op:
                assert re.fullmatch(value,result[name])
            else:
                assert result[name]==value and '"'+value+'"' in y
        assert not list(compare([a,dest,dest]))
        for change in [dict(Tenant='other'),dict(Timestamp=302),dict(Timestamp=0),dict(Sensor='up'),
                       dict(Revision='v2'),dict(Digest='a'*64),dict(Result='blocked'),dict(Complete=False),
                       dict(TransformPolicy='approved'),dict(Digest='bad')]:
            assert not list(compare([a,dict(dest,**change)]))
        if k=='T1659':
            assert not list(compare([dict(a,Scripts=['c'*64]),dest]))
            assert not list(compare([a,dict(dest,MaliciousScripts=[])]))
        else:
            assert not list(compare([a,dict(dest,Immutable=False)]))
    print('31 decisions and both boundary comparisons checked')


def check_29():
    fixtures = {'T1001.001': ['ProtocolTrace',
                   ['PeerVerdict=confirmed_c2',
                    'Decoder=validated',
                    'Padding=nonsemantic',
                    'PaddingPercent>=60',
                    'DistinctFrames>=5']],
     'T1001.003': ['ProtocolTrace',
                   ['PeerVerdict=confirmed_c2',
                    'ClaimedProtocol=TLS',
                    'Handshake=invalid',
                    'DecodedProtocol=custom_binary',
                    'Bidirectional=true']],
     'T1027.005': ['AttachmentComparison',
                   ['Reference=known_malicious_tool',
                    'CodeEquivalence=verified',
                    'ReferenceMarkers=present',
                    'SampleMarkers=absent',
                    'Delivery=inbound']],
     'T1027.014': ['AttachmentCluster',
                   ['FamilyVerdict=malicious',
                    'ExecutionTrace=equivalent',
                    'ChangedRegion=executable_code',
                    'DistinctBuilds>=3',
                    'DistinctRecipients>=2']],
     'T1027.016': ['AttachmentComparison',
                   ['SandboxVerdict=malicious',
                    'ReferenceMatch=verified',
                    'NewBlocks=unreachable',
                    'AddedBlockCount>=20',
                    'ReachableTrace=unchanged']],
     'T1036.009': ['linux:python3',
                   ['os.fork(',
                    'os.setsid(',
                    'os._exit(',
                    '/dev/shm/',
                    'subprocess']],
     'T1036.011': ['linux:python3', ['setproctitle(', 'kworker', '/dev/shm/']],
     'T1056.004': ['SandboxApiTrace',
                   ['SampleVerdict=malicious',
                    'HookTarget=CredReadW',
                    'HookChange=redirect',
                    'DestinationMemory=private_executable',
                    'Invocation=observed']],
     'T1070.010': ['windows:powershell.exe',
                   ['Move-Item',
                    '\\Users\\Public',
                    'AppData\\Local\\Temp',
                    '.exe',
                    'Start-Process']],
     'T1092': ['MediaRoundTrip',
               ['DeviceIdentity=verified',
                'TaskVerdict=malicious',
                'TaskConsumed=true',
                'ResultReturned=true',
                'DistinctHosts>=2',
                'CorrelationIdMatch=true']],
     'T1195.003': ['IntakeInspection',
                   ['Custody=predeployment',
                    'Manifest=verified',
                    'Finding=undocumented_component',
                    'IndependentInspection=confirmed',
                    'SubstitutionApproval=denied']],
     'T1205.002': ['linux:python3',
                   ['AF_PACKET', 'SO_ATTACH_FILTER', 'recvfrom(', 'subprocess']],
     'T1211': ['ExploitCorrelation',
               ['ExploitVerdict=confirmed',
                'TargetClass=trusted_runtime',
                'Execution=observed',
                'IndependentTrace=present',
                'AuditVisibility=missing',
                'CollectorHealth=healthy']],
     'T1212': ['ExploitCorrelation',
               ['ExploitVerdict=confirmed',
                'TargetClass=identity_service',
                'LinkedOperation=credential_read',
                'OperationResult=success',
                'SessionMatch=true']],
     'T1499.004': ['ExploitCorrelation',
                   ['ExploitVerdict=confirmed',
                    'BackendMatch=true',
                    'Failure=process_crash',
                    'HealthCheck=failed',
                    'RequestRate=normal']],
     'T1559.003': ['SandboxXpcTrace',
                   ['CallerVerdict=malicious',
                    'Transport=XPC',
                    'ServicePrivilege=root',
                    'Authorization=unexpected',
                    'OperationResult=success']],
     'T1560.003': ['windows:powershell.exe',
                   ['Get-ChildItem',
                    '*.docx',
                    'ReadAllBytes',
                    'BinaryWriter',
                    '-bxor',
                    'Write(']],
     'T1564.005': ['linux:cryptsetup',
                   ['open', '--type tcrypt', '--tcrypt-hidden', '/tmp/']],
     'T1564.010': ['SandboxProcessTrace',
                   ['SampleVerdict=malicious',
                    'TargetField=PEB.CommandLine',
                    'RemoteWrite=observed',
                    'InitialArgsMatch=false',
                    'ThreadResumed=true']],
     'T1565.003': ['RuntimeInvariant',
                   ['ObjectClass=ledger',
                    'InputValidation=passed',
                    'RuntimeValueMatch=false',
                    'AuthorizedMutation=none',
                    'CommitResult=accepted',
                    'RevisionMatch=true']],
     'T1568.003': ['ResolverTrace',
                   ['TraceSource=instrumented_sandbox',
                    'AnswerUsed=true',
                    'DestinationOrigin=computed',
                    'DestinationInAnswers=false',
                    'PeerVerdict=confirmed_c2',
                    'Connection=established']],
     'T1599.001': ['NatChangeUse',
                   ['RuleChange=created',
                    'SourceZone=internet',
                    'DestinationZone=restricted',
                    'ChangeApproval=unapproved',
                    'RuleHit=allowed',
                    'Session=established']],
     'T1600.001': ['DevicePolicyAudit',
                   ['Setting=key_strength',
                    'Before=compliant',
                    'After=below_policy',
                    'ChangeApproval=unapproved',
                    'EffectiveState=verified']],
     'T1600.002': ['DevicePolicyAudit',
                   ['Setting=crypto_hardware',
                    'Before=enabled',
                    'After=disabled',
                    'ChangeApproval=unapproved',
                    'HardwareHealth=healthy',
                    'EffectiveState=verified']],
     'T1668': ['IncidentChange',
               ['SessionVerdict=confirmed_intrusion',
                'OriginalAccess=external',
                'SameActor=true',
                'EntryService=disabled',
                'AlternateSession=active',
                'ChangeApproval=unapproved']],
     'T1679': ['SandboxFileTrace',
               ['SampleVerdict=ransomware',
                'ChangedDocuments>=20',
                'SkippedSystemFiles>=10',
                'ExclusionBranch=observed',
                'SkippedFilesWritable=true']],
     'T1687': ['ExploitCorrelation',
               ['ExploitVerdict=confirmed',
                'TargetClass=security_service',
                'ControlBefore=active',
                'ControlAfter=disabled',
                'IndependentProbe=failed',
                'ChangeApproval=unapproved']],
     'T1689': ['windows:powershell.exe',
               ['-Version 2', '-EncodedCommand', '-WindowStyle Hidden']],
     'T1696.002': ['ChallengeReview',
                   ['ExpectedPolicy=challenge',
                    'Challenge=NOCAPTCHA',
                    'Reason=AUTOMATION',
                    'BrowserConsistency=mismatch',
                    'Exemption=none',
                    'LoginResult=success']]}
    prior = rows('attack/p2-31.csv','ID')
    review = rows('attack/p2-29.csv','ID')
    assert len(review)==29 and set(review)=={k for k,r in prior.items() if r['Disposition']=='Deferred'}
    assert set(fixtures)==set(review)
    def selected(filters,record):
        for token,expected in filters.items():
            field,_,op=token.partition('|')
            actual=record.get(field)
            if not isinstance(actual,str):
                return False
            if op=='re':
                if not re.fullmatch(expected,actual):
                    return False
            elif actual.casefold()!=expected.casefold():
                return False
        return True
    samples=[json.loads(line) for line in (root/'attack/p2-29-samples.jsonl').read_text().splitlines()]
    assert len(samples)==22
    paired=0
    for k,(kind,terms) in fixtures.items():
        row=review[k]
        f=families[row['Family']]
        assert f['Enterprise IDs']==k and f['Visibility']=='Partial'
        assert f['Family'] in matrix[k]['Partial families']
        y,sigma=[(root/f[col]).read_text(encoding='utf8') for col in ['YARA-L','Sigma']]
        assert 'attack.'+k.lower() in sigma
        filters={a:json.loads(b) for a,b in re.findall(r'^        ([\w|]+): (.+)$',sigma,re.M)}
        if ':' in kind:
            paired+=1
            osname,image=kind.split(':')
            c,dv=[(root/f[col]).read_text(encoding='utf8') for col in ['CQL','S1QL']]
            assert row['Evidence area']=='SIEM + EDR'
            assert filters['Image|endswith'][1:]==image and filters['CommandLine|contains|all']==terms
            assert f'TgtProcName = "{image}"' in dv
            assert re.findall(r'ContainsCIS "([^"]+)"',dv)==terms
            pat=re.search(r'full_path = /(.+)/ nocase',y)[1]
            assert pat==re.search(r'ImageFileName=/(.+)/i',c)[1]
            assert re.search(pat,filters['Image|endswith'],re.I) and not re.search(pat,'other'+image,re.I)
            pats=re.findall(r'command_line = /(.+)/ nocase',y)
            assert pats==re.findall(r'CommandLine=/(.+)/i',c) and len(pats)==len(terms)
            for i,p in enumerate(pats):
                assert re.search(p,terms[i],re.I) and not re.search(p,' '.join(terms[:i]+terms[i+1:]),re.I),k
            continue
        assert not f['CQL'] and not f['S1QL'] and row['Evidence area']=='SIEM Only'
        hits=[s for s in samples if selected(filters,s)]
        assert len(hits)==1 and hits[0]['EvidenceId']=='synthetic-'+k,k
        for field in hits[0]:
            assert not selected(filters,{a:b for a,b in hits[0].items() if a!=field})
            assert not selected(filters,{**hits[0],field:''})
        assert filters['EventType']==kind and f'product_event_type = "{kind}"' in y
        assert len(filters)==len(terms)+2 and filters['EvidenceId|re']=='.+'
        for term in terms:
            if '>=' in term:
                name,num=term.split('>=')
                pat=filters[name+'|re']
                assert f'fields["{name}"] = /{pat}/' in y
                assert re.fullmatch(pat,num) and not re.fullmatch(pat,str(int(num)-1))
                assert not re.fullmatch(pat,'unknown')
            else:
                name,value=term.split('=')
                assert filters[name]==value and f'fields["{name}"] = "{value}" nocase' in y
    assert paired==7
    print('29 mappings, seven endpoint pairs and 22 normalized evidence selections checked')


REVIEWS = {
    230: check_230,
    210: check_210,
    186: check_186,
    164: check_164,
    144: check_144,
    126: check_126,
    111: check_111,
    100: check_100,
    91: check_91,
    84: check_84,
    78: check_78,
    73: check_73,
    69: check_69,
    65: check_65,
    61: check_61,
    58: check_58,
    55: check_55,
    52: check_52,
    49: check_49,
    46: check_46,
    43: check_43,
    40: check_40,
    37: check_37,
    35: check_35,
    33: check_33,
    31: check_31,
    29: check_29,
}


if __name__ == '__main__':
    run_reviews(REVIEWS)
