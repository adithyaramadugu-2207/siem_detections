"""Offline checks for the 210-ID P2 review. Never execute event fragments."""
import csv
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def rows(name, key):
    with (root / name).open(encoding='utf8') as f:
        records = list(csv.DictReader(f))
    index = {r[key]: r for r in records}
    assert len(records) == len(index)
    return index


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
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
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
