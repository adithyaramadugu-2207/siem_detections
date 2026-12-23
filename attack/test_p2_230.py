"""Offline checks for the 230-ID P2 review. Never execute event fragments."""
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
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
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
