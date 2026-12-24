"""Offline checks for the 29-ID P2 review. Never execute event fragments."""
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
matrix = rows('kill-chain/coverage.csv','ATT&CK 20.1 ID')
families = rows('attack/families.csv','Family')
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
