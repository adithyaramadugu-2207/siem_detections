// Description: Registry utility arguments reference an LSA security package change and a DLL in the public profile.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An LSA package from a shared writable location could persist inside a privileged security process.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check package installers, the final registry value, DLL signer and actual LSASS module loads.
// MITRE ATT&CK: T1547.008
// Enterprise visibility: Partial
// Related YARA-L rule: review_lsa_profile_package

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\CurrentControlSet\\Control\\Lsa/i
| CommandLine=/\s+\/v\s+/i
| CommandLine=/Security\s+Packages/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/\.dll/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
