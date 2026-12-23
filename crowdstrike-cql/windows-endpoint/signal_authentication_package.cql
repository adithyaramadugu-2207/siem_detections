// Description: Registry utility sets the LSA authentication package list.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: New authentication packages can execute in a privileged security process.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Compare the package list with the host baseline and verify signers after approved SSO changes.
// MITRE ATT&CK: T1547.002
// Enterprise visibility: Direct
// Related YARA-L rule: signal_authentication_package

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Control\\Lsa/i
| CommandLine=/\/v\s+/i
| CommandLine=/Authentication\s+Packages/i
| CommandLine=/REG_MULTI_SZ/i
| CommandLine=/\s+\/d\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
