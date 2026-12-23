// Description: Registry console writes the LSA security package list.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Security support providers may receive sensitive authentication material.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Check VPN or SSO installations and verify package signatures.
// MITRE ATT&CK: T1547.005
// Enterprise visibility: Direct
// Related YARA-L rule: p1_lsa_security_packages

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Control\\Lsa/i
| CommandLine=/\/v\s+/i
| CommandLine=/Security\s+Packages/i
| CommandLine=/REG_MULTI_SZ/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
