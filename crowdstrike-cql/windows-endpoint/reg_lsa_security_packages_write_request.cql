// Description: Reg.exe requests a write to the LSA Security Packages value. Confirm the registry change and inspect any referenced security providers.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.005
// Technique scope: Security Support Provider (Direct)
// Rule name: Reg.exe requests a write to the LSA Security Packages value
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: reg_lsa_security_packages_write_request
// Severity: HIGH
// Rationale: Security support providers may receive sensitive authentication material.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Check VPN or SSO installations and verify package signatures.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Control\\Lsa/i
| CommandLine=/\/v\s+/i
| CommandLine=/Security\s+Packages/i
| CommandLine=/REG_MULTI_SZ/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
