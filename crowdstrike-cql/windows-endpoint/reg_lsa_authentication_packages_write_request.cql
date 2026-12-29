// Description: Reg.exe requests a write to the LSA Authentication Packages value. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.002
// Technique scope: Authentication Package (Direct)
// Rule name: Reg.exe requests a write to the LSA Authentication Packages value
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: reg_lsa_authentication_packages_write_request
// Severity: HIGH
// Rationale: New authentication packages can execute in a privileged security process.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Compare the package list with the host baseline and verify signers after approved SSO changes.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Control\\Lsa/i
| CommandLine=/\/v\s+/i
| CommandLine=/Authentication\s+Packages/i
| CommandLine=/REG_MULTI_SZ/i
| CommandLine=/\s+\/d\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
