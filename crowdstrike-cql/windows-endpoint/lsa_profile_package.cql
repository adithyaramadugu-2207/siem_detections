// Description: Registry utility arguments reference an LSA security package change and a DLL in the public profile.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.008
// Technique scope: LSASS Driver (Partial)
// Rule name: Registry utility arguments reference an LSA security package change and a DLL in the public profile
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_utility_arguments_reference_an_lsa_security_package_change_and_a_dll_in_the_public_profile
// Severity: HIGH
// Rationale: An LSA package from a shared writable location could persist inside a privileged security process.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check package installers, the final registry value, DLL signer and actual LSASS module loads.
// Enterprise visibility: Partial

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
